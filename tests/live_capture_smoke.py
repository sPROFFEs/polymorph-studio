"""Opt-in passive capture smoke test for Linux loopback and Windows Npcap."""

import platform
import socket
import time
from concurrent.futures import ThreadPoolExecutor
from http.client import HTTPConnection
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from queue import Empty, Queue
from threading import Event, Thread

from polymorph.backends.http_audit import LOOPBACK, AuditConfig, LocalHttpAudit
from polymorph.backends.wireshark import PassiveCapture, interfaces, validate_capture_filter
from polymorph.core.analysis import FlowKey, flow_key
from polymorph.core.audit_correlation import (
    AuditConnection,
    correlate_audit_packets,
    verify_http_evidence,
)
from polymorph.core.decode import decode
from polymorph.core.frames import Frame


def check_udp(devices: tuple[str, ...]) -> None:
    payload = b"polymorph-loopback-smoke"
    finished = Event()
    received = {}
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as listener:
        listener.bind(("127.0.0.1", 0))
        port = listener.getsockname()[1]
        expression = f"udp dst port {port}"
        validate_capture_filter(devices, expression)
        try:
            validate_capture_filter(devices[:1], "udp = syntax_error")
        except RuntimeError:
            pass
        else:
            raise AssertionError("dumpcap accepted an invalid capture filter")
        capture = PassiveCapture(devices, expression)

        def produce() -> None:
            try:
                with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sender:
                    deadline = time.monotonic() + 8
                    while time.monotonic() < deadline and not finished.wait(0.1):
                        sender.sendto(payload, ("127.0.0.1", port))
            finally:
                capture.stop()

        def inspect(frame: Frame) -> None:
            view = decode(frame)
            if view.destination_port != port:
                raise AssertionError("Capture delivered a frame outside the requested BPF filter")
            if view.payload is not None and view.payload.read(frame.data) == payload:
                received[frame.interface] = frame
                if all(name in received for name in devices):
                    finished.set()

        thread = Thread(target=produce, daemon=True)
        thread.start()
        try:
            capture.run(inspect)
        finally:
            finished.set()
            thread.join(timeout=3)
    if set(received) != set(devices) or capture.process is not None:
        raise AssertionError(
            f"Expected both loopback capture interfaces and a reaped helper: {list(received)}"
        )
    if len(devices) > 1 and len({frame.link_type for frame in received.values()}) != len(devices):
        raise AssertionError("The PCAPNG stream should retain both capture link types")
    if platform.system() == "Windows" and received[devices[0]].link_type != 0:
        raise AssertionError("Npcap loopback should supply the DLT_NULL link type")
    print("BPF preflight, passive loopback capture, and helper shutdown passed.")


def correlate_http_audit(interface: str) -> None:
    class LocalService(BaseHTTPRequestHandler):
        def do_POST(self):
            payload = self.rfile.read(int(self.headers["Content-Length"]))
            self.send_response(200)
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

        def log_message(self, *_):
            pass

    frames: Queue[Frame] = Queue()
    with (
        ThreadingHTTPServer((LOOPBACK, 0), LocalService) as service,
        ThreadPoolExecutor(3) as workers,
    ):
        origin = workers.submit(service.serve_forever, 0.1)
        audit = LocalHttpAudit(AuditConfig(service.server_port))
        process = workers.submit(audit.run)
        capture = capture_task = None
        try:
            deadline = time.monotonic() + 8
            while (port := audit.state().port) is None:
                if process.done():
                    process.result()
                    raise AssertionError("The audit listener stopped before becoming ready")
                if time.monotonic() >= deadline:
                    raise AssertionError("The audit listener did not become ready")
                time.sleep(0.01)
            capture = PassiveCapture(
                (interface,), f"tcp and (port {port} or port {service.server_port})"
            )
            capture_task = workers.submit(capture.run, frames.put)
            packets: list[tuple[int, int | None, FlowKey | None]] = []
            originals: dict[int, Frame] = {}
            records = []
            while time.monotonic() < deadline:
                if capture_task.done():
                    capture_task.result()
                client = HTTPConnection(LOOPBACK, port, timeout=2)
                try:
                    payload = b"polymorph-audit-fixture"
                    client.request(
                        "POST",
                        "/check",
                        body=payload,
                        headers={"X-Polymorph-Audit-Token": audit.token},
                    )
                    response = client.getresponse()
                    assert response.status == 200 and response.read() == payload
                finally:
                    client.close()
                time.sleep(0.15)
                while True:
                    try:
                        frame = frames.get_nowait()
                    except Empty:
                        break
                    originals[frame.number] = frame
                    packets.append(
                        (frame.number, frame.timestamp_ns, flow_key(decode(frame, False)))
                    )
                records.extend(audit.drain())
                for record in records:
                    client_leg, service_leg = record.client_connection, record.service_connection
                    if (
                        client_leg
                        and service_leg
                        and all(
                            verify_leg(packets, originals, leg) for leg in (client_leg, service_leg)
                        )
                    ):
                        print("HTTP audit verified all four directions in a real loopback capture.")
                        return
            raise AssertionError("The audit did not verify both TCP connections")
        finally:
            if capture:
                capture.stop()
            audit.stop()
            service.shutdown()
            origin.result(timeout=3)
            process.result(timeout=3)
            if capture_task:
                capture_task.result(timeout=3)


def verify_leg(
    packets: list[tuple[int, int | None, FlowKey | None]],
    originals: dict[int, Frame],
    leg: AuditConnection,
) -> bool:
    found = correlate_audit_packets(packets, (leg,))
    frames = [originals[number] for number, _, _ in packets if number in found]
    if not leg.request or not leg.response:
        return False
    request = verify_http_evidence(frames, leg.source, leg.destination, leg.request, response=False)
    response = verify_http_evidence(
        frames, leg.destination, leg.source, leg.response, response=True
    )
    return all(
        {"start", "header", "body"} <= {row.part for row in rows} for rows in (request, response)
    )


if __name__ == "__main__":
    if platform.system() == "Windows":
        devices = tuple(
            device.name
            for device in interfaces()
            if device.name.casefold().endswith(r"\npf_loopback")
        )
        if len(devices) != 1:
            raise SystemExit("Install compatible Npcap and expose its loopback capture adapter.")
    else:
        devices = ("lo", "any")
    check_udp(devices)
    correlate_http_audit(devices[0])
