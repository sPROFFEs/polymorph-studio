"""Opt-in integration smoke test for an isolated Linux loopback interface."""

import socket
import time
from concurrent.futures import ThreadPoolExecutor
from http.client import HTTPConnection
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from queue import Empty, Queue
from threading import Event, Thread

from polymorph.backends.http_audit import LOOPBACK, AuditConfig, LocalHttpAudit
from polymorph.backends.wireshark import PassiveCapture, validate_capture_filter
from polymorph.core.analysis import flow_key
from polymorph.core.audit_correlation import correlate_audit_packets
from polymorph.core.decode import decode
from polymorph.core.frames import Frame


def main() -> None:
    payload = b"polymorph-loopback-smoke"
    finished = Event()
    received = {}
    interfaces = ("lo", "any")
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as listener:
        listener.bind(("127.0.0.1", 0))
        port = listener.getsockname()[1]
        expression = f"udp dst port {port}"
        validate_capture_filter(interfaces, expression)
        try:
            validate_capture_filter(("lo",), "udp = syntax_error")
        except RuntimeError:
            pass
        else:
            raise AssertionError("dumpcap accepted an invalid capture filter")
        capture = PassiveCapture(interfaces, expression)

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
                if all(name in received for name in interfaces):
                    finished.set()

        thread = Thread(target=produce, daemon=True)
        thread.start()
        try:
            capture.run(inspect)
        finally:
            finished.set()
            thread.join(timeout=3)
    if set(received) != set(interfaces) or capture.process is not None:
        raise AssertionError(
            f"Expected both loopback capture interfaces and a reaped helper: {list(received)}"
        )
    if len({frame.link_type for frame in received.values()}) != 2:
        raise AssertionError("The PCAPNG stream should retain both capture link types")
    print("BPF preflight, capture on lo and any, mixed link types, and helper shutdown passed.")


def correlate_http_audit() -> None:
    class LocalService(BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(204)
            self.end_headers()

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
                ("lo",), f"tcp and (port {port} or port {service.server_port})"
            )
            capture_task = workers.submit(capture.run, frames.put)
            packets = []
            records = []
            while time.monotonic() < deadline:
                if capture_task.done():
                    capture_task.result()
                client = HTTPConnection(LOOPBACK, port, timeout=2)
                try:
                    client.request(
                        "GET", "/health", headers={"X-Polymorph-Audit-Token": audit.token}
                    )
                    response = client.getresponse()
                    assert response.status == 204
                    response.read()
                finally:
                    client.close()
                time.sleep(0.15)
                while True:
                    try:
                        frame = frames.get_nowait()
                    except Empty:
                        break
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
                            correlate_audit_packets(packets, (leg,))
                            for leg in (client_leg, service_leg)
                        )
                    ):
                        print(
                            "HTTP audit correlated both TCP connections in a real loopback capture."
                        )
                        return
            raise AssertionError("The audit did not correlate both TCP connections")
        finally:
            if capture:
                capture.stop()
            audit.stop()
            service.shutdown()
            origin.result(timeout=3)
            process.result(timeout=3)
            if capture_task:
                capture_task.result(timeout=3)


if __name__ == "__main__":
    main()
    correlate_http_audit()
