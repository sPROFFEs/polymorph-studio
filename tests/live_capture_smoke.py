"""Opt-in integration smoke test for an isolated Linux loopback interface."""

import socket
import time
from threading import Event, Thread

from polymorph.backends.wireshark import PassiveCapture, validate_capture_filter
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


if __name__ == "__main__":
    main()
