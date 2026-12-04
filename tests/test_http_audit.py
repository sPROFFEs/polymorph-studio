import json
import socket
import ssl
import time
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from http.client import HTTPConnection, HTTPSConnection
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from queue import Queue
from threading import Event, Thread

import pytest

from polymorph.backends.http_audit import (
    LOOPBACK,
    MAX_BODY,
    AuditConfig,
    AuditTlsConfigurationError,
    ListenerTls,
    LocalHttpAudit,
    export_audit_report,
)


@contextmanager
def running_service(context=None):
    requests = Queue()
    waiting = Event()
    release = Event()

    class Service(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def do_GET(self):
            self.respond()

        def do_HEAD(self):
            self.respond()

        def do_POST(self):
            self.respond()

        def respond(self):
            body = self.rfile.read(int(self.headers.get("Content-Length", "0")))
            requests.put((self.command, self.path, dict(self.headers), body))
            if self.path == "/wait":
                waiting.set()
                release.wait(5)
                self.close_connection = True
                return
            if self.path == "/large":
                self.send_response(200)
                self.send_header("Content-Length", str(MAX_BODY + 1))
                self.send_header("Connection", "close")
                self.end_headers()
                return
            answer = b"response-preview-" + body
            self.send_response(200)
            self.send_header("Set-Cookie", "sample=test-cookie")
            if self.path == "/chunked":
                self.send_header("Transfer-Encoding", "chunked")
                self.end_headers()
                self.wfile.write(f"{len(answer):x}\r\n".encode() + answer + b"\r\n0\r\n\r\n")
            else:
                self.send_header("Content-Length", str(len(answer)))
                self.end_headers()
                if self.command != "HEAD":
                    self.wfile.write(answer)

        def log_message(self, *_):
            pass

    with ThreadingHTTPServer((LOOPBACK, 0), Service) as server:
        if context is not None:
            server.socket = context.wrap_socket(server.socket, server_side=True)
        worker = Thread(target=server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
        worker.start()
        try:
            yield server.server_port, requests, waiting
        finally:
            release.set()
            server.shutdown()
            worker.join(2)


@pytest.fixture
def local_service():
    with running_service() as service:
        yield service


@contextmanager
def audit_session(config):
    proxy = LocalHttpAudit(config)
    with ThreadPoolExecutor(1) as worker:
        result = worker.submit(proxy.run)
        try:
            deadline = time.monotonic() + 4
            while proxy.state().port is None:
                if result.done():
                    result.result()
                assert time.monotonic() < deadline
                time.sleep(0.01)
            yield proxy
        finally:
            proxy.stop()
            result.result(timeout=3)


def exchange(proxy, method, path, body=None, headers=None, *, auth=True):
    port = proxy.state().port
    assert port is not None
    headers = dict(headers or {})
    if auth:
        headers["X-Polymorph-Audit-Token"] = proxy.token
    connection = HTTPConnection(LOOPBACK, port, timeout=4)
    try:
        connection.request(method, path, body=body, headers=headers)
        response = connection.getresponse()
        return response.status, dict(response.getheaders()), response.read()
    finally:
        connection.close()


def audit_rows(proxy, count):
    deadline = time.monotonic() + 3
    rows = ()
    while len(rows) < count:
        rows += proxy.drain()
        assert time.monotonic() < deadline
        time.sleep(0.01)
    return rows


def test_audit_forwards_locally_and_exports_only_redacted_metadata(local_service, tmp_path):
    port, requests, _ = local_service
    with audit_session(AuditConfig(port, body_previews=True)) as proxy:
        status, headers, body = exchange(
            proxy,
            "POST",
            "/check?code=private-query",
            b"private-body",
            {"Authorization": "Bearer private-password", "X-Forwarded-For": "192.0.2.1"},
        )
        assert (status, body) == (200, b"response-preview-private-body")
        assert headers["set-cookie"] == "sample=test-cookie"
        method, path, received, incoming = requests.get(timeout=1)
        assert (method, path, incoming) == ("POST", "/check?code=private-query", b"private-body")
        assert received["host"] == f"{LOOPBACK}:{port}"
        assert received["authorization"] == "Bearer private-password"
        assert "x-polymorph-audit-token" not in received
        assert "x-forwarded-for" not in received
        assert received["via"] == "1.1 polymorph-studio"
        (record,) = audit_rows(proxy, 1)
        assert record.outcome == "completed" and record.response_preview == body
        assert (
            record.request_preview == b"private-body" and "authorization" in record.request_headers
        )
        assert record.client_connection is not None and record.service_connection is not None
        assert record.client_connection.destination == (LOOPBACK, proxy.state().port)
        assert record.service_connection.destination == (LOOPBACK, port)
        assert record.client_connection.started_ns <= record.service_connection.started_ns
        assert record.service_connection.ended_ns <= record.client_connection.ended_ns

        path = tmp_path / "report.json"
        export_audit_report(path, (record,))
        saved = path.read_text(encoding="utf-8")
        assert json.loads(saved)["exchanges"][0]["response_size"] == len(body)
        assert "client_connection" not in saved and "service_connection" not in saved
        assert LOOPBACK not in saved
        for private in (
            proxy.token,
            "private-query",
            "private-password",
            "private-body",
            "test-cookie",
        ):
            assert private not in saved


def test_audit_blocks_requests_outside_its_scope_and_bounds_bodies(local_service):
    port, requests, _ = local_service
    with audit_session(AuditConfig(port)) as proxy:
        assert exchange(proxy, "GET", "/", auth=False)[0] == 403
        assert exchange(proxy, "GET", "/", headers={"Host": "audit.test"})[0] == 400
        assert exchange(proxy, "GET", "http://127.0.0.1/")[0] == 400
        assert exchange(proxy, "CONNECT", f"{LOOPBACK}:{port}")[0] == 405
        assert exchange(proxy, "POST", "/", headers={"Expect": "100-continue"})[0] == 417
        assert exchange(proxy, "POST", "/", headers={"Content-Length": str(MAX_BODY + 1)})[0] == 413
        assert requests.empty()

        assert exchange(proxy, "GET", "/large")[0] == 502
        assert requests.get(timeout=1)[1] == "/large"
        status, headers, body = exchange(proxy, "GET", "/chunked")
        assert status == 200 and body == b"response-preview-"
        assert headers["content-length"] == str(len(body)) and "transfer-encoding" not in headers
        assert requests.get(timeout=1)[1] == "/chunked"
        status, headers, body = exchange(proxy, "HEAD", "/check")
        assert status == 200 and body == b""
        assert headers["content-length"] == str(len(b"response-preview-"))
        assert requests.get(timeout=1)[0] == "HEAD"
        rows = audit_rows(proxy, 9)
        assert {record.outcome for record in rows} == {"completed", "failed", "rejected"}
        assert all(not record.request_preview and not record.response_preview for record in rows)


def test_audit_deadline_and_emergency_stop_release_in_flight_connections(local_service):
    port, _, ready = local_service
    with audit_session(AuditConfig(port, timeout=1)) as proxy:
        with socket.create_connection((LOOPBACK, proxy.state().port), timeout=3) as client:
            client.sendall(b"GET / HTTP/1.1\r\n")
            assert b" 408 " in client.recv(4096)
        assert audit_rows(proxy, 1)[0].status == 408

    with audit_session(AuditConfig(port, timeout=60)) as proxy:
        audit_port = proxy.state().port
        with socket.create_connection((LOOPBACK, audit_port), timeout=3) as client:
            client.sendall(
                f"GET /wait HTTP/1.1\r\nHost: {LOOPBACK}:{audit_port}\r\n"
                f"X-Polymorph-Audit-Token: {proxy.token}\r\n\r\n".encode()
            )
            assert ready.wait(2)
            proxy.stop()
            try:
                assert client.recv(4096) == b""
            except (ConnectionAbortedError, ConnectionResetError):
                pass
    with pytest.raises(OSError):
        socket.create_connection((LOOPBACK, audit_port), timeout=1)


def test_audit_cannot_bind_an_occupied_port(local_service):
    port, _, _ = local_service
    proxy = LocalHttpAudit(AuditConfig(8081 if port == 8080 else 8080, listen_port=port))
    with pytest.raises(OSError):
        proxy.run()
    assert proxy.state().port is None and proxy.state().stopping


@pytest.mark.parametrize(
    ("certificate", "provide_ca", "accepted"),
    (
        ("localhost.pem", True, True),
        ("localhost.pem", False, False),
        ("wrong-host.pem", True, False),
    ),
)
def test_audit_verifies_local_service_tls(certificate, provide_ca, accepted):
    # This fixture key and CA are generated exclusively for local regression tests.
    fixtures = Path(__file__).with_name("fixtures") / "audit-tls"
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(fixtures / certificate, fixtures / "local-key.pem")
    with running_service(context) as (port, requests, _):
        config = AuditConfig(
            port, service_tls=True, service_ca=fixtures / "ca.pem" if provide_ca else None
        )
        with audit_session(config) as proxy:
            status, _, reply = exchange(proxy, "GET", "/check")
            record = audit_rows(proxy, 1)[0]
            assert record.service_tls and record.certificate_error is (not accepted)
            assert record.report()["service_tls"] is True
            assert record.report()["certificate_error"] is (not accepted)
            if accepted:
                assert status == 200 and reply == b"response-preview-"
                headers = requests.get(timeout=1)[2]
                assert {name.lower(): value for name, value in headers.items()}["host"] == (
                    f"localhost:{port}"
                )
                assert record.service_connection is not None
                assert record.client_connection is not None
                assert record.client_connection.request and record.client_connection.response
                assert (
                    not record.service_connection.request and not record.service_connection.response
                )
            else:
                assert status == 502 and requests.empty()
                assert record.service_connection is None


def test_audit_https_listener_authenticates_and_stops_pending_handshakes(local_service):
    port, requests, _ = local_service
    fixtures = Path(__file__).with_name("fixtures") / "audit-tls"
    tls = ListenerTls(fixtures / "localhost.pem", fixtures / "local-key.pem")
    trust = ssl.create_default_context(cafile=fixtures / "ca.pem")
    with audit_session(AuditConfig(port, listener_tls=tls)) as proxy:
        audit_port = proxy.state().port
        assert proxy.client_url(audit_port) == f"https://localhost:{audit_port}"
        client = HTTPSConnection("localhost", audit_port, timeout=3, context=trust)
        try:
            client.request("GET", "/")
            assert client.getresponse().status == 403
        finally:
            client.close()
        client = HTTPSConnection("localhost", audit_port, timeout=3, context=trust)
        try:
            client.request("GET", "/check", headers={"X-Polymorph-Audit-Token": proxy.token})
            response = client.getresponse()
            assert response.status == 200 and response.read() == b"response-preview-"
        finally:
            client.close()
        assert requests.get(timeout=1)[1] == "/check"
        rejected, accepted = audit_rows(proxy, 2)
        assert rejected.listener_tls and accepted.report()["listener_tls"] is True
        assert accepted.client_connection is not None
        assert (
            accepted.client_connection.request is None
            and accepted.client_connection.response is None
        )
        assert accepted.service_connection is not None and accepted.service_connection.request

        with socket.create_connection((LOOPBACK, audit_port), timeout=3) as incomplete_tls:
            incomplete_tls.sendall(b"\x16")
            proxy.stop()
            try:
                assert incomplete_tls.recv(4096) == b""
            except (ConnectionAbortedError, ConnectionResetError):
                pass

    unavailable = LocalHttpAudit(
        AuditConfig(port, listener_tls=ListenerTls(tls.certificate, fixtures / "missing-key.pem"))
    )
    with pytest.raises(AuditTlsConfigurationError, match="listener"):
        unavailable.run()
    assert unavailable.state().port is None


def test_desktop_controls_local_audit_and_exports_redacted_report(
    local_service, tmp_path, monkeypatch
):
    from PySide6.QtCore import QSettings
    from PySide6.QtWidgets import QApplication, QFileDialog
    from scapy.all import IP, TCP
    from test_gui import drain

    from polymorph.backends.capture import export_capture
    from polymorph.core.frames import Frame
    from polymorph.gui.window import Window

    port, requests, _ = local_service
    app = QApplication.instance() or QApplication([])
    settings = QSettings(str(tmp_path / "settings.ini"), QSettings.Format.IniFormat)
    window = Window(settings)
    window.show()
    window.interception()
    panel = window.http_audit
    assert window.panels["http_audit"].isVisible()
    panel.upstream.setValue(port)
    assert panel.start.isEnabled() and not panel.previews.isChecked()
    panel.start.click()
    try:
        drain(app, lambda: bool(panel.endpoint.text()))
        proxy = panel.session
        assert proxy is not None and panel.copy_token.isEnabled()
        assert panel.stop.isEnabled() and not panel.upstream.isEnabled()
        listener = proxy.state().port
        wire_request = (
            f"POST /check HTTP/1.1\r\nHost: {LOOPBACK}:{listener}\r\n"
            f"X-Polymorph-Audit-Token: {proxy.token}\r\nContent-Length: 15\r\n\r\n"
        ).encode("ascii") + b"private-payload"
        with socket.create_connection((LOOPBACK, listener), timeout=3) as client:
            client.sendall(wire_request)
            with client.makefile("rb") as response:
                assert response.readline().startswith(b"HTTP/1.1 200")
                response.read()
        assert requests.get(timeout=1)[-1] == b"private-payload"
        drain(app, lambda: panel.table.records.rowCount() == 1)
        observed = panel.table.records.rows[0]
        assert observed.request_size == len(b"private-payload")
        assert "Request body preview" not in panel.details.views
        assert observed.client_connection is not None and observed.service_connection is not None

        def sample(number, connection, timestamp, reverse=False, payload=b""):
            source, destination = connection.source, connection.destination
            if reverse:
                source, destination = destination, source
            data = bytes(
                IP(src=source[0], dst=destination[0])
                / TCP(sport=source[1], dport=destination[1], flags="PA")
                / payload
            )
            return Frame(number, timestamp, 101, len(data), data)

        capture = tmp_path / "audit-fixture.pcapng"
        export_capture(
            capture,
            (
                sample(1, observed.client_connection, observed.started_ns - 1_000_000_000),
                sample(2, observed.client_connection, observed.started_ns, payload=wire_request),
                sample(3, observed.service_connection, observed.service_connection.ended_ns, True),
                sample(4, observed.client_connection, None),
            ),
        )
        assert window.open_path(capture)
        drain(app, lambda: panel.find_packets.isEnabled())
        panel.find_packets.click()
        drain(app, lambda: "audit-correlation" not in window.pending_jobs)
        assert [window.proxy.index(row, 0).data() for row in range(window.proxy.rowCount())] == [
            2,
            3,
        ]
        assert panel.evidence.records.rowCount() == 6
        assert panel.evidence_message.text().startswith("1 of 4")
        panel.evidence.select_record(5)
        panel.evidence_button.click()
        drain(app, lambda: window.bytes.selected_span() is not None)
        assert window.bytes.selected_span().read(window.working.original) == b"private-payload"
        panel.legs.setCurrentIndex(2)
        panel.find_packets.click()
        drain(app, lambda: "audit-correlation" not in window.pending_jobs)
        assert window.proxy.rowCount() == 1 and window.proxy.index(0, 0).data() == 3
        assert panel.evidence.records.rowCount() == 0
        panel.stop.click()
        drain(app, lambda: panel.session is None)
        assert panel.start.isEnabled() and not panel.copy_token.isEnabled()
        destination = tmp_path / "audit"
        monkeypatch.setattr(
            QFileDialog, "getSaveFileName", lambda *_: (str(destination), "JSON (*.json)")
        )
        panel.export.click()
        drain(app, lambda: "audit-export" not in window.pending_jobs)
        report = destination.with_suffix(".json").read_text(encoding="utf-8")
        assert (
            "private-payload" not in report and json.loads(report)["exchanges"][0]["status"] == 200
        )
    finally:
        if panel.session is not None:
            panel.stop.click()
            drain(app, lambda: panel.session is None)
        assert window.close()
