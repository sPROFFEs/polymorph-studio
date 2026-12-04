"""Authenticated HTTP/1.1 reverse proxy between two IPv4 loopback endpoints."""

import asyncio
import json
import socket
import ssl
from collections.abc import Sequence
from dataclasses import dataclass, replace
from hashlib import sha256
from pathlib import Path
from queue import Empty, Full, Queue
from secrets import compare_digest, token_urlsafe
from threading import Lock
from time import monotonic_ns, time_ns
from typing import TypeAlias, cast

import h11

from polymorph.core.analysis import Endpoint
from polymorph.core.audit_correlation import MAX_HTTP_WIRE_BYTES, AuditConnection, WireDigest
from polymorph.core.files import atomic_path

LOOPBACK = "127.0.0.1"
TLS_SERVICE_NAME = "localhost"
TOKEN_HEADER = b"x-polymorph-audit-token"
MAX_BODY = 1024 * 1024
MAX_HEADERS = 16 * 1024
PREVIEW_BYTES = 4096
MAX_CLIENTS = 8
METHODS = frozenset((b"GET", b"HEAD", b"POST", b"PUT", b"PATCH", b"DELETE", b"OPTIONS"))
CONNECTION_FIELDS = frozenset(
    (
        b"connection",
        b"keep-alive",
        b"proxy-connection",
        b"proxy-authenticate",
        b"proxy-authorization",
        b"te",
        b"trailer",
        b"transfer-encoding",
        b"upgrade",
    )
)
FRAMING_FIELDS = frozenset((b"host", b"content-length", b"transfer-encoding", TOKEN_HEADER))
HeaderList: TypeAlias = list[tuple[bytes, bytes]]
Incoming: TypeAlias = (
    h11.Request
    | h11.Response
    | h11.InformationalResponse
    | h11.Data
    | h11.EndOfMessage
    | h11.ConnectionClosed
)


@dataclass(frozen=True, slots=True)
class ListenerTls:
    certificate: Path
    private_key: Path


class AuditTlsConfigurationError(ValueError):
    """A local TLS file could not be loaded."""

    def __init__(self, role: str) -> None:
        self.role = role
        super().__init__(f"Could not load {role} TLS configuration")


@dataclass(frozen=True, slots=True)
class AuditConfig:
    target_port: int
    listen_port: int = 0
    timeout: int = 10
    body_previews: bool = False
    service_tls: bool = False
    service_ca: Path | None = None
    listener_tls: ListenerTls | None = None

    def __post_init__(self) -> None:
        if type(self.target_port) is not int or not 1 <= self.target_port <= 65535:
            raise ValueError("The audit service port must be between 1 and 65535")
        if type(self.listen_port) is not int or not 0 <= self.listen_port <= 65535:
            raise ValueError("The audit listener port must be between 0 and 65535")
        if self.listen_port == self.target_port:
            raise ValueError("The audit listener and upstream service need different ports")
        if type(self.timeout) is not int or not 1 <= self.timeout <= 60:
            raise ValueError("The audit deadline must be between 1 and 60 seconds")
        if type(self.body_previews) is not bool:
            raise ValueError("The body preview option must be a boolean")
        if type(self.service_tls) is not bool or (
            self.service_ca is not None and not self.service_tls
        ):
            raise ValueError("A service CA can only be used with TLS")


@dataclass(frozen=True, slots=True)
class AuditRecord:
    started_ns: int
    duration_ns: int
    method: str
    status: int
    outcome: str
    request_size: int
    response_size: int
    request_headers: tuple[str, ...]
    response_headers: tuple[str, ...]
    request_preview: bytes = b""
    response_preview: bytes = b""
    client_connection: AuditConnection | None = None
    service_connection: AuditConnection | None = None
    service_tls: bool = False
    certificate_error: bool = False
    listener_tls: bool = False

    def report(self) -> dict[str, object]:
        return {
            "started_ns": self.started_ns,
            "duration_ns": self.duration_ns,
            "method": self.method,
            "status": self.status,
            "outcome": self.outcome,
            "request_size": self.request_size,
            "response_size": self.response_size,
            "request_header_names": self.request_headers,
            "response_header_names": self.response_headers,
            "service_tls": self.service_tls,
            "certificate_error": self.certificate_error,
            "listener_tls": self.listener_tls,
        }


@dataclass(frozen=True, slots=True)
class AuditState:
    port: int | None
    stopping: bool
    completed: int
    rejected: int
    failed: int
    dropped_records: int


def export_audit_report(path: Path, records: Sequence[AuditRecord]) -> None:
    """Write retained audit metadata without URLs, header values, tokens or body previews."""
    document = {"version": 1, "exchanges": [record.report() for record in records]}
    with atomic_path(path) as temporary, temporary.open("w", encoding="utf-8") as file:
        json.dump(document, file, ensure_ascii=False, indent=2)
        file.write("\n")


class Rejection(Exception):
    def __init__(self, status: int) -> None:
        self.status = status


class WireTrace:
    def __init__(self, *, enabled: bool = True) -> None:
        self.size = 0
        self.hash = sha256() if enabled else None

    def add(self, data: bytes) -> None:
        if self.hash is None:
            return
        self.size += len(data)
        if self.size <= MAX_HTTP_WIRE_BYTES:
            self.hash.update(data)

    def finish(self, *, trailing: bool = False) -> WireDigest | None:
        if self.hash is None or trailing or not 0 < self.size <= MAX_HTTP_WIRE_BYTES:
            return None
        return WireDigest(self.size, self.hash.digest())


async def _next(
    reader: asyncio.StreamReader, connection: h11.Connection, trace: WireTrace
) -> Incoming:
    while True:
        event = connection.next_event()
        if event is h11.NEED_DATA:
            data = await reader.read(4096)
            trace.add(data)
            connection.receive_data(data)
        elif isinstance(
            event,
            (
                h11.Request,
                h11.Response,
                h11.InformationalResponse,
                h11.Data,
                h11.EndOfMessage,
                h11.ConnectionClosed,
            ),
        ):
            return event
        else:
            raise h11.RemoteProtocolError("Unexpected HTTP event")


async def _send(
    writer: asyncio.StreamWriter,
    connection: h11.Connection,
    event: Incoming,
    trace: WireTrace | None = None,
) -> None:
    data = connection.send(event)
    if data:
        writer.write(data)
        await writer.drain()
        if trace is not None:
            trace.add(data)


def _values(headers: HeaderList, name: bytes) -> list[bytes]:
    return [value for key, value in headers if key == name]


def _remove_connection_headers(headers: HeaderList) -> HeaderList:
    tokens = {
        token.strip().lower()
        for value in _values(headers, b"connection")
        for token in value.split(b",")
        if token.strip()
    }
    if tokens & FRAMING_FIELDS:
        raise h11.RemoteProtocolError("Invalid connection-specific framing field")
    if _values(headers, b"upgrade"):
        raise h11.RemoteProtocolError("HTTP upgrades are outside the audit scope")
    if _values(headers, b"transfer-encoding") and _values(headers, b"content-length"):
        raise h11.RemoteProtocolError("Ambiguous HTTP message framing")
    ignored = CONNECTION_FIELDS | tokens | {TOKEN_HEADER, b"content-length"}
    return [(name, value) for name, value in headers if name not in ignored]


def _names(headers: HeaderList) -> tuple[str, ...]:
    names = sorted({name for name, _ in headers if name != TOKEN_HEADER})
    return tuple(name[:96].decode("ascii") + ("…" if len(name) > 96 else "") for name in names[:64])


async def _body(
    reader: asyncio.StreamReader, connection: h11.Connection, size_error: int, trace: WireTrace
) -> bytes:
    data = bytearray()
    while True:
        event = await _next(reader, connection, trace)
        if isinstance(event, h11.EndOfMessage) and not event.headers:
            return bytes(data)
        if not isinstance(event, h11.Data):
            raise h11.RemoteProtocolError("Incomplete HTTP body or unsupported trailers")
        if len(data) + len(event.data) > MAX_BODY:
            raise Rejection(size_error)
        data.extend(event.data)


def _check_headers(headers: HeaderList) -> None:
    if sum(len(name) + len(value) + 4 for name, value in headers) > MAX_HEADERS:
        raise h11.RemoteProtocolError("HTTP headers exceed the audit limit")


def _endpoints(writer: asyncio.StreamWriter) -> tuple[Endpoint, Endpoint] | None:
    local = writer.get_extra_info("sockname")
    remote = writer.get_extra_info("peername")
    if (
        isinstance(local, tuple)
        and len(local) == 2
        and isinstance(remote, tuple)
        and len(remote) == 2
        and isinstance(local[0], str)
        and isinstance(local[1], int)
        and isinstance(remote[0], str)
        and isinstance(remote[1], int)
    ):
        return (local[0], local[1]), (remote[0], remote[1])
    return None


def _service_tls_context(ca_file: Path | None) -> ssl.SSLContext:
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.hostname_checks_common_name = False
    context.set_alpn_protocols(["http/1.1"])
    try:
        if ca_file is None:
            context.load_default_certs(ssl.Purpose.SERVER_AUTH)
        else:
            context.load_verify_locations(cafile=ca_file)
    except OSError as error:
        raise AuditTlsConfigurationError("service") from error
    return context


def _listener_tls_context(config: ListenerTls) -> ssl.SSLContext:
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.set_alpn_protocols(["http/1.1"])
    try:
        # An empty password suppresses OpenSSL's interactive prompt for encrypted PEM keys.
        context.load_cert_chain(config.certificate, config.private_key, password="")
    except OSError as error:
        raise AuditTlsConfigurationError("listener") from error
    return context


class LocalHttpAudit:
    """One explicitly configured, single-use server session."""

    def __init__(self, config: AuditConfig) -> None:
        self.config = config
        self.token = token_urlsafe(24)
        self._records: Queue[AuditRecord] = Queue(maxsize=256)
        self._lock = Lock()
        self._loop: asyncio.AbstractEventLoop | None = None
        self._wake: asyncio.Event | None = None
        self._clients: dict[asyncio.Task[None], asyncio.StreamWriter] = {}
        self._port: int | None = None
        self._service_tls: ssl.SSLContext | None = None
        self._listener_tls: ssl.SSLContext | None = None
        self._stopping = self._ran = False
        self._completed = self._rejected = self._failed = self._lost = 0

    def state(self) -> AuditState:
        with self._lock:
            return AuditState(
                self._port,
                self._stopping,
                self._completed,
                self._rejected,
                self._failed,
                self._lost,
            )

    def drain(self, limit: int = 64) -> tuple[AuditRecord, ...]:
        records = []
        for _ in range(limit):
            try:
                records.append(self._records.get_nowait())
            except Empty:
                break
        return tuple(records)

    def client_url(self, port: int) -> str:
        scheme = "https" if self.config.listener_tls else "http"
        return f"{scheme}://{self._authority(port)}"

    def _authority(self, port: int | None) -> str:
        host = TLS_SERVICE_NAME if self.config.listener_tls else LOOPBACK
        return f"{host}:{port}"

    def stop(self) -> None:
        """Request immediate shutdown and cancellation of accepted exchanges."""
        with self._lock:
            self._stopping = True
            if self._loop is not None and self._wake is not None:
                self._loop.call_soon_threadsafe(self._wake.set)

    def run(self) -> None:
        with self._lock:
            if self._ran:
                raise RuntimeError("The audit session has already been used")
            self._ran = True
        asyncio.run(self._serve())

    async def _serve(self) -> None:
        wake = asyncio.Event()
        with self._lock:
            self._loop = asyncio.get_running_loop()
            self._wake = wake
            if self._stopping:
                wake.set()

        try:
            if wake.is_set():
                return
            if self.config.service_tls:
                self._service_tls = _service_tls_context(self.config.service_ca)
            if self.config.listener_tls:
                self._listener_tls = _listener_tls_context(self.config.listener_tls)
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
                exclusive = getattr(socket, "SO_EXCLUSIVEADDRUSE", None)
                if exclusive is not None:
                    listener.setsockopt(socket.SOL_SOCKET, exclusive, 1)
                else:
                    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                listener.bind((LOOPBACK, self.config.listen_port))
                port = int(listener.getsockname()[1])
                if port == self.config.target_port:
                    raise ValueError("The audit listener would overlap the upstream service")
                server = await asyncio.start_server(
                    self._accept, sock=listener, backlog=MAX_CLIENTS * 2, limit=MAX_HEADERS
                )
                with self._lock:
                    self._port = port
                try:
                    await wake.wait()
                finally:
                    # Let any already accepted sockets register while the listener still exists.
                    await asyncio.sleep(0)
                    server.close()
                    clients = tuple(self._clients.items())
                    for task, writer in clients:
                        writer.transport.abort()
                        task.cancel()
                    await asyncio.gather(*(task for task, _ in clients), return_exceptions=True)
                    await server.wait_closed()
        finally:
            with self._lock:
                self._loop = None
                self._wake = None
                self._port = None
                self._stopping = True

    def _accept(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        if self.state().stopping or len(self._clients) >= MAX_CLIENTS:
            writer.transport.abort()
            with self._lock:
                self._rejected += 1
            return
        if self._listener_tls is not None:
            # Admit and track the socket before starting TLS so stop also cancels handshakes.
            cast(asyncio.Transport, writer.transport).pause_reading()
        task = asyncio.create_task(self._exchange(reader, writer))
        self._clients[task] = writer
        task.add_done_callback(self._clients.pop)

    def _authorize(self, request: h11.Request, headers: HeaderList) -> None:
        tokens = _values(headers, TOKEN_HEADER)
        if len(tokens) != 1 or not compare_digest(tokens[0], self.token.encode("ascii")):
            raise Rejection(403)
        if request.http_version != b"1.1" or _values(headers, b"host") != [
            self._authority(self.state().port).encode("ascii")
        ]:
            raise Rejection(400)
        if request.method not in METHODS:
            raise Rejection(405)
        target = request.target
        if (
            not target.startswith(b"/")
            or target.startswith(b"//")
            or b"#" in target
            or b"\\" in target
        ):
            raise Rejection(400)
        if _values(headers, b"expect"):
            raise Rejection(417)
        _check_headers(headers)
        if (sizes := _values(headers, b"content-length")) and int(sizes[0]) > MAX_BODY:
            raise Rejection(413)

    async def _exchange(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        started, first = time_ns(), monotonic_ns()
        client_endpoints = _endpoints(writer)
        service_connection = None
        connection = h11.Connection(h11.SERVER, max_incomplete_event_size=MAX_HEADERS)
        client_request = WireTrace(enabled=self._listener_tls is None)
        client_response = WireTrace(enabled=self._listener_tls is None)
        service_request = WireTrace(enabled=self._service_tls is None)
        service_response = WireTrace(enabled=self._service_tls is None)
        service_trailing = False
        certificate_error = False
        method = ""
        request_headers: tuple[str, ...] = ()
        response_headers: tuple[str, ...] = ()
        body = response_body = b""
        status = 400
        upstream = False
        http_ready = self._listener_tls is None
        outcome = "rejected"
        try:
            async with asyncio.timeout(self.config.timeout):
                if self._listener_tls is not None:
                    await writer.start_tls(
                        self._listener_tls, ssl_handshake_timeout=min(self.config.timeout, 5)
                    )
                    http_ready = True
                event = await _next(reader, connection, client_request)
                if isinstance(event, h11.ConnectionClosed):
                    return
                if not isinstance(event, h11.Request):
                    raise Rejection(400)
                headers = list(event.headers)
                self._authorize(event, headers)
                method = event.method.decode("ascii")
                request_headers = _names(headers)
                outgoing = [
                    (name, value)
                    for name, value in _remove_connection_headers(headers)
                    if name != b"host"
                    and name != b"forwarded"
                    and not name.startswith(b"x-forwarded-")
                ]
                body = await _body(reader, connection, 413, client_request)
                upstream = True
                service_started, service_first = time_ns(), monotonic_ns()
                upstream_reader, upstream_writer = await asyncio.open_connection(
                    LOOPBACK,
                    self.config.target_port,
                    limit=MAX_HEADERS,
                    family=socket.AF_INET,
                    ssl=self._service_tls,
                    server_hostname=TLS_SERVICE_NAME if self._service_tls is not None else None,
                )
                endpoints = _endpoints(upstream_writer)
                try:
                    response, response_body, output, service_trailing = await self._forward(
                        upstream_reader,
                        upstream_writer,
                        event,
                        outgoing,
                        body,
                        service_request,
                        service_response,
                    )
                finally:
                    if endpoints is not None:
                        service_connection = AuditConnection(
                            *endpoints,
                            service_started,
                            service_started + monotonic_ns() - service_first,
                        )
                    upstream_writer.transport.abort()
                status, response_headers = response.status_code, _names(list(response.headers))
                await _send(
                    writer,
                    connection,
                    h11.Response(status_code=status, headers=output),
                    client_response,
                )
                if response_body:
                    await _send(writer, connection, h11.Data(data=response_body), client_response)
                await _send(writer, connection, h11.EndOfMessage(), client_response)
                outcome = "completed"
        except asyncio.CancelledError:
            writer.transport.abort()
            raise
        except (Rejection, OSError, h11.ProtocolError, ValueError) as error:
            certificate_error = isinstance(error, ssl.SSLCertVerificationError)
            if isinstance(error, Rejection):
                status = error.status
            elif isinstance(error, TimeoutError):
                status = 504 if upstream else 408
            else:
                status = 502 if upstream else 400
            outcome = "failed" if upstream else "rejected"
            if http_ready:
                await self._error(writer, connection, status)
            else:
                writer.transport.abort()
        finally:
            writer.close()
            if self._listener_tls is not None and http_ready:
                try:
                    async with asyncio.timeout(0.25):
                        await writer.wait_closed()
                except asyncio.CancelledError:
                    writer.transport.abort()
                    raise
                except OSError:
                    writer.transport.abort()
        preview = PREVIEW_BYTES if self.config.body_previews else 0
        duration = monotonic_ns() - first
        client_connection = None
        if client_endpoints is not None:
            local, peer = client_endpoints
            client_connection = AuditConnection(peer, local, started, started + duration)
            if outcome == "completed":
                client_connection = replace(
                    client_connection,
                    request=client_request.finish(trailing=bool(connection.trailing_data[0])),
                    response=client_response.finish(),
                )
        if service_connection is not None and outcome == "completed":
            service_connection = replace(
                service_connection,
                request=service_request.finish(),
                response=service_response.finish(trailing=service_trailing),
            )
        record = AuditRecord(
            started,
            duration,
            method,
            status,
            outcome,
            len(body),
            len(response_body),
            request_headers,
            response_headers,
            body[:preview],
            response_body[:preview],
            client_connection,
            service_connection,
            self.config.service_tls,
            certificate_error,
            self.config.listener_tls is not None,
        )
        with self._lock:
            if outcome == "completed":
                self._completed += 1
            elif outcome == "failed":
                self._failed += 1
            else:
                self._rejected += 1
            try:
                self._records.put_nowait(record)
            except Full:
                self._lost += 1

    async def _forward(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
        event: h11.Request,
        headers: HeaderList,
        body: bytes,
        request_trace: WireTrace,
        response_trace: WireTrace,
    ) -> tuple[h11.Response, bytes, HeaderList, bool]:
        service_host = TLS_SERVICE_NAME if self._service_tls is not None else LOOPBACK
        headers.extend(
            (
                (b"host", f"{service_host}:{self.config.target_port}".encode("ascii")),
                (b"via", b"1.1 polymorph-studio"),
                (b"connection", b"close"),
                (b"content-length", str(len(body)).encode("ascii")),
            )
        )
        connection = h11.Connection(h11.CLIENT, max_incomplete_event_size=MAX_HEADERS)
        await _send(
            writer,
            connection,
            h11.Request(method=event.method, target=event.target, headers=headers),
            request_trace,
        )
        if body:
            await _send(writer, connection, h11.Data(data=body), request_trace)
        await _send(writer, connection, h11.EndOfMessage(), request_trace)
        response = await _next(reader, connection, response_trace)
        for _ in range(8):
            if not isinstance(response, h11.InformationalResponse) or response.status_code == 101:
                break
            response = await _next(reader, connection, response_trace)
        if not isinstance(response, h11.Response):
            raise h11.RemoteProtocolError("Unsupported or incomplete upstream response")
        incoming = list(response.headers)
        _check_headers(incoming)
        forwarded = _remove_connection_headers(incoming)
        size = _values(incoming, b"content-length")
        head_only = event.method == b"HEAD" or response.status_code == 304
        if not head_only and size and int(size[0]) > MAX_BODY:
            raise Rejection(502)
        response_body = await _body(reader, connection, 502, response_trace)
        if response.status_code == 205 and response_body:
            raise Rejection(502)
        if response.status_code == 204:
            pass
        elif head_only:
            if size:
                forwarded.append((b"content-length", size[0]))
        else:
            forwarded.append((b"content-length", str(len(response_body)).encode("ascii")))
        forwarded.append((b"connection", b"close"))
        return response, response_body, forwarded, bool(connection.trailing_data[0])

    @staticmethod
    async def _error(writer: asyncio.StreamWriter, connection: h11.Connection, status: int) -> None:
        if connection.our_state not in (h11.IDLE, h11.SEND_RESPONSE):
            return
        try:
            async with asyncio.timeout(0.25):
                await _send(
                    writer,
                    connection,
                    h11.Response(
                        status_code=status,
                        headers=[(b"connection", b"close"), (b"content-length", b"0")],
                    ),
                )
                await _send(writer, connection, h11.EndOfMessage())
        except (OSError, h11.ProtocolError):
            writer.transport.abort()
