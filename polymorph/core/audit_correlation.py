"""Find packet candidates using observed TCP endpoints and UTC capture times."""

from collections.abc import Iterable
from dataclasses import dataclass
from hashlib import sha256

from polymorph.core.analysis import Endpoint, FlowKey, StreamContribution, tcp_stream
from polymorph.core.frames import Frame

TIMESTAMP_MARGIN_NS = 250_000_000
MAX_HTTP_WIRE_BYTES = 2 * 1024 * 1024


@dataclass(frozen=True, slots=True)
class WireDigest:
    size: int
    digest: bytes


@dataclass(frozen=True, slots=True)
class AuditConnection:
    source: Endpoint
    destination: Endpoint
    started_ns: int
    ended_ns: int
    request: WireDigest | None = None
    response: WireDigest | None = None

    @property
    def flow(self) -> FlowKey:
        first, second = sorted((self.source, self.destination))
        return "TCP", first, second


def correlate_audit_packets(
    packets: Iterable[tuple[int, int | None, FlowKey | None]],
    connections: Iterable[AuditConnection],
) -> frozenset[int]:
    """Return original frame numbers in the observed flows and bounded time windows."""
    windows: dict[FlowKey, list[tuple[int, int]]] = {}
    for connection in connections:
        windows.setdefault(connection.flow, []).append(
            (
                connection.started_ns - TIMESTAMP_MARGIN_NS,
                connection.ended_ns + TIMESTAMP_MARGIN_NS,
            )
        )
    return frozenset(
        number
        for number, timestamp, flow in packets
        if timestamp is not None
        and flow is not None
        and any(start <= timestamp <= end for start, end in windows.get(flow, ()))
    )


def verify_http_payload(
    frames: Iterable[Frame], source: Endpoint, destination: Endpoint, wire: WireDigest
) -> tuple[StreamContribution, ...]:
    """Map a complete recorded HTTP direction to its original TCP payload spans."""
    if not 0 < wire.size <= MAX_HTTP_WIRE_BYTES:
        return ()
    try:
        stream = tcp_stream(frames, source, destination, limit=wire.size)
    except ValueError:
        return ()
    if stream.clipped or stream.gaps or stream.conflicting_bytes or len(stream.chunks) != 1:
        return ()
    _, payload = stream.chunks[0]
    if len(payload) != wire.size or sha256(payload).digest() != wire.digest:
        return ()
    return stream.contributions
