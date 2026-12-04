"""Find packet candidates using observed TCP endpoints and UTC capture times."""

from collections.abc import Iterable
from dataclasses import dataclass
from hashlib import sha256

from polymorph.core.analysis import Endpoint, FlowKey, Stream, StreamContribution, tcp_stream
from polymorph.core.frames import Frame, Span
from polymorph.core.http_spans import Part, http_regions

TIMESTAMP_MARGIN_NS = 250_000_000
MAX_HTTP_WIRE_BYTES = 2 * 1024 * 1024


@dataclass(frozen=True, slots=True)
class WireDigest:
    size: int
    digest: bytes


@dataclass(frozen=True, slots=True)
class HttpSpanEvidence:
    part: Part
    name: str
    frame_number: int
    span: Span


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
    stream = _verified_stream(frames, source, destination, wire)
    return stream.contributions if stream is not None else ()


def _verified_stream(
    frames: Iterable[Frame], source: Endpoint, destination: Endpoint, wire: WireDigest
) -> Stream | None:
    if not 0 < wire.size <= MAX_HTTP_WIRE_BYTES:
        return None
    try:
        stream = tcp_stream(frames, source, destination, limit=wire.size)
    except ValueError:
        return None
    if stream.clipped or stream.gaps or stream.conflicting_bytes or len(stream.chunks) != 1:
        return None
    _, payload = stream.chunks[0]
    if len(payload) != wire.size or sha256(payload).digest() != wire.digest:
        return None
    return stream


def verify_http_evidence(
    frames: Iterable[Frame],
    source: Endpoint,
    destination: Endpoint,
    wire: WireDigest,
    *,
    response: bool,
) -> tuple[HttpSpanEvidence, ...]:
    """Map HTTP message parts to physical ranges after verifying the entire wire direction."""
    stream = _verified_stream(frames, source, destination, wire)
    if stream is None:
        return ()
    origin, data = stream.chunks[0]
    regions = http_regions(data, response=response)
    evidence = []
    field = 0
    for contribution in stream.contributions:
        segment_start = contribution.offset - origin
        segment_end = segment_start + contribution.span.size
        while field < len(regions):
            region = regions[field]
            start = max(region.span.start, segment_start)
            end = min(region.span.end, segment_end)
            if end > start:
                span = Span(contribution.span.start + start - segment_start, end - start)
                evidence.append(
                    HttpSpanEvidence(region.part, region.name, contribution.frame_number, span)
                )
            if region.span.end > segment_end:
                break
            field += 1
    return tuple(evidence)
