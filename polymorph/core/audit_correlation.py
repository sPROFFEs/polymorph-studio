"""Find packet candidates using observed TCP endpoints and UTC capture times."""

from collections.abc import Iterable
from dataclasses import dataclass

from polymorph.core.analysis import Endpoint, FlowKey

TIMESTAMP_MARGIN_NS = 250_000_000


@dataclass(frozen=True, slots=True)
class AuditConnection:
    source: Endpoint
    destination: Endpoint
    started_ns: int
    ended_ns: int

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
