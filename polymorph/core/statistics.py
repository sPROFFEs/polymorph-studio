"""Capture-wide statistics over original frame metadata and decoded summaries."""

import json
from collections.abc import Sequence
from dataclasses import asdict, dataclass
from pathlib import Path

from polymorph.core.analysis import Conversation, FrameMetadata, conversations
from polymorph.core.files import atomic_path
from polymorph.core.frames import PacketInfo

MAX_BUCKETS = 72


@dataclass(slots=True)
class EndpointCount:
    address: str
    sent_frames: int = 0
    received_frames: int = 0
    sent_bytes: int = 0
    received_bytes: int = 0


@dataclass(slots=True)
class ProtocolCount:
    protocol: str
    frames: int = 0
    wire_bytes: int = 0


@dataclass(frozen=True, slots=True)
class TimeBucket:
    start_ns: int
    end_ns: int
    frames: int
    wire_bytes: int


@dataclass(frozen=True, slots=True)
class CaptureStatistics:
    frames: int
    conversations: tuple[Conversation, ...]
    endpoints: tuple[EndpointCount, ...]
    protocols: tuple[ProtocolCount, ...]
    timeline: tuple[TimeBucket, ...]
    untimed_frames: int
    untimed_bytes: int


def _bucket_width(span: int) -> int:
    minimum = max(1, (span + MAX_BUCKETS) // MAX_BUCKETS)
    scale = int(10 ** (len(str(minimum)) - 1))
    return next(scale * step for step in (1, 2, 5, 10) if scale * step >= minimum)


def capture_statistics(rows: Sequence[tuple[FrameMetadata, PacketInfo]]) -> CaptureStatistics:
    """Summarize decoded addresses and protocols using recorded wire lengths."""
    earliest: int | None = None
    latest: int | None = None
    protocols: dict[str, ProtocolCount] = {}
    endpoints: dict[str, EndpointCount] = {}
    untimed_frames = untimed_bytes = 0
    for frame, summary in rows:
        protocol = protocols.get(summary.protocol)
        if protocol is None:
            protocol = protocols[summary.protocol] = ProtocolCount(summary.protocol)
        wire = frame.wire_length
        protocol.frames += 1
        protocol.wire_bytes += wire
        if summary.source:
            source = endpoints.get(summary.source)
            if source is None:
                source = endpoints[summary.source] = EndpointCount(summary.source)
            source.sent_frames += 1
            source.sent_bytes += wire
        if summary.destination:
            destination = endpoints.get(summary.destination)
            if destination is None:
                destination = endpoints[summary.destination] = EndpointCount(summary.destination)
            destination.received_frames += 1
            destination.received_bytes += wire
        timestamp = frame.timestamp_ns
        if timestamp is None:
            untimed_frames += 1
            untimed_bytes += wire
        else:
            earliest = timestamp if earliest is None else min(earliest, timestamp)
            latest = timestamp if latest is None else max(latest, timestamp)

    timeline: tuple[TimeBucket, ...] = ()
    if earliest is not None and latest is not None:
        width = _bucket_width(latest - earliest)
        count = (latest - earliest) // width + 1
        frames = [0] * count
        wire_bytes = [0] * count
        for frame, _summary in rows:
            if frame.timestamp_ns is not None:
                index = (frame.timestamp_ns - earliest) // width
                frames[index] += 1
                wire_bytes[index] += frame.wire_length
        timeline = tuple(
            TimeBucket(earliest + index * width, earliest + (index + 1) * width, total, size)
            for index, (total, size) in enumerate(zip(frames, wire_bytes, strict=True))
        )

    return CaptureStatistics(
        len(rows),
        tuple(sorted(conversations(rows), key=lambda row: -(row.bytes_ab + row.bytes_ba))),
        tuple(
            sorted(
                endpoints.values(),
                key=lambda row: (-(row.sent_frames + row.received_frames), row.address),
            )
        ),
        tuple(sorted(protocols.values(), key=lambda row: (-row.frames, row.protocol))),
        timeline,
        untimed_frames,
        untimed_bytes,
    )


def export_statistics(path: Path, stats: CaptureStatistics) -> None:
    """Write a versioned report without materializing another capture-sized model."""
    summary = {
        "version": 1,
        "frames": stats.frames,
        "untimed_frames": stats.untimed_frames,
        "untimed_bytes": stats.untimed_bytes,
    }
    groups: tuple[
        tuple[str, Sequence[Conversation | EndpointCount | ProtocolCount | TimeBucket]], ...
    ] = (
        ("conversations", stats.conversations),
        ("endpoints", stats.endpoints),
        ("protocols", stats.protocols),
        ("timeline", stats.timeline),
    )
    with atomic_path(path) as temporary, temporary.open("w", encoding="utf-8") as file:
        file.write(json.dumps(summary, ensure_ascii=False)[:-1])
        for name, entries in groups:
            file.write(f',\n  "{name}": [')
            for index, entry in enumerate(entries):
                file.write(",\n    " if index else "\n    ")
                json.dump(asdict(entry), file, ensure_ascii=False, separators=(",", ":"))
            file.write("\n  ]")
        file.write("\n}\n")
