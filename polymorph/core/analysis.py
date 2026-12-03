"""Payload views and offline flow statistics."""

import base64
import binascii
import json
import math
import re
import xml.etree.ElementTree as ET
from collections import Counter
from collections.abc import Iterable
from dataclasses import dataclass
from typing import Protocol

from polymorph.core.frames import Frame, PacketInfo

Endpoint = tuple[str, int]
FlowKey = tuple[str, Endpoint, Endpoint]


class FrameMetadata(Protocol):
    @property
    def timestamp_ns(self) -> int | None: ...

    @property
    def wire_length(self) -> int: ...


def flow_key(summary: PacketInfo) -> FlowKey | None:
    if (
        summary.protocol not in ("TCP", "UDP")
        or summary.source_port is None
        or summary.destination_port is None
    ):
        return None
    a, b = sorted(
        ((summary.source, summary.source_port), (summary.destination, summary.destination_port))
    )
    return summary.protocol, a, b


@dataclass
class Conversation:
    protocol: str
    a: Endpoint
    b: Endpoint
    packets_ab: int = 0
    packets_ba: int = 0
    bytes_ab: int = 0
    bytes_ba: int = 0
    first: int | None = None
    last: int | None = None

    @property
    def key(self) -> FlowKey:
        return self.protocol, self.a, self.b


def conversations(rows: Iterable[tuple[FrameMetadata, PacketInfo]]) -> tuple[Conversation, ...]:
    entries: dict[FlowKey, Conversation] = {}
    for frame, summary in rows:
        key = flow_key(summary)
        if key is None:
            continue
        flow = entries.get(key)
        if flow is None:
            flow = entries[key] = Conversation(*key)
        a = flow.a
        source = (summary.source, summary.source_port)
        if source == a:
            flow.packets_ab += 1
            flow.bytes_ab += frame.wire_length
        else:
            flow.packets_ba += 1
            flow.bytes_ba += frame.wire_length
        timestamp = frame.timestamp_ns
        if timestamp is not None:
            flow.first = timestamp if flow.first is None else min(flow.first, timestamp)
            flow.last = timestamp if flow.last is None else max(flow.last, timestamp)
    return tuple(entries.values())


def inspect_payload(data: bytes) -> dict[str, str]:
    entropy = -sum(
        (count / len(data)) * math.log2(count / len(data)) for count in Counter(data).values()
    )
    sample = data[:65536]
    result = {
        "Summary": f"{len(data)} bytes\nShannon entropy: {entropy:.4f} bits/byte"
        + ("\nViews show the first 65536 bytes." if len(sample) < len(data) else ""),
        "Raw bytes": repr(sample),
        "Hex": sample.hex(" "),
        "ASCII": "".join(chr(byte) if 32 <= byte < 127 else "." for byte in sample),
        "Binary": " ".join(f"{byte:08b}" for byte in sample),
        "Base64 (encoded)": base64.b64encode(sample).decode("ascii"),
        "Strings": "\n".join(
            f"0x{match.start():08x}  {match.group().decode('ascii')}"
            for match in re.finditer(rb"[ -~]{4,}", sample)
        ),
    }
    try:
        utf8 = sample.decode("utf-8")
        result["UTF-8"] = utf8
    except UnicodeError:
        utf8 = ""
    if sample.startswith((b"\xff\xfe", b"\xfe\xff")):
        try:
            result["UTF-16 (BOM)"] = sample.decode("utf-16")
        except UnicodeError:
            pass
    if utf8 and len(sample) == len(data):
        try:
            parsed = json.loads(utf8)
            if isinstance(parsed, (dict, list)):
                result["JSON (parsed)"] = json.dumps(parsed, indent=2, ensure_ascii=False)
        except (ValueError, RecursionError):
            pass
        try:
            if (
                utf8.lstrip().startswith("<")
                and "<!DOCTYPE" not in utf8.upper()
                and "<!ENTITY" not in utf8.upper()
            ):
                root = ET.fromstring(utf8)
                ET.indent(root)
                result["XML (parsed)"] = ET.tostring(root, encoding="unicode")
        except (ET.ParseError, RecursionError):
            pass
        if len(sample) >= 8 and len(sample) % 4 == 0:
            try:
                decoded = base64.b64decode(sample, validate=True)
                if base64.b64encode(decoded) == sample:
                    result["Base64 (candidate decoded bytes)"] = decoded.hex(" ")
            except binascii.Error:
                pass
    return result


@dataclass(frozen=True, slots=True)
class Stream:
    chunks: tuple[tuple[int, bytes], ...]
    gaps: int
    overlap_bytes: int
    conflicting_bytes: int
    clipped: bool


def tcp_stream(
    frames: Iterable[Frame], source: Endpoint, destination: Endpoint, limit: int = 1024 * 1024
) -> Stream:
    """Preview a single direction. Sequence positions are relative to the first seen segment."""
    from polymorph.core.decode import decode

    segments: list[tuple[int, int, bytes]] = []
    first: int | None = None
    syn: int | None = None
    budget = 0
    clipped = False
    for frame in frames:
        summary = decode(frame)
        if (
            summary.protocol != "TCP"
            or (summary.source, summary.source_port) != source
            or (summary.destination, summary.destination_port) != destination
        ):
            continue
        header = next(field.span for field in summary.fields if field.name == "tcp")
        if header is None:
            continue
        sequence = int.from_bytes(frame.data[header.start + 4 : header.start + 8], "big")
        flags = frame.data[header.start + 13]
        if flags & 2:
            if syn is not None and syn != sequence:
                raise ValueError(
                    "This endpoint pair contains multiple TCP connections in the same direction"
                )
            syn = sequence
            sequence = (sequence + 1) & 0xFFFFFFFF
        if summary.payload is None or not summary.payload.size:
            continue
        if first is None:
            first = sequence
        offset = ((sequence - first + (1 << 31)) % (1 << 32)) - (1 << 31)
        data = summary.payload.read(frame.data)
        if budget + len(data) > limit * 4 or len(segments) >= 32768:
            clipped = True
            break
        budget += len(data)
        segments.append((offset, frame.number, data))
    segments.sort()
    blocks: list[tuple[int, bytearray]] = []
    missing = overlaps = conflicts = used = 0
    for offset, _number, data in segments:
        if not blocks:
            blocks.append((offset, bytearray()))
        start, previous = blocks[-1]
        end = start + len(previous)
        if offset > end:
            missing += offset - end
            blocks.append((offset, bytearray()))
            previous, end = blocks[-1][1], offset
        overlap = min(len(data), end - offset)
        if overlap:
            overlaps += overlap
            pos = len(previous) - (end - offset)
            conflicts += sum(
                left != right for left, right in zip(previous[pos : pos + overlap], data[:overlap])
            )
        append = data[overlap:]
        room = limit - used
        previous.extend(append[:room])
        used += len(append[:room])
        if len(append) > room:
            clipped = True
            break
    return Stream(
        tuple((offset, bytes(chunk)) for offset, chunk in blocks),
        missing,
        overlaps,
        conflicts,
        clipped,
    )
