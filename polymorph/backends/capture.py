"""Bounded PCAP/PCAPNG I/O. Live capture streams the same format from dumpcap."""

import struct
from collections.abc import Iterable, Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import IO

from polymorph.core.files import atomic_path
from polymorph.core.frames import MAX_FRAME, Frame

SECOND = 1_000_000_000
SECTION = b"\x0a\x0d\x0d\x0a"
ENDIAN_MAGIC = {b"\x4d\x3c\x2b\x1a": "<", b"\x1a\x2b\x3c\x4d": ">"}
PCAP_MAGIC = {
    b"\xd4\xc3\xb2\xa1": ("<", 1_000_000),
    b"\xa1\xb2\xc3\xd4": (">", 1_000_000),
    b"\x4d\x3c\xb2\xa1": ("<", SECOND),
    b"\xa1\xb2\x3c\x4d": (">", SECOND),
}


def exact(stream: IO[bytes], size: int) -> bytes:
    data = stream.read(size)
    if len(data) != size:
        raise ValueError("Truncated capture file")
    return data


def read_capture(path: Path) -> Iterator[Frame]:
    with path.open("rb") as stream:
        yield from read_stream(stream)


def read_stream(stream: IO[bytes]) -> Iterator[Frame]:
    magic = exact(stream, 4)
    if magic in PCAP_MAGIC:
        yield from _pcap(stream, *PCAP_MAGIC[magic])
    elif magic == SECTION:
        yield from _pcapng(stream, magic)
    else:
        raise ValueError("Unrecognized PCAP/PCAPNG signature")


def _pcap(stream: IO[bytes], endian: str, resolution: int) -> Iterator[Frame]:
    major, minor, _, _, snap, link = struct.unpack(endian + "HHIIII", exact(stream, 20))
    if (major, minor) != (2, 4) or not snap:
        raise ValueError("Unsupported PCAP header")
    number = 0
    while head := stream.read(16):
        if len(head) != 16:
            raise ValueError("Truncated PCAP record header")
        seconds, fraction, captured, wire = struct.unpack(endian + "IIII", head)
        if captured > min(snap, wire, MAX_FRAME) or fraction >= resolution:
            raise ValueError("Invalid PCAP record")
        number += 1
        yield Frame(
            number,
            seconds * SECOND + fraction * (SECOND // resolution),
            link & 0xFFFF,
            wire,
            exact(stream, captured),
        )


@dataclass(frozen=True, slots=True)
class Interface:
    link: int
    snap: int
    resolution: int
    offset_ns: int
    name: str


def _align(size: int) -> int:
    return (size + 3) & ~3


def _interface(body: bytes, endian: str) -> Interface:
    if len(body) < 8:
        raise ValueError("Invalid PCAPNG interface block")
    link, _, snap = struct.unpack_from(endian + "HHI", body)
    resolution, offset, name = 1_000_000, 0, ""
    pos = 8
    while pos < len(body):
        if len(body) - pos < 4:
            raise ValueError("Truncated PCAPNG option")
        code, size = struct.unpack_from(endian + "HH", body, pos)
        pos += 4
        if pos + _align(size) > len(body):
            raise ValueError("Invalid PCAPNG option size")
        value = body[pos : pos + size]
        if code == 0:
            break
        if code == 2:
            name = value[:1024].decode("utf-8", "replace")
        if code == 9 and size == 1:
            exponent = value[0]
            resolution = 2 ** (exponent & 127) if exponent & 128 else 10**exponent
        if code == 14 and size == 8:
            offset = int(struct.unpack(endian + "q", value)[0]) * SECOND
        pos += _align(size)
    return Interface(link, snap or 0xFFFFFFFF, resolution, offset, name)


def _pcapng(stream: IO[bytes], block_type: bytes) -> Iterator[Frame]:
    interfaces: list[Interface] = []
    endian = ""
    number = 0
    while block_type:
        if len(block_type) != 4:
            raise ValueError("Truncated PCAPNG block type")
        length_bytes = exact(stream, 4)
        section_magic = b""
        if block_type == SECTION:
            section_magic = exact(stream, 4)
            if section_magic not in ENDIAN_MAGIC:
                raise ValueError("Invalid PCAPNG byte order")
            endian = ENDIAN_MAGIC[section_magic]
        size = int(struct.unpack(endian + "I", length_bytes)[0])
        if size % 4 or size < (28 if section_magic else 12) or size > 16 * MAX_FRAME:
            raise ValueError("Invalid or oversized PCAPNG block")
        body = section_magic + exact(stream, size - 12 - len(section_magic))
        if exact(stream, 4) != length_bytes:
            raise ValueError("PCAPNG block lengths disagree")
        kind = int(struct.unpack(endian + "I", block_type)[0])
        if block_type == SECTION:
            if struct.unpack_from(endian + "H", body, 4)[0] != 1:
                raise ValueError("Unsupported PCAPNG major version")
            interfaces.clear()
        elif kind == 1:
            if len(interfaces) >= 65536:
                raise ValueError("Too many PCAPNG interfaces")
            interfaces.append(_interface(body, endian))
        elif kind in (2, 3, 6):
            number += 1
            yield _ng_frame(kind, body, interfaces, endian, number)
        block_type = stream.read(4)


def _ng_frame(
    kind: int, body: bytes, interfaces: list[Interface], endian: str, number: int
) -> Frame:
    header = 4 if kind == 3 else 20
    if len(body) < header:
        raise ValueError("Truncated PCAPNG packet header")
    ticks = None
    if kind == 3:
        wire = int(struct.unpack_from(endian + "I", body)[0])
        index = 0
        captured = wire
    else:
        layout = "HHIIII" if kind == 2 else "IIIII"
        values = struct.unpack_from(endian + layout, body)
        index = values[0]
        high, low, captured, wire = values[-4:]
        ticks = high << 32 | low
    if index >= len(interfaces):
        raise ValueError("Unknown PCAPNG packet interface")
    interface = interfaces[index]
    if kind == 3:
        captured = min(captured, interface.snap)
    if captured > min(MAX_FRAME, wire, interface.snap) or header + _align(captured) > len(body):
        raise ValueError("Invalid PCAPNG captured length")
    timestamp = (
        None if ticks is None else ticks * SECOND // interface.resolution + interface.offset_ns
    )
    return Frame(
        number, timestamp, interface.link, wire, body[header : header + captured], interface.name
    )


def _block(stream: IO[bytes], kind: int, body: bytes) -> None:
    size = 12 + _align(len(body))
    stream.write(struct.pack("<II", kind, size))
    stream.write(body)
    stream.write(bytes((-len(body)) % 4))
    stream.write(struct.pack("<I", size))


def _option(code: int, data: bytes) -> bytes:
    return struct.pack("<HH", code, len(data)) + data + bytes((-len(data)) % 4)


def write_pcapng(stream: IO[bytes], frames: Iterable[Frame]) -> None:
    interfaces: dict[tuple[int, str, int], int] = {}
    _block(stream, 0x0A0D0D0A, struct.pack("<IHHq", 0x1A2B3C4D, 1, 0, -1))
    for frame in frames:
        epoch = min(0, frame.timestamp_ns // SECOND) if frame.timestamp_ns is not None else 0
        if frame.timestamp_ns is None:
            # A simple packet references interface zero in its section.
            if interfaces:
                _block(stream, 0x0A0D0D0A, struct.pack("<IHHq", 0x1A2B3C4D, 1, 0, -1))
                interfaces.clear()
            snap = len(frame.data)
            if not snap and frame.wire_length:
                raise ValueError("Cannot export a timestamp-free empty truncated frame")
        else:
            snap = MAX_FRAME
        key = (frame.link_type, frame.interface, epoch)
        if key not in interfaces:
            interfaces[key] = len(interfaces)
            options = _option(9, b"\x09") + _option(14, struct.pack("<q", epoch))
            if frame.interface:
                options += _option(2, frame.interface.encode("utf-8")[:1024])
            _block(stream, 1, struct.pack("<HHI", frame.link_type, 0, snap) + options + bytes(4))
        if frame.timestamp_ns is None:
            _block(stream, 3, struct.pack("<I", frame.wire_length) + frame.data)
            _block(stream, 0x0A0D0D0A, struct.pack("<IHHq", 0x1A2B3C4D, 1, 0, -1))
            interfaces.clear()
        else:
            ticks = frame.timestamp_ns - epoch * SECOND
            body = struct.pack(
                "<IIIII",
                interfaces[key],
                ticks >> 32,
                ticks & 0xFFFFFFFF,
                len(frame.data),
                frame.wire_length,
            )
            _block(stream, 6, body + frame.data)


def write_pcap(stream: IO[bytes], frames: Iterable[Frame]) -> None:
    iterator = iter(frames)
    first = next(iterator, None)
    link = first.link_type if first else 1
    stream.write(b"\x4d\x3c\xb2\xa1" + struct.pack("<HHIIII", 2, 4, 0, 0, MAX_FRAME, link))

    def record(frame: Frame) -> None:
        if frame.link_type != link:
            raise ValueError("Use PCAPNG for captures containing multiple link types")
        if frame.timestamp_ns is None or not 0 <= frame.timestamp_ns // SECOND <= 0xFFFFFFFF:
            raise ValueError("Use PCAPNG for frames without a representable PCAP timestamp")
        seconds, nanos = divmod(frame.timestamp_ns, SECOND)
        stream.write(struct.pack("<IIII", seconds, nanos, len(frame.data), frame.wire_length))
        stream.write(frame.data)

    if first is not None:
        record(first)
    for frame in iterator:
        record(frame)


def export_capture(path: Path, frames: Iterable[Frame]) -> None:
    with atomic_path(path) as temporary, temporary.open("wb") as stream:
        writer = write_pcap if path.suffix.casefold() == ".pcap" else write_pcapng
        writer(stream, frames)
