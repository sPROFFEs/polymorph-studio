"""Bounded PCAP/PCAPNG I/O. Live capture streams the same format from dumpcap."""

import struct
from collections.abc import Generator, Iterable, Iterator, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import IO

from polymorph.core.capture_metadata import (
    MAX_COMMENTS,
    CaptureInterface,
    CaptureMetadata,
    CaptureMetadataBudget,
    CaptureSection,
    option_text,
)
from polymorph.core.files import atomic_path
from polymorph.core.frames import MAX_FRAME, Frame

SECOND = 1_000_000_000
U32_MAX = (1 << 32) - 1
U64_MAX = (1 << 64) - 1
PCAP_FCS_PRESENT = 1 << 26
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


def read_capture(path: Path) -> Generator[Frame, None, None]:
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
    fcs_bits = (link >> 28) * 16 if link & PCAP_FCS_PRESENT else None
    provenance = CaptureMetadata(CaptureInterface(snap, fcs_bits=fcs_bits))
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
            capture=provenance,
        )


@dataclass(frozen=True, slots=True)
class _Interface:
    link: int
    resolution: int
    offset_ns: int
    name: str
    metadata: CaptureInterface


def _align(size: int) -> int:
    return (size + 3) & ~3


def _text_option(value: bytes) -> str:
    try:
        return value.decode("utf-8")
    except UnicodeDecodeError as error:
        raise ValueError("Invalid UTF-8 in PCAPNG metadata") from error


def _options(
    body: bytes,
    endian: str,
    pos: int,
    known: Mapping[int, int | None],
) -> tuple[tuple[str, ...], dict[int, bytes]]:
    comments: list[str] = []
    values: dict[int, bytes] = {}
    while pos < len(body):
        if len(body) - pos < 4:
            raise ValueError("Truncated PCAPNG option")
        code, size = struct.unpack_from(endian + "HH", body, pos)
        pos += 4
        if pos + _align(size) > len(body):
            raise ValueError("Invalid PCAPNG option size")
        if code == 0:
            if size:
                raise ValueError("Non-empty PCAPNG end-of-options marker")
            break
        if code == 1:
            if len(comments) >= MAX_COMMENTS:
                raise ValueError("Too many PCAPNG comments in one block")
            comments.append(_text_option(body[pos : pos + size]))
        elif code in known:
            expected = known[code]
            if (expected is not None and size != expected) or code in values:
                raise ValueError(f"Invalid PCAPNG option {code}")
            values[code] = body[pos : pos + size]
        pos += _align(size)
    return tuple(comments), values


def _interface(body: bytes, endian: str, section: CaptureSection, index: int) -> _Interface:
    if len(body) < 8:
        raise ValueError("Invalid PCAPNG interface block")
    link, _, snap = struct.unpack_from(endian + "HHI", body)
    comments, options = _options(body, endian, 8, {2: None, 3: None, 9: 1, 13: 1, 14: 8})
    exponent = options.get(9, b"\x06")[0]
    resolution = 2 ** (exponent & 127) if exponent & 128 else 10**exponent
    fcs = options[13][0] if 13 in options else None
    offset = int(struct.unpack(endian + "q", options[14])[0]) * SECOND if 14 in options else 0
    name = _text_option(options.get(2, b""))
    description = _text_option(options.get(3, b""))
    return _Interface(
        link,
        resolution,
        offset,
        name,
        CaptureInterface(snap, section, index, description, comments, fcs),
    )


def _pcapng(stream: IO[bytes], block_type: bytes) -> Iterator[Frame]:
    interfaces: list[_Interface] = []
    endian = ""
    number = 0
    section_index = -1
    section = CaptureSection(0)
    interface_budget = CaptureMetadataBudget()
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
            section_index += 1
            comments, _ = _options(body, endian, 16, {})
            section = CaptureSection(section_index, comments)
            interfaces.clear()
            interface_budget = CaptureMetadataBudget()
        elif kind == 1:
            if len(interfaces) >= 65536:
                raise ValueError("Too many PCAPNG interfaces")
            interface = _interface(body, endian, section, len(interfaces))
            interface_budget.add(interface.name, CaptureMetadata(interface.metadata))
            interfaces.append(interface)
        elif kind in (2, 3, 6):
            number += 1
            yield _ng_frame(kind, body, interfaces, endian, number)
        block_type = stream.read(4)


def _ng_frame(
    kind: int, body: bytes, interfaces: list[_Interface], endian: str, number: int
) -> Frame:
    header = 4 if kind == 3 else 20
    if len(body) < header:
        raise ValueError("Truncated PCAPNG packet header")
    ticks = dropped = flags = None
    comments: tuple[str, ...] = ()
    if kind == 3:
        wire = int(struct.unpack_from(endian + "I", body)[0])
        index = 0
        captured = wire
    else:
        layout = "HHIIII" if kind == 2 else "IIIII"
        values = struct.unpack_from(endian + layout, body)
        index = values[0]
        if kind == 2 and values[1] != 0xFFFF:
            dropped = values[1]
        high, low, captured, wire = values[-4:]
        ticks = high << 32 | low
    if index >= len(interfaces):
        raise ValueError("Unknown PCAPNG packet interface")
    interface = interfaces[index]
    snap = interface.metadata.snap_length or U32_MAX
    if kind == 3:
        captured = min(captured, snap)
    options_at = header + _align(captured)
    if captured > min(MAX_FRAME, wire, snap) or options_at > len(body):
        raise ValueError("Invalid PCAPNG captured length")
    if kind != 3:
        supported = {2: 4, 4: 8} if kind == 6 else {2: 4}
        comments, options = _options(body, endian, options_at, supported)
        if 2 in options:
            flags = int(struct.unpack(endian + "I", options[2])[0])
        if 4 in options:
            dropped = int(struct.unpack(endian + "Q", options[4])[0])
    timestamp = (
        None if ticks is None else ticks * SECOND // interface.resolution + interface.offset_ns
    )
    return Frame(
        number,
        timestamp,
        interface.link,
        wire,
        body[header : header + captured],
        interface.name,
        CaptureMetadata(interface.metadata, comments, flags, dropped),
    )


def _block(stream: IO[bytes], kind: int, body: bytes) -> None:
    size = 12 + _align(len(body))
    stream.write(struct.pack("<II", kind, size))
    stream.write(body)
    stream.write(bytes((-len(body)) % 4))
    stream.write(struct.pack("<I", size))


def _option(code: int, data: bytes) -> bytes:
    return struct.pack("<HH", code, len(data)) + data + bytes((-len(data)) % 4)


def _comment_options(comments: tuple[str, ...]) -> bytes:
    return b"".join(_option(1, option_text(comment)) for comment in comments)


def _with_end(options: bytes) -> bytes:
    return options + bytes(4) if options else b""


def _section_header(stream: IO[bytes], section: CaptureSection | None) -> None:
    comments = _comment_options(section.comments) if section else b""
    _block(stream, 0x0A0D0D0A, struct.pack("<IHHq", 0x1A2B3C4D, 1, 0, -1) + _with_end(comments))


InterfaceKey = tuple[int, str, CaptureInterface | None, int]


def _write_interface(
    stream: IO[bytes],
    key: InterfaceKey,
    epoch: int,
) -> None:
    link, name, interface, snap = key
    options = _option(9, b"\x09") + _option(14, struct.pack("<q", epoch))
    if name:
        options += _option(2, option_text(name))
    if interface is not None:
        if interface.description:
            options += _option(3, option_text(interface.description))
        if interface.fcs_bits is not None:
            options += _option(13, bytes((interface.fcs_bits,)))
        options += _comment_options(interface.comments)
    _block(stream, 1, struct.pack("<HHI", link, 0, snap) + _with_end(options))


def _write_packet(
    stream: IO[bytes],
    frame: Frame,
    interface_index: int,
    ticks: int,
) -> None:
    meta = frame.capture
    if frame.timestamp_ns is None:
        if meta.comments or meta.flags is not None or meta.dropped is not None:
            raise ValueError("PCAPNG simple packets cannot store per-packet options")
        _block(stream, 3, struct.pack("<I", frame.wire_length) + frame.data)
        return
    body = struct.pack(
        "<IIIII", interface_index, ticks >> 32, ticks & U32_MAX, len(frame.data), frame.wire_length
    )
    options = _comment_options(meta.comments)
    if meta.flags is not None:
        options += _option(2, struct.pack("<I", meta.flags))
    if meta.dropped is not None:
        options += _option(4, struct.pack("<Q", meta.dropped))
    padding = bytes(_align(len(frame.data)) - len(frame.data))
    _block(stream, 6, body + frame.data + padding + _with_end(options))


def write_pcapng(stream: IO[bytes], frames: Iterable[Frame]) -> None:
    interfaces: dict[InterfaceKey, list[tuple[int, int]]] = {}
    section: CaptureSection | None = None
    started = False
    count = 0
    for frame in frames:
        interface = frame.capture.interface
        provenance = interface.section if interface else None
        timestamp = frame.timestamp_ns
        if not started or provenance != section:
            _section_header(stream, provenance)
            section, started = provenance, True
            interfaces.clear()
            count = 0
        snap = interface.snap_length if interface else MAX_FRAME
        if timestamp is None and min(frame.wire_length, snap or U32_MAX) != len(frame.data):
            snap = len(frame.data)
            if not snap:
                raise ValueError("Cannot export a timestamp-free empty truncated frame")
        key = (frame.link_type, frame.interface, interface, snap)
        candidate = None
        for index, epoch in interfaces.get(key, ()):
            if timestamp is None:
                if index == 0:
                    candidate = (index, 0)
                    break
            else:
                ticks = timestamp - epoch * SECOND
                if 0 <= ticks <= U64_MAX:
                    candidate = (index, ticks)
                    break
        if candidate is None:
            # A Simple Packet Block references interface zero in its section.
            if (timestamp is None and count) or count >= 65536:
                _section_header(stream, section)
                interfaces.clear()
                count = 0
            epoch = min(0, timestamp // SECOND) if timestamp is not None else 0
            _write_interface(stream, key, epoch)
            interfaces.setdefault(key, []).append((count, epoch))
            candidate = (count, timestamp - epoch * SECOND if timestamp is not None else 0)
            count += 1
        _write_packet(stream, frame, *candidate)
    if not started:
        _section_header(stream, None)


def pcap_omits_metadata(
    name: str,
    metadata: CaptureMetadata,
    first_interface: CaptureInterface | None,
) -> bool:
    interface = metadata.interface
    return bool(
        name
        or metadata.comments
        or metadata.dropped is not None
        or (metadata.flags is not None and metadata.flags & ~0x1E0)
        or (
            interface
            and (
                interface.description
                or interface.comments
                or (
                    interface.section
                    and (interface.section.comments or interface != first_interface)
                )
            )
        )
    )


def write_pcap(
    stream: IO[bytes],
    frames: Iterable[Frame],
    *,
    allow_metadata_loss: bool = False,
) -> None:
    iterator = iter(frames)
    first = next(iterator, None)
    link = first.link_type if first else 1
    fcs = first.capture.fcs_bits if first else None
    layout = link
    if fcs is not None:
        if fcs % 16 or fcs > 240:
            raise ValueError("Use PCAPNG for FCS sizes outside PCAP's 16-bit word fields")
        layout |= PCAP_FCS_PRESENT | ((fcs // 16) << 28)
    stream.write(b"\x4d\x3c\xb2\xa1" + struct.pack("<HHIIII", 2, 4, 0, 0, MAX_FRAME, layout))

    primary_interface = first.capture.interface if first else None

    def record(frame: Frame) -> None:
        if frame.link_type != link:
            raise ValueError("Use PCAPNG for captures containing multiple link types")
        if frame.capture.fcs_bits != fcs:
            raise ValueError("Use PCAPNG for captures containing different FCS sizes")
        if not allow_metadata_loss and pcap_omits_metadata(
            frame.interface, frame.capture, primary_interface
        ):
            raise ValueError(
                "PCAP would omit capture metadata. Use PCAPNG or explicitly allow metadata loss."
            )
        if frame.timestamp_ns is None or not 0 <= frame.timestamp_ns // SECOND <= U32_MAX:
            raise ValueError("Use PCAPNG for frames without a representable PCAP timestamp")
        seconds, nanos = divmod(frame.timestamp_ns, SECOND)
        stream.write(struct.pack("<IIII", seconds, nanos, len(frame.data), frame.wire_length))
        stream.write(frame.data)

    if first is not None:
        record(first)
    for frame in iterator:
        record(frame)


def export_capture(
    path: Path,
    frames: Iterable[Frame],
    *,
    allow_metadata_loss: bool = False,
) -> None:
    with atomic_path(path) as temporary, temporary.open("wb") as stream:
        if path.suffix.casefold() == ".pcap":
            write_pcap(stream, frames, allow_metadata_loss=allow_metadata_loss)
        else:
            write_pcapng(stream, frames)
