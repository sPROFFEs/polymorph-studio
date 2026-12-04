import io
import sqlite3
import struct
from contextlib import closing
from dataclasses import replace
from zlib import crc32

import pytest

from polymorph.backends.capture import export_capture, read_capture, read_stream, write_pcapng
from polymorph.backends.wireshark import command, display_matches, executable
from polymorph.core.capture_metadata import CaptureInterface, CaptureMetadata
from polymorph.core.decode import decode
from polymorph.core.frames import Span
from polymorph.core.sessions import Entry, load_session, save_session
from polymorph.core.validation import validate, with_data


def _pad(data):
    return data + bytes((-len(data)) % 4)


def _option(endian, code, payload):
    return struct.pack(endian + "HH", code, len(payload)) + _pad(payload)


def _block(endian, kind, body):
    size = 12 + len(body)
    return struct.pack(endian + "II", kind, size) + body + struct.pack(endian + "I", size)


def _section(endian, comment):
    return _block(
        endian,
        0x0A0D0D0A,
        struct.pack(endian + "IHHq", 0x1A2B3C4D, 1, 0, -1) + _option(endian, 1, comment),
    )


def _interface(endian):
    body = struct.pack(endian + "HHI", 1, 0, 2048)
    for code, payload in (
        (2, b"same-name"),
        (3, b"Bridge port"),
        (13, b"\x20"),
        (1, b"Interface note"),
    ):
        body += _option(endian, code, payload)
    return _block(endian, 1, body + bytes(4))


def _packet(endian, interface, data, options=b""):
    header = struct.pack(endian + "IIIII", interface, 0, 1000, len(data), len(data))
    return _block(endian, 6, header + _pad(data) + options)


def test_pcapng_metadata_and_source_interface_roundtrip(frames):
    data = frames[0].data
    flags = 0x1081
    options = (
        _option(">", 1, "nota número 1".encode())
        + _option(">", 1, b"second comment")
        + _option(">", 2, struct.pack(">I", flags))
        + _option(">", 4, struct.pack(">Q", (1 << 64) - 1))
    )
    raw = (
        _section(">", b"First section")
        + _interface(">")
        + _interface(">")
        + _packet(">", 1, data, options)
        + _packet(">", 0, data)
        + _packet(">", 1, data)
        + _section("<", b"Another section")
        + _interface("<")
        + _packet("<", 0, data)
    )
    original = tuple(read_stream(io.BytesIO(raw)))
    assert [frame.capture.interface.index for frame in original] == [1, 0, 1, 0]
    assert [frame.capture.interface.section.index for frame in original] == [0, 0, 0, 1]
    assert original[0].interface == original[1].interface == "same-name"
    assert original[0].capture.comments == ("nota número 1", "second comment")
    assert original[0].capture.flags == flags
    assert original[0].capture.dropped == (1 << 64) - 1
    assert original[0].capture.interface.description == "Bridge port"
    assert original[0].capture.interface.comments == ("Interface note",)

    output = io.BytesIO()
    write_pcapng(output, original)
    result = tuple(read_stream(io.BytesIO(output.getvalue())))
    assert [frame.capture.interface.index for frame in result] == [0, 1, 0, 0]
    for before, after in zip(original, result, strict=True):
        expected = replace(before.capture.interface, index=after.capture.interface.index)
        assert before.data == after.data
        assert before.timestamp_ns == after.timestamp_ns
        assert replace(before.capture, interface=expected) == after.capture


def test_reject_malformed_packet_options(frames):
    raw = _section("<", b"Valid section") + _interface("<")
    invalid = _option("<", 2, b"\x01")
    with pytest.raises(ValueError, match="Invalid PCAPNG option 2"):
        tuple(read_stream(io.BytesIO(raw + _packet("<", 0, frames[0].data, invalid))))


def test_bounds_interface_metadata_before_any_packet(monkeypatch):
    monkeypatch.setattr("polymorph.core.capture_metadata.MAX_CAPTURE_METADATA_BYTES", 200)
    raw = _section("<", b"Valid section") + _interface("<") * 3
    with pytest.raises(ValueError, match="Capture metadata exceeds"):
        tuple(read_stream(io.BytesIO(raw)))


def test_metadata_survives_session_and_workspace(tmp_path, frames):
    data = frames[0].data
    raw = _section("<", b"Session section") + _interface("<")
    options = (
        _option("<", 1, b"original comment")
        + _option("<", 2, struct.pack("<I", 0x01000081))
        + _option("<", 4, struct.pack("<Q", (1 << 63) + 71))
    )
    raw += _packet("<", 0, data, options) * 2
    originals = tuple(read_stream(io.BytesIO(raw)))
    working = bytes((data[0] ^ 1,)) + data[1:]
    notes = [Entry(frame, working, f"user note {frame.number}") for frame in originals]
    project = tmp_path / "notes.polymorph"
    save_session(project, notes, {})
    result = load_session(project)
    assert result.entries == notes
    assert result.entries[0].frame.capture.interface is result.entries[1].frame.capture.interface

    from polymorph.core.storage import WorkspaceLimits
    from polymorph.gui.workspace import capture_export_frames, read_workspace

    workspace = read_workspace(project, True, WorkspaceLimits(spool_memory_bytes=0))
    assert [row.entry.load() for row in workspace.rows] == notes
    exported = tuple(
        capture_export_frames(
            (row.entry for row in workspace.rows), working=False, include_notes=True
        )
    )
    assert exported[0].capture.comments == ("original comment", "user note 1")
    assert exported[0].capture.flags == 0x01000081
    modified = next(capture_export_frames([workspace.rows[0].entry], working=True))
    assert modified.data == working and modified.capture.flags == 0x81
    assert workspace.rows[0].entry.frame.capture.comments == ("original comment",)


def test_session_shares_equal_provenance_from_distinct_rows(tmp_path, frames):
    raw = _section("<", b"Original section") + _interface("<")
    raw += _packet("<", 0, frames[0].data) * 2
    originals = tuple(read_stream(io.BytesIO(raw)))
    project = tmp_path / "duplicate-provenance.polymorph"
    save_session(project, (Entry(frame) for frame in originals), {})
    with closing(sqlite3.connect(project)) as connection, connection:
        connection.execute(
            "INSERT INTO capture_sections SELECT 2,source_index,comments FROM capture_sections"
        )
        connection.execute(
            "INSERT INTO capture_interfaces "
            "SELECT 2,2,source_index,snap_length,description,comments,fcs_bits FROM capture_interfaces"
        )
        connection.execute("UPDATE frames SET capture_interface=2 WHERE number=2")

    first, second = (entry.frame for entry in load_session(project).entries)
    assert (first, second) == originals
    assert first.capture.interface is second.capture.interface


def test_ethernet_fcs_mapping_and_checksum(tmp_path, frames):
    original = frames[0]
    fcs = crc32(original.data).to_bytes(4, "little")
    assert len(fcs) == 4
    capture = CaptureMetadata(CaptureInterface(65535, fcs_bits=32))
    frame = replace(
        original, wire_length=original.wire_length + 4, data=original.data + fcs, capture=capture
    )
    assert frame.fcs_span == Span(len(original.data), 4)
    assert decode(frame).fields[-1].name == "frame.fcs"
    assert decode(frame).payload == decode(original).payload
    assert all(check.valid for check in validate(frame)[1])
    invalid = with_data(frame, frame.data[:-1] + bytes((frame.data[-1] ^ 1,)))
    assert validate(invalid)[1][-1].valid is False
    assert validate(invalid, True)[0] == frame.data
    partial = with_data(frame, frame.data[:-1])
    assert partial.fcs_span is None
    assert validate(partial)[1][-1].valid is None

    path = tmp_path / "fcs.pcap"
    export_capture(path, (frame,), allow_metadata_loss=True)
    loaded = next(read_capture(path))
    assert loaded.capture.fcs_bits == 32
    assert loaded.data == frame.data


@pytest.mark.skipif(executable("tshark") is None, reason="TShark unavailable")
def test_tshark_reads_exported_comments_and_fcs(tmp_path, frames):
    original = frames[0]
    checksum = crc32(original.data).to_bytes(4, "little")
    metadata = CaptureMetadata(CaptureInterface(65535, fcs_bits=32), ("preserved note",), 4 << 5)
    frame = replace(
        original,
        wire_length=original.wire_length + 4,
        data=original.data + checksum,
        capture=metadata,
    )
    path = tmp_path / "fcs.pcapng"
    export_capture(path, (frame,))
    result = command(
        "tshark",
        "-n",
        "-r",
        str(path),
        "-o",
        "eth.check_fcs:TRUE",
        "-T",
        "fields",
        "-e",
        "frame.comment",
        "-e",
        "eth.fcs.status",
    )
    assert result.strip().split("\t") == ["preserved note", "1"]
    assert display_matches((frame,), 'frame.comment == "preserved note"') == {frame.number}
