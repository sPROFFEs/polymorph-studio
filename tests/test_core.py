import io
import json
import sqlite3
import struct
from contextlib import closing
from dataclasses import replace

import pytest

from polymorph.backends.capture import export_capture, read_capture, read_stream, write_pcapng
from polymorph.core.analysis import conversations, inspect_payload
from polymorph.core.capture_metadata import CaptureInterface, CaptureMetadata
from polymorph.core.decode import decode
from polymorph.core.editing import WorkingCopy, encode_value, field_value
from polymorph.core.expressions import integer_expression
from polymorph.core.frames import Frame, Span
from polymorph.core.functions import run_source
from polymorph.core.rules import compile_rules, field_values
from polymorph.core.sessions import Entry, load_session, save_session
from polymorph.core.templates import ProtocolTemplate, fields_in, from_fields
from polymorph.core.validation import validate, with_data


def test_pcapng_roundtrip(capture, frames):
    actual = tuple(read_capture(capture))
    assert tuple(replace(frame, capture=CaptureMetadata()) for frame in actual) == frames
    assert {frame.capture.interface.index for frame in actual} == {0}


def test_classic_pcap_and_failed_export_is_atomic(tmp_path, frames):
    target = tmp_path / "sample.pcap"
    with pytest.raises(ValueError, match="omit capture metadata"):
        export_capture(target, frames)
    assert not target.exists()
    export_capture(target, frames, allow_metadata_loss=True)
    metadata = CaptureMetadata(CaptureInterface(1 << 20))
    assert tuple(read_capture(target)) == tuple(
        replace(frame, interface="", capture=metadata) for frame in frames
    )
    before = target.read_bytes()
    with pytest.raises(ValueError, match="multiple link"):
        export_capture(
            target, (frames[0], replace(frames[1], link_type=101)), allow_metadata_loss=True
        )
    assert target.read_bytes() == before


def test_mixed_link_types_signed_timestamps_and_spb(frames):
    sample = (
        frames[0],
        Frame(2, None, 101, 48, b"\x45" + bytes(22), "raw"),
        replace(frames[1], number=3, timestamp_ns=-12, interface="cooked"),
    )
    stream = io.BytesIO()
    write_pcapng(stream, sample)
    stream.seek(0)
    assert (
        tuple(replace(frame, capture=CaptureMetadata()) for frame in read_stream(stream)) == sample
    )


def test_big_endian_pcap():
    source = b"\xa1\xb2\xc3\xd4" + struct.pack(">HHIIII", 2, 4, 0, 0, 65535, 101)
    source += struct.pack(">IIII", 10, 123, 1, 15) + b"\x45"
    metadata = CaptureMetadata(CaptureInterface(65535))
    assert tuple(read_stream(io.BytesIO(source))) == (
        Frame(1, 10_000_123_000, 101, 15, b"\x45", capture=metadata),
    )


@pytest.mark.parametrize("cut", [1, 9, 29, 59, -1])
def test_corrupt_pcapng_rejected(capture, cut):
    with pytest.raises(ValueError):
        tuple(read_stream(io.BytesIO(capture.read_bytes()[:cut])))


def test_offsets_vlan_ipv4_options_and_ipv6_extensions(frames):
    udp = {node.name: node for node in fields_in(decode(frames[0]).fields)}
    assert udp["vlan.id"].span == Span(14, 2)
    assert udp["ip"].span == Span(18, 24)
    assert udp["udp.dstport"].span == Span(44, 2)
    assert udp["udp.dstport"].value == "8000"
    assert udp["data"].span == Span(50, len(frames[0].data) - 50)
    tcp = {node.name: node for node in fields_in(decode(frames[1]).fields)}
    assert tcp["ipv6.ext"].span == Span(54, 8)
    assert tcp["tcp"].span == Span(62, 20)
    fragmented = bytearray(frames[0].data)
    fragmented[24:26] = b"\x20\x00"
    assert "fragment" in decode(with_data(frames[0], bytes(fragmented))).info
    assert decode(with_data(frames[0], bytes(fragmented))).source_port is None


def test_checksum_validation_and_repair(frames):
    for frame in frames[:2]:
        unchanged, checks = validate(frame)
        assert unchanged == frame.data
        assert all(check.valid for check in checks)
        changed = frame.data[:-1] + bytes([frame.data[-1] ^ 16])
        assert validate(with_data(frame, changed))[1][-1].valid is False
        repaired, checks = validate(with_data(frame, changed), True)
        assert all(check.valid for check in checks)
        assert repaired[-1] == changed[-1]
        assert all(check.valid for check in validate(with_data(frame, repaired))[1])
    truncated = replace(frames[0], data=frames[0].data[:52])
    assert validate(truncated)[1][-1].valid is None


def test_edit_isolated_endianness_and_mask():
    original = b"\x90\x12\xff"
    working = WorkingCopy(original)
    raw = encode_value("5", original[:1], "uint", mask=0b101)
    assert raw == b"\x95"
    working.replace(Span(0, 1), raw, "flags")
    working.replace(Span(1, 2), encode_value("0x1234", original[1:], "uint", "little"))
    assert working.data == b"\x95\x34\x12"
    assert original == b"\x90\x12\xff"
    assert field_value(working.data[1:], "uint", "little") == str(0x1234)
    working.undo()
    assert working.data == b"\x95\x12\xff"
    working.redo()
    working.restore(Span(0, 1), mask=0b100)
    assert working.data[0] == 0x91
    with pytest.raises(ValueError):
        encode_value("2", original[:1], "uint", mask=0b101)
    with pytest.raises(ValueError):
        working.replace(Span(3, 1), b"x")


def test_dynamic_protocol_and_generation(frames):
    source = json.dumps(
        {
            "version": 1,
            "name": "TLV",
            "layers": [
                {
                    "name": "Private",
                    "fields": [
                        {
                            "name": "length",
                            "offset": 0,
                            "size": 2,
                            "type": "uint",
                            "endian": "little",
                        },
                        {"name": "payload", "offset": "2", "size": "length - 1", "type": "text"},
                        {
                            "name": "type",
                            "offset": "1 + length",
                            "size": 1,
                            "type": "uint",
                            "enum": {"7": "stop"},
                        },
                    ],
                }
            ],
        }
    )
    protocol = ProtocolTemplate.from_json(source)
    result = protocol.apply(b"\x04\x00hey\x07")[0].children
    assert result[1].value == "hey"
    assert result[1].span == Span(2, 3)
    assert result[2].value == "7 (stop)"
    with pytest.raises(ValueError, match="outside"):
        protocol.apply(b"\x05\x00hey")
    generated = from_fields("VLAN sample", decode(frames[0]).fields)
    assert len(ProtocolTemplate.from_json(generated).apply(frames[0].data)) >= 4


@pytest.mark.parametrize(
    "source", ["__import__('os')", "this.__class__.__mro__", "2**64", "[2][0]", "True"]
)
def test_expression_rejects_code(source):
    with pytest.raises(ValueError):
        integer_expression(source, {"length"})


def test_expression_handles_arithmetic_errors():
    assert integer_expression("3 + this.len_bytes // 2", {"len_bytes"})({"len_bytes": 4}) == 5
    with pytest.raises(ValueError, match="zero"):
        integer_expression("1 // size", {"size"})({"size": 0})


def test_rules_type_matches_and_priorities(frames):
    source = json.dumps(
        {
            "version": 1,
            "rules": [
                {"name": "broad", "priority": 1, "match": {"field": "ip", "op": "exists"}},
                {
                    "name": "service",
                    "priority": 4,
                    "match": {
                        "all": [
                            {"field": "udp.dstport", "op": "eq", "value": 8000},
                            {
                                "any": [
                                    {"field": "vlan.id", "op": "gt", "value": 3},
                                    {"field": "ip.dst", "op": "eq", "value": "198.51.100.20"},
                                ]
                            },
                        ]
                    },
                },
            ],
        }
    )
    rules = compile_rules(source)
    assert [rule.name for rule in rules] == ["service", "broad"]
    first = field_values(frames[0].data, decode(frames[0]).fields)
    second = field_values(frames[1].data, decode(frames[1]).fields)
    assert all(rule.match(first) and not rule.match(second) for rule in rules)
    with pytest.raises(ValueError, match="unsupported"):
        compile_rules(source.replace('"value": 3', '"value": "three"'))


def test_session_roundtrip_migration_and_corruption(tmp_path, frames):
    path = tmp_path / "work.polymorph"
    working = frames[0].data[:-1] + b"\x00"
    entries = [Entry(frames[0], working, "Observe", 3, ("Edit",)), Entry(frames[1])]
    metadata = {"functions": {"test": "raise Exception('import must never execute this')"}}
    save_session(path, entries, metadata)
    session = load_session(path)
    assert session.entries == entries and session.metadata == metadata
    with closing(sqlite3.connect(path)) as connection, connection:
        connection.execute("PRAGMA user_version=2")
        connection.execute("ALTER TABLE frames DROP COLUMN capture_interface")
        connection.execute("ALTER TABLE frames DROP COLUMN capture_options")
        connection.execute("DROP TABLE capture_interfaces")
        connection.execute("DROP TABLE capture_sections")
    assert load_session(path).entries == entries
    with closing(sqlite3.connect(path)) as connection, connection:
        connection.execute("PRAGMA user_version=1")
        connection.execute("ALTER TABLE frames DROP COLUMN history")
    assert load_session(path).entries[0].history == ()
    path.write_bytes(b"not SQLite")
    with pytest.raises(ValueError, match="Invalid"):
        load_session(path)


def test_payload_and_bidirectional_conversations(frames):
    parsed = inspect_payload(b'{"hello": true}')
    assert parsed["JSON (parsed)"] and "Shannon" in parsed["Summary"]
    assert inspect_payload("<tag>value</tag>".encode())["XML (parsed)"]
    assert "XML (parsed)" not in inspect_payload(b'<!DOCTYPE a [<!ENTITY x "x">]><a>&x;</a>')
    entries = conversations((frame, decode(frame)) for frame in frames)
    udp = next(entry for entry in entries if entry.protocol == "UDP")
    assert (udp.packets_ab, udp.packets_ba) == (1, 1)


def test_explicit_python_execution():
    assert run_source("def analyze(packet):\n    return packet.hex()\n", b"ABC") == (
        True,
        "'414243'\n",
    )
    ok, output = run_source("def analyze(packet):\n    raise ValueError('bad packet')\n", b"")
    assert not ok and "bad packet" in output


def test_classic_layout_migration_ignores_function_records():
    from polymorph.core.templates import import_classic

    legacy = {
        "Name": "Classic length-prefixed body",
        "Functions": {"untrusted": "serialized bytes"},
        "layers": [
            {
                "name": "binary",
                "fields": [
                    {"name": "body", "slice": "slice(2, 5, None)", "type": 3},
                    {"name": "header.len", "slice": "slice(0, 2, None)", "type": 1},
                ],
                "structs": {"body": {"fdeps": ["header.len"], "sb": "2", "exp": "this.header_len"}},
            }
        ],
    }
    source = import_classic(json.dumps(legacy))
    assert "untrusted" not in source
    parsed = ProtocolTemplate.from_json(source).apply(b"\x03\x00abc")
    assert [field.span for field in parsed[0].children] == [Span(0, 2), Span(2, 3)]
    legacy["layers"][0]["fields"][0]["slice"] = "__import__('os')"
    with pytest.raises(ValueError, match="classic slice"):
        import_classic(json.dumps(legacy))


def test_tcp_direction_reports_gaps_and_overlap():
    from scapy.all import IP, TCP, Ether, Raw

    from polymorph.core.analysis import tcp_stream

    source, destination = ("192.0.2.10", 1234), ("192.0.2.20", 80)
    frames = []
    for number, (sequence, body) in enumerate(((110, b"aa"), (100, b"hello"), (103, b"lP!")), 1):
        wire = bytes(
            Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02")
            / IP(src=source[0], dst=destination[0])
            / TCP(sport=source[1], dport=destination[1], flags="A", seq=sequence)
            / Raw(body)
        )
        frames.append(Frame(number, None, 1, len(wire), wire))
    preview = tcp_stream(frames, source, destination)
    assert preview.chunks == ((-10, b"hello!"), (0, b"aa"))
    assert (preview.gaps, preview.overlap_bytes, preview.conflicting_bytes) == (4, 2, 1)
    assert [
        (part.offset, part.chunk_index, part.frame_number) for part in preview.contributions
    ] == [(-10, 0, 2), (-5, 0, 3), (0, 1, 1)]
    assert [
        part.span.read(frames[part.frame_number - 1].data) for part in preview.contributions
    ] == [b"hello", b"!", b"aa"]
    assert preview.contributions[1].span == Span(56, 1)
    limited = tcp_stream(frames, source, destination, limit=1)
    assert limited.clipped and limited.chunks == ((-10, b"h"),)


def test_tcp_direction_handles_sequence_wrap_and_ambiguous_ranges():
    from scapy.all import IP, TCP, Raw

    from polymorph.core.analysis import tcp_stream

    source, destination = ("192.0.2.10", 1234), ("192.0.2.20", 80)

    def frame(number, sequence, flags, body):
        data = bytes(
            IP(src=source[0], dst=destination[0])
            / TCP(sport=source[1], dport=destination[1], flags=flags, seq=sequence)
            / Raw(body)
        )
        return Frame(number, None, 228, len(data), data)

    before_wrap = frame(2, 0xFFFFFFFE, "S", b"x")
    after_wrap = frame(1, 0, "A", b"y")
    preview = tcp_stream((after_wrap, before_wrap), source, destination)
    assert preview.chunks == ((-1, b"xy"),)
    assert [item.frame_number for item in preview.contributions] == [2, 1]
    with pytest.raises(ValueError, match="too wide"):
        tcp_stream((after_wrap, frame(3, 0x80000000, "A", b"z")), source, destination)


def test_python_output_cap():
    ok, output = run_source("def analyze(packet):\n    print('x' * 200_000)\n", b"")
    assert not ok
    assert output.endswith("Output limit exceeded.\n")


def test_workspace_spool_isolation_and_limits(frames):
    from concurrent.futures import ThreadPoolExecutor

    from polymorph.core.storage import FrameStore, WorkspaceLimitError, WorkspaceLimits

    limits = WorkspaceLimits(frames=2, total_bytes=1024, working_bytes=0, spool_memory_bytes=0)
    store = FrameStore(limits)
    first, second = [store.add(frame) for frame in frames[:2]]
    with ThreadPoolExecutor(4) as readers:
        results = list(readers.map(lambda reference: reference.load(), [first, second] * 40))
    assert results == list(frames[:2]) * 40
    with pytest.raises(WorkspaceLimitError, match="frame limit"):
        store.add(frames[2])
    with pytest.raises(WorkspaceLimitError, match="Working copy"):
        limits.check(2, 100, 1)
    assert first.load() == frames[0]


def test_protocol_samples_distinguish_moving_fields_and_missing_bytes():
    from polymorph.core.sample_layout import compare_layout

    template = ProtocolTemplate.from_json(
        json.dumps(
            {
                "version": 1,
                "name": "Sized field",
                "layers": [
                    {
                        "name": "Private",
                        "fields": [
                            {"name": "size", "offset": 0, "size": 1, "type": "uint"},
                            {"name": "body", "offset": 1, "size": "size"},
                            {
                                "name": "flag",
                                "offset": "1 + size",
                                "size": 1,
                                "type": "uint",
                                "mask": 1,
                            },
                        ],
                    }
                ],
            }
        )
    )
    data = [(7, b"\x02ab\x80"), (12, b"\x03aXc\x40"), (15, b"\x04x")]
    report = compare_layout(
        template, (Frame(number, None, 1, len(payload), payload) for number, payload in data)
    )
    assert report.valid_samples == 2 and report.reference_number == 7
    assert report.samples[-1].error and "body" in report.samples[-1].error
    size, body, flag = report.fields
    assert size.value_changed and not size.first_offset
    assert (body.min_size, body.max_size) == (2, 3)
    assert (flag.first_offset, flag.last_offset) == (3, 4)
    assert flag.bytes_changed and not flag.value_changed
    assert [(region.span.start, region.span.size, region.status) for region in report.regions] == [
        (0, 1, "different"),
        (1, 1, "same"),
        (2, 2, "different"),
        (4, 1, "missing"),
    ]


def test_protocol_preview_clips_values_and_keeps_distinct_layers():
    from polymorph.core.sample_layout import REGION_LIMIT, compare_layout

    definition = ProtocolTemplate.from_json(
        json.dumps(
            {
                "version": 1,
                "name": "Repeated layers",
                "layers": [
                    {"name": "Tag", "fields": [{"name": "header", "offset": 0, "size": 1}]},
                    {
                        "name": "Tag",
                        "fields": [
                            {"name": "body", "offset": 1, "size": REGION_LIMIT, "type": "text"}
                        ],
                    },
                ],
            }
        )
    )
    data = b"\x00" + "é".encode() + b"x" * (REGION_LIMIT - 2)
    result = definition.apply(data, preview_bytes=1)
    assert [layer.label for layer in result] == ["Tag", "Tag"]
    assert result[1].children[0].value == " …"
    assert result[1].children[0].span == Span(1, REGION_LIMIT)
    with pytest.raises(ValueError, match="body"):
        definition.apply(data[:-1] + b"\xff", preview_bytes=1)
    report = compare_layout(definition, (Frame(1, None, 1, len(data), data),))
    assert report.covered_bytes == REGION_LIMIT and report.clipped
    assert report.regions[0].status == "reference"


def test_rename_updates_exact_integer_references():
    from polymorph.core.templates import update_field_references

    document = {
        "version": 1,
        "name": "Length",
        "layers": [
            {
                "name": "Fields",
                "fields": [
                    {"name": "new_length", "offset": 0, "size": 1, "type": "uint"},
                    {"name": "length_suffix", "offset": 1, "size": 1, "type": "uint"},
                    {"name": "data", "offset": "1 + this.length", "size": "length_suffix"},
                ],
            }
        ],
    }
    update_field_references(document, "length", "new_length")
    assert document["layers"][0]["fields"][2]["size"] == "length_suffix"
    fields = ProtocolTemplate.from_json(json.dumps(document)).apply(b"\x01\x01X")
    assert fields[0].children[-1].span == Span(2, 1)
