import os

import pytest

from polymorph.backends.wireshark import (
    PassiveCapture,
    display_matches,
    dissect,
    dissect_in_context,
    executable,
)
from polymorph.core.templates import fields_in


@pytest.mark.skipif(executable("tshark") is None, reason="TShark unavailable")
def test_tshark_filtering_and_pdml(frames):
    matches = display_matches(frames, "udp.dstport == 8000")
    assert matches == {1}
    with pytest.raises(RuntimeError, match="tshark"):
        display_matches(frames, "udp.dstport ==")
    details = list(fields_in(dissect(frames[0])))
    node = next(node for node in details if node.name == "udp.dstport")
    assert node.span is not None and node.span.start == 44
    context = list(fields_in(dissect_in_context(frames, frames[0].number)))
    assert any(node.name == "udp.dstport" and node.value == "8000" for node in context)
    assert all(node.span is None for node in context)


@pytest.mark.skipif(os.name == "nt", reason="Uses a local POSIX helper script")
def test_passive_capture_reaps_helper(monkeypatch, tmp_path, capture):
    tool = tmp_path / "dumpcap"
    tool.write_text(
        "#!/usr/bin/env python3\n"
        "import pathlib, sys, time\n"
        "if '-D' in sys.argv:\n"
        "    print('1. sample (Synthetic fixture)')\n"
        "else:\n"
        f"    sys.stdout.buffer.write(pathlib.Path({str(capture)!r}).read_bytes())\n"
        "    sys.stdout.buffer.flush()\n"
        "    time.sleep(20)\n"
    )
    tool.chmod(0o755)
    monkeypatch.setattr("polymorph.backends.wireshark.executable", lambda _: str(tool))
    runner = PassiveCapture(("sample",), "udp")
    result = []

    def on_frame(frame):
        result.append(frame)
        runner.stop()

    runner.run(on_frame)
    assert [frame.number for frame in result] == [1]
    assert runner.process is None


@pytest.mark.skipif(os.name == "nt", reason="Uses a local POSIX helper script")
def test_capture_permission_failure_is_reported(monkeypatch, tmp_path):
    tool = tmp_path / "dumpcap"
    tool.write_text(
        "#!/usr/bin/env python3\n"
        "import sys\n"
        "if '-D' in sys.argv:\n"
        "    print('1. sample')\n"
        "else:\n"
        "    sys.stderr.write('Permission denied opening sample interface\\n')\n"
        "    sys.exit(1)\n"
    )
    tool.chmod(0o755)
    monkeypatch.setattr("polymorph.backends.wireshark.executable", lambda _: str(tool))
    runner = PassiveCapture(("sample",), "udp")
    with pytest.raises(RuntimeError, match="Permission denied"):
        runner.run(lambda _: pytest.fail("The helper cannot produce a frame without permissions."))
    assert runner.process is None


@pytest.mark.skipif(executable("tshark") is None, reason="TShark unavailable")
def test_capture_context_includes_reassembled_http():
    from scapy.all import IP, TCP, Ether, Raw

    from polymorph.core.frames import Frame

    client = "192.0.2.10"
    server = "198.51.100.40"

    def segment(src, dst, sport, dport, seq, ack, flags, body=b""):
        packet = (
            Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02")
            / IP(src=src, dst=dst)
            / TCP(sport=sport, dport=dport, seq=seq, ack=ack, flags=flags)
        )
        return bytes(packet / Raw(body)) if body else bytes(packet)

    first = b"GET /example HTTP/1.1\r\nHo"
    second = b"st: example.com\r\n\r\n"
    packets = (
        segment(client, server, 55101, 80, 100, 0, "S"),
        segment(server, client, 80, 55101, 500, 101, "SA"),
        segment(client, server, 55101, 80, 101, 501, "A"),
        segment(client, server, 55101, 80, 101, 501, "PA", first),
        segment(client, server, 55101, 80, 101 + len(first), 501, "PA", second),
    )
    frames = tuple(
        Frame(index * 10, index * 1_000_000, 1, len(data), data)
        for index, data in enumerate(packets, 1)
    )
    fields = tuple(fields_in(dissect_in_context(frames, 50)))
    assert any(node.name == "http.request.method" and node.value == "GET" for node in fields)
    assert any(
        node.name == "tcp.reassembled.length" and int(node.value) == len(first + second)
        for node in fields
    )
    assert all(node.span is None for node in fields)
    references = {node.related_frame for node in fields if node.name == "tcp.segment"}
    assert 40 in references
    assert references <= {40, 50}


@pytest.mark.skipif(executable("tshark") is None, reason="TShark unavailable")
@pytest.mark.parametrize("version", [4, 6])
def test_context_links_reassembled_ip_fragments_by_original_frame_number(version):
    from scapy.all import IP, UDP, IPv6, IPv6ExtHdrFragment, fragment, fragment6

    from polymorph.core.frames import Frame

    payload = UDP(sport=43000, dport=8000) / bytes(range(40))
    if version == 4:
        packets = fragment(IP(src="192.0.2.1", dst="192.0.2.2") / payload, fragsize=16)
        name = "ip.fragment"
    else:
        ipv6 = IPv6(src="2001:db8::1", dst="2001:db8::2") / IPv6ExtHdrFragment(id=9)
        packets = fragment6(ipv6 / payload, 64)
        name = "ipv6.fragment"
    frames = [
        Frame(20 * index, index * 1_000_000, 101, len(data), data)
        for index, packet in enumerate(packets, 1)
        if (data := bytes(packet))
    ]
    fields = tuple(fields_in(dissect_in_context(frames, frames[-1].number)))
    assert {node.related_frame for node in fields if node.name == name} == {
        frame.number for frame in frames
    }
    assert all(node.span is None for node in fields)
