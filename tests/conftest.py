from pathlib import Path

import pytest
from scapy.all import ARP, IP, TCP, UDP, Dot1Q, Ether, IPv6, IPv6ExtHdrHopByHop, Raw
from scapy.layers.inet import IPOption_NOP

from polymorph.backends.capture import export_capture
from polymorph.core.frames import Frame


@pytest.fixture
def frames():
    packets = (
        Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02")
        / Dot1Q(vlan=25)
        / IP(src="192.0.2.10", dst="198.51.100.20", options=[IPOption_NOP()] * 4)
        / UDP(sport=55100, dport=8000)
        / Raw(b'{"sensor":"rack-4","temperature":23}'),
        Ether(src="02:00:00:00:00:02", dst="02:00:00:00:00:01")
        / IPv6(src="2001:db8:1::10", dst="2001:db8:2::20")
        / IPv6ExtHdrHopByHop()
        / TCP(sport=51512, dport=443, flags="PA", seq=992, ack=410)
        / Raw(b"engineering"),
        Ether(src="02:00:00:00:00:01", dst="ff:ff:ff:ff:ff:ff")
        / ARP(hwsrc="02:00:00:00:00:01", psrc="192.0.2.10", pdst="192.0.2.1"),
        Ether(src="02:00:00:00:00:02", dst="02:00:00:00:00:01")
        / Dot1Q(vlan=25)
        / IP(src="198.51.100.20", dst="192.0.2.10")
        / UDP(sport=8000, dport=55100)
        / Raw(b"ACK"),
    )
    return tuple(
        Frame(
            number, 1_798_900_000_000_000_000 + number * 123_458_833, 1, len(data), data, "sample0"
        )
        for number, packet in enumerate(packets, 1)
        if (data := bytes(packet))
    )


@pytest.fixture
def capture(tmp_path: Path, frames):
    path = tmp_path / "sample.pcapng"
    export_capture(path, frames)
    return path
