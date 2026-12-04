import json
import sys
from dataclasses import replace
from ipaddress import ip_address

from scapy.all import BOOTP, DHCP, IP, UDP, Dot1Q, Ether, IPv6
from scapy.layers.inet6 import ICMPv6ND_RA, ICMPv6NDOptRDNSS, IPv6ExtHdrFragment

from polymorph.backends.capture import export_capture
from polymorph.cli import main
from polymorph.core.capture_metadata import CaptureInterface, CaptureMetadata, CaptureSection
from polymorph.core.frames import Frame, Span
from polymorph.core.provisioning_audit import audit_provisioning, observe_provisioning

SERVER_MAC = "02:00:00:00:00:01"
CLIENT_MAC = "02:00:00:00:00:02"
SERVER = "192.0.2.2"


def fixture_frame(number, packet, interface=0):
    data = bytes(packet)
    capture = CaptureMetadata(CaptureInterface(65535, CaptureSection(0), interface))
    return Frame(number, number * 1_000_000_000, 1, len(data), data, "fixture", capture)


def dhcp_frame(
    number,
    *,
    gateway="192.0.2.1",
    dns=("192.0.2.53",),
    kind="offer",
    vlan=10,
    interface=0,
    relay=None,
    extra=(),
    udp_checksum=None,
):
    destination = relay or "255.255.255.255"
    packet = (
        Ether(src=SERVER_MAC, dst=CLIENT_MAC)
        / Dot1Q(vlan=vlan)
        / IP(src=SERVER, dst=destination)
        / UDP(sport=67, dport=67 if relay else 68, chksum=udp_checksum)
        / BOOTP(op=2, yiaddr="192.0.2.40", giaddr=relay or "0.0.0.0")
        / DHCP(
            options=[
                ("message-type", kind),
                ("server_id", SERVER),
                ("router", gateway),
                ("name_server", *dns),
                *extra,
                "end",
            ]
        )
    )
    return fixture_frame(number, packet, interface)


def router_frame(
    number,
    *,
    router="fe80::1",
    router_lifetime=1800,
    dns_lifetime=900,
    hop=255,
    option_length=None,
    fragment=False,
):
    packet = Ether(src=SERVER_MAC, dst="33:33:00:00:00:01") / IPv6(
        src=router, dst="ff02::1", hlim=hop
    )
    if fragment:
        packet /= IPv6ExtHdrFragment(id=90)
    packet /= ICMPv6ND_RA(routerlifetime=router_lifetime)
    packet /= ICMPv6NDOptRDNSS(len=option_length, dns=["2001:db8::53"], lifetime=dns_lifetime)
    return fixture_frame(number, packet)


def test_dhcp_offers_show_original_values_and_separate_relay_and_capture_scopes():
    dns = ("192.0.2.53", "198.51.100.53")
    frames = (
        dhcp_frame(1, dns=dns),
        dhcp_frame(2, dns=dns, udp_checksum=0),
        dhcp_frame(3),
        dhcp_frame(4, kind="ack"),
        dhcp_frame(5, vlan=20),
        dhcp_frame(6, interface=1),
        dhcp_frame(7, relay="192.0.2.254"),
        dhcp_frame(8, relay="198.51.100.254"),
    )
    report = audit_provisioning(frames)
    assert report.examined == report.observed == 8
    first, changed, *separate = report.configurations
    assert (first.first.frame, first.last.frame, first.count) == (1, 2, 2)
    assert first.scope.vlan == (10,) and first.last.kind == "dhcp_offer"
    assert first.last.advertiser == SERVER
    assert [item.address for item in first.last.addresses] == ["192.0.2.1", *dns]
    for item in first.last.addresses:
        assert item.span.read(frames[1].data) == ip_address(item.address).packed
    assert changed.earlier is not None and changed.earlier.frame == 1
    assert separate[0].last.kind == "dhcp_ack"
    assert separate[-2].last.relay == "192.0.2.254"
    assert separate[-1].last.relay == "198.51.100.254"
    assert all(item.earlier is None for item in separate)


def test_dhcp_skips_bad_checksum_truncation_and_ambiguous_options():
    frame = dhcp_frame(1)
    broken = bytearray(frame.data)
    broken[44] ^= 0x80
    assert observe_provisioning(replace(frame, data=bytes(broken))) is None
    assert observe_provisioning(replace(frame, data=frame.data[:-1])) is None
    assert observe_provisioning(dhcp_frame(1, extra=(("router", "192.0.2.20"),))) is None
    assert observe_provisioning(dhcp_frame(1, extra=((52, b"\x01"),))) is None
    assert observe_provisioning(dhcp_frame(1, kind="nak")) is None


def test_dhcp_uses_classless_default_routes_when_option_is_present():
    default = b"\x00" + ip_address("192.0.2.254").packed
    prefix_route = b"\x18\xc6\x33\x64" + ip_address("192.0.2.20").packed
    frame = dhcp_frame(1, extra=((121, default + prefix_route),))
    _, observation = observe_provisioning(frame)
    assert [item.address for item in observation.addresses] == ["192.0.2.254", "192.0.2.53"]
    assert observation.addresses[0].span.read(frame.data) == ip_address("192.0.2.254").packed
    _, observation = observe_provisioning(dhcp_frame(1, extra=((121, prefix_route),)))
    assert [item.role for item in observation.addresses] == ["dns"]
    assert observe_provisioning(dhcp_frame(1, extra=((121, prefix_route[:-1]),))) is None


def test_ipv6_lifetimes_and_withdrawals_have_separate_evidence():
    frames = (router_frame(1), router_frame(2, router_lifetime=0, dns_lifetime=0))
    report = audit_provisioning(frames)
    first, withdrawn = report.configurations
    assert first.last.kind == "ipv6_ra" and first.last.advertiser == "fe80::1"
    gateway, dns = first.last.addresses
    assert (gateway.role, gateway.lifetime_seconds, gateway.span) == ("gateway", 1800, Span(60, 2))
    assert (dns.role, dns.address, dns.lifetime_seconds) == ("dns", "2001:db8::53", 900)
    assert dns.span.read(frames[0].data) == ip_address(dns.address).packed
    assert all(item.withdrawn for item in withdrawn.last.addresses)
    assert withdrawn.earlier == first.first


def test_ipv6_requires_link_local_router_complete_options_and_valid_checksum():
    frame = router_frame(1)
    broken = bytearray(frame.data)
    broken[56] ^= 1
    assert observe_provisioning(replace(frame, data=bytes(broken))) is None
    assert observe_provisioning(router_frame(1, router="2001:db8::1")) is None
    assert observe_provisioning(router_frame(1, hop=64)) is None
    assert observe_provisioning(router_frame(1, option_length=2)) is None
    assert observe_provisioning(router_frame(1, fragment=True)) is None


def test_provisioning_report_is_bounded(monkeypatch):
    monkeypatch.setattr("polymorph.core.provisioning_audit.MAX_ADDRESS_REFERENCES", 2)
    monkeypatch.setattr("polymorph.core.provisioning_audit.MAX_FRAMES", 3)
    report = audit_provisioning((dhcp_frame(1), router_frame(2), dhcp_frame(3), router_frame(4)))
    assert report.frame_limit_reached and report.examined == report.observed == 3
    assert len(report.configurations) == 1 and report.configurations[0].count == 2
    assert report.omitted == 1


def test_provisioning_cli_and_gui_open_original_packet_evidence(tmp_path, monkeypatch):
    from PySide6.QtCore import QSettings
    from PySide6.QtWidgets import QApplication, QFileDialog
    from test_gui import drain

    from polymorph.gui.window import Window

    capture = tmp_path / "provisioning.pcapng"
    export_capture(capture, (dhcp_frame(1), dhcp_frame(2, gateway="192.0.2.254"), router_frame(3)))
    output = tmp_path / "report.json"
    monkeypatch.setattr(sys, "argv", ["polymorph", "provisioning", str(capture), "-o", str(output)])
    assert main() == 0
    data = json.loads(output.read_text(encoding="utf-8"))
    assert data["version"] == 1 and data["observed"] == 3
    assert data["configurations"][1]["earlier"]["frame"] == 1

    app = QApplication.instance() or QApplication([])
    window = Window(QSettings(str(tmp_path / "provisioning.ini"), QSettings.Format.IniFormat))
    window.show()
    try:
        assert window.open_path(capture)
        drain(app, lambda: window.provisioning_action.isEnabled())
        window.provisioning_action.trigger()
        panel = window.provisioning_audit
        drain(app, lambda: panel.export.isEnabled())
        panel.configurations.select_record(1)
        assert panel.earlier.isEnabled()
        panel.details.select_record(0)
        panel.inspect.click()
        drain(app, lambda: window.selected_frame is not None and window.selected_frame.number == 2)
        assert window.bytes.selected_span() == panel.current().last.addresses[0].span
        panel.earlier.click()
        drain(app, lambda: window.selected_frame is not None and window.selected_frame.number == 1)
        assert window.bytes.selected_span() == panel.current().earlier.advertiser_span
        path = tmp_path / "desktop-report.json"
        monkeypatch.setattr(QFileDialog, "getSaveFileName", lambda *_: (str(path), "JSON (*.json)"))
        panel.export.click()
        drain(app, lambda: "provisioning-export" not in window.pending_jobs)
        assert json.loads(path.read_text(encoding="utf-8")) == data
    finally:
        assert window.close()
