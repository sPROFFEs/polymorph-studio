import json
import sys
from dataclasses import replace

from scapy.all import ARP, Dot1Q, Ether, IPv6
from scapy.layers.inet6 import ICMPv6ND_NA, ICMPv6NDOptDstLLAddr, IPv6ExtHdrFragment

from polymorph.backends.capture import export_capture
from polymorph.cli import main
from polymorph.core.capture_metadata import CaptureInterface, CaptureMetadata, CaptureSection
from polymorph.core.frames import Frame, Span
from polymorph.core.neighbor_audit import audit_neighbors, observe_neighbor

FIRST = "02:00:00:00:00:01"
SECOND = "02:00:00:00:00:02"
THIRD = "02:00:00:00:00:03"
ADDRESS = "192.0.2.12"


def arp_frame(
    number, mac=FIRST, *, outer=None, vlan=(33,), interface=0, section=0, address=ADDRESS
):
    packet = Ether(src=outer or mac, dst="ff:ff:ff:ff:ff:ff")
    for tag in vlan:
        packet /= Dot1Q(vlan=tag)
    packet /= ARP(op=1, hwsrc=mac, psrc=address, pdst="192.0.2.1")
    data = bytes(packet)
    capture = CaptureMetadata(CaptureInterface(65535, CaptureSection(section), interface))
    return Frame(number, number * 1_000_000_000, 1, len(data), data, "test0", capture)


def advertisement(*, hop_limit=255, fragment=False, option=True):
    packet = Ether(src=FIRST, dst=SECOND) / IPv6(src="fe80::1", dst="2001:db8::2", hlim=hop_limit)
    if fragment:
        packet /= IPv6ExtHdrFragment(id=23)
    packet /= ICMPv6ND_NA(tgt="2001:db8::1", S=1, O=1)
    if option:
        packet /= ICMPv6NDOptDstLLAddr(lladdr=FIRST)
    data = bytes(packet)
    return Frame(1, None, 1, len(data), data)


def test_claims_keep_capture_interface_vlan_and_original_evidence_separate():
    frames = (
        arp_frame(1, vlan=(33, 2)),
        arp_frame(2, vlan=(33, 2)),
        arp_frame(3, SECOND, vlan=(33, 2)),
        arp_frame(4, SECOND, vlan=(2, 33)),
        arp_frame(5, SECOND, vlan=(33, 2), interface=1),
        arp_frame(6, SECOND, vlan=(33, 2), section=1),
        arp_frame(7, SECOND, outer=THIRD, vlan=(33, 2)),
        arp_frame(8, SECOND, outer=THIRD, vlan=(33, 2)),
        arp_frame(9, address="0.0.0.0", vlan=(33, 2)),
    )
    result = audit_neighbors(frames)
    assert (result.examined, result.observations) == (9, 8)
    assert len(result.bindings) == 5
    assert (result.bindings[0].first.number, result.bindings[0].last.number) == (1, 2)
    assert result.bindings[1].count == 3
    conflict, mismatch = result.findings
    assert conflict.kind == "multiple_mac"
    assert conflict.previous is not None and conflict.previous.number == 1
    assert conflict.current.number == 3 and conflict.scope.vlan == (33, 2)
    assert conflict.current.span == Span(30, 6)
    assert conflict.current.span.read(frames[2].data).hex(":") == SECOND
    assert mismatch.kind == "source_mismatch" and mismatch.current.ethernet_source == THIRD
    assert mismatch.previous is None and mismatch.current.number == 7


def test_ipv6_claim_requires_complete_valid_neighbor_advertisement():
    frame = advertisement()
    scope, observation = observe_neighbor(frame)
    assert scope.vlan == ()
    assert observation.protocol == "NDP" and observation.address == "2001:db8::1"
    assert observation.advertised_mac == FIRST and observation.span == Span(80, 6)
    assert observation.timestamp_ns is None
    changed = bytearray(frame.data)
    changed[56] ^= 1
    assert observe_neighbor(replace(frame, data=bytes(changed))) is None
    assert observe_neighbor(replace(frame, data=frame.data[:-1])) is None
    assert observe_neighbor(advertisement(hop_limit=64)) is None
    assert observe_neighbor(advertisement(fragment=True)) is None
    assert observe_neighbor(advertisement(option=False)) is None


def test_neighbor_audit_bounds_findings_and_input(monkeypatch):
    monkeypatch.setattr("polymorph.core.neighbor_audit.MAX_FINDINGS", 1)
    monkeypatch.setattr("polymorph.core.neighbor_audit.MAX_FRAMES", 3)
    report = audit_neighbors(
        (arp_frame(1), arp_frame(2, SECOND), arp_frame(3, THIRD), arp_frame(4, THIRD))
    )
    assert report.examined == 3 and report.frame_limit_reached
    assert len(report.findings) == report.omitted_findings == 1


def test_cli_writes_a_versioned_report(tmp_path, monkeypatch):
    capture = tmp_path / "claims.pcapng"
    report = tmp_path / "neighbors.json"
    export_capture(capture, (arp_frame(1), arp_frame(2, SECOND), advertisement()))
    monkeypatch.setattr(sys, "argv", ["polymorph", "neighbors", str(capture), "-o", str(report)])
    assert main() == 0
    data = json.loads(report.read_text(encoding="utf-8"))
    assert data["version"] == 1 and data["observations"] == 3
    assert data["findings"][0]["current"]["span"] == {"start": 26, "size": 6}
    assert data["scopes"][data["findings"][0]["scope"]]["vlan"] == [33]
    original = capture.read_bytes()
    monkeypatch.setattr(sys, "argv", ["polymorph", "neighbors", str(capture), "-o", str(capture)])
    assert main() == 1 and capture.read_bytes() == original


def test_neighbor_audit_opens_original_evidence_from_gui(tmp_path, monkeypatch):
    from PySide6.QtCore import QSettings
    from PySide6.QtWidgets import QApplication, QFileDialog
    from test_gui import drain

    from polymorph.gui.window import Window

    app = QApplication.instance() or QApplication([])
    window = Window(QSettings(str(tmp_path / "settings.ini"), QSettings.Format.IniFormat))
    window.show()
    capture = tmp_path / "claims.pcapng"
    export_capture(capture, (arp_frame(1), arp_frame(2, SECOND)))
    try:
        assert window.open_path(capture)
        drain(app, lambda: window.neighbor_action.isEnabled())
        window.neighbor_action.trigger()
        panel = window.neighbor_audit
        drain(app, lambda: panel.export.isEnabled())
        assert window.panels["neighbor_audit"].isVisible()
        assert panel.bindings.records.rowCount() == 2 and panel.findings.records.rowCount() == 1
        panel.tabs.setCurrentWidget(panel.findings)
        panel.inspect.click()
        drain(app, lambda: window.selected_frame is not None and window.selected_frame.number == 2)
        assert window.bytes.selected_span() == Span(26, 6)
        panel.earlier.click()
        drain(app, lambda: window.selected_frame is not None and window.selected_frame.number == 1)
        assert window.bytes.selected_span() == Span(26, 6)
        target = tmp_path / "neighbor-report"
        monkeypatch.setattr(
            QFileDialog, "getSaveFileName", lambda *_: (str(target), "JSON (*.json)")
        )
        panel.export.click()
        drain(app, lambda: "neighbor-export" not in window.pending_jobs)
        assert (
            json.loads(target.with_suffix(".json").read_text(encoding="utf-8"))["observations"] == 2
        )
    finally:
        assert window.close()
