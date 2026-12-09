import sys
from dataclasses import replace

import pytest
from scapy.all import IP, UDP, Dot1Q, Ether, IPv6, IPv6ExtHdrFragment

from polymorph.backends.capture import export_capture, read_capture
from polymorph.cli import main
from polymorph.core.capture_metadata import CaptureMetadata
from polymorph.core.decode import decode
from polymorph.core.editing import resize_udp_payload
from polymorph.core.frames import Frame
from polymorph.core.sessions import load_session
from polymorph.core.validation import validate


def original_frame(ipv6=False, vlan=False):
    ip = (
        IPv6(src="2001:db8::1", dst="2001:db8::2") if ipv6 else IP(src="192.0.2.1", dst="192.0.2.2")
    )
    packet = ip / UDP(sport=43000, dport=8000) / b"sample"
    if vlan:
        packet = Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02") / Dot1Q(vlan=25) / packet
    data = bytes(packet)
    return Frame(
        1,
        200_000,
        1 if vlan else 101,
        len(data),
        data,
        "fixture",
        CaptureMetadata(comments=("Original capture note",)),
    )


@pytest.mark.parametrize(("ipv6", "vlan"), [(False, False), (True, True)])
@pytest.mark.parametrize("data", [b"", b"longer replacement"])
def test_derived_udp_repair_keeps_original_and_precise_payload(ipv6, vlan, data):
    original = original_frame(ipv6=ipv6, vlan=vlan)
    derived = resize_udp_payload(original, data)
    result = decode(derived)
    assert result.payload.read(derived.data) == data
    assert result.destination_port == 8000 and result.source_port == 43000
    assert derived.wire_length == len(derived.data)
    assert derived.timestamp_ns == original.timestamp_ns and derived.link_type == original.link_type
    assert derived.capture.comments[0].startswith("Derived from frame 1")
    assert derived.interface == ""
    checks = {item.name: item.valid for item in validate(derived)[1]}
    assert checks["Structure"] and checks["UDP"]
    if not ipv6:
        assert checks["IPv4 header"]
    if vlan:
        assert any(
            field.name == "vlan" and any(child.value == "25" for child in field.children)
            for field in result.fields
        )
    assert decode(original).payload.read(original.data) == b"sample"
    assert original.capture.comments == ("Original capture note",)


def test_udp_resize_rejects_truncation_length_conflicts_and_fragments():
    original = original_frame()
    data = original.data[:24] + b"\x00\x09" + original.data[26:]
    with pytest.raises(ValueError, match="lengths"):
        resize_udp_payload(replace(original, data=data), b"")
    with pytest.raises(ValueError, match="complete frame"):
        resize_udp_payload(replace(original, wire_length=original.wire_length + 1), b"")
    with pytest.raises(ValueError, match="length limit"):
        resize_udp_payload(original, bytes(65508))
    data = bytes(
        IPv6(src="2001:db8::1", dst="2001:db8::2") / IPv6ExtHdrFragment() / UDP() / b"test"
    )
    with pytest.raises(ValueError, match="unfragmented"):
        resize_udp_payload(Frame(1, None, 101, len(data), data), b"")


def test_derived_udp_cli_and_desktop_export_a_separate_pcapng(tmp_path, monkeypatch):
    from PySide6.QtCore import QSettings
    from PySide6.QtWidgets import QApplication, QFileDialog, QInputDialog
    from test_gui import drain

    from polymorph.gui.window import Window

    original = original_frame(vlan=True)
    source, output = tmp_path / "source.pcapng", tmp_path / "output.pcapng"
    export_capture(source, (original,))
    monkeypatch.setattr(
        sys,
        "argv",
        ["polymorph", "resize-udp", str(source), str(output), "--payload-hex", "DE AD BE EF"],
    )
    assert main() == 0
    (exported,) = read_capture(output)
    assert decode(exported).payload.read(exported.data) == bytes.fromhex("DE AD BE EF")

    app = QApplication.instance() or QApplication([])
    window = Window(QSettings(str(tmp_path / "settings.ini"), QSettings.Format.IniFormat))
    window.show()
    try:
        assert window.open_path(source)
        drain(app, lambda: window.resize_udp_action.isEnabled())
        monkeypatch.setattr(QInputDialog, "getMultiLineText", lambda *_: ("01 02 03", True))
        target = tmp_path / "gui-derived.pcapng"
        monkeypatch.setattr(QFileDialog, "getSaveFileName", lambda *_: (str(target), "PCAPNG"))
        window.resize_udp_action.trigger()
        drain(app, lambda: "udp-export" not in window.pending_jobs)
        (exported,) = read_capture(target)
        assert decode(exported).payload.read(exported.data) == b"\x01\x02\x03"
        assert window.working.original == original.data
        assert next(read_capture(source)).data == original.data
    finally:
        assert window.close()


def test_desktop_resizes_working_udp_with_undo_session_and_original_evidence(tmp_path, monkeypatch):
    from PySide6.QtCore import QSettings
    from PySide6.QtWidgets import QApplication, QDialog, QFileDialog, QInputDialog
    from test_gui import drain

    from polymorph.gui.inspectors import BytesPanel
    from polymorph.gui.window import Window

    original = original_frame()
    payload = decode(original).payload
    source, project = tmp_path / "source.pcapng", tmp_path / "project.polymorph"
    export_capture(source, (original,))
    app = QApplication.instance() or QApplication([])
    window = Window(QSettings(str(tmp_path / "settings.ini"), QSettings.Format.IniFormat))
    window.show()
    try:
        assert window.open_path(source)
        drain(app, lambda: window.edit_udp_action.isEnabled())
        new_payload = bytes(range(96))
        monkeypatch.setattr(QInputDialog, "getMultiLineText", lambda *_: (new_payload.hex(), True))
        window.edit_udp_action.trigger()
        drain(app, lambda: "udp-resize" not in window.pending_jobs)
        longer = window.working.data
        assert longer[payload.start :] == new_payload
        assert window.working_size == len(longer)
        assert window.bytes.model.rowCount() == (len(longer) + 15) // 16
        assert (
            next(field for field in window.current_fields if field.name == "data").span.size == 96
        )

        window.packets.setFocus()
        window.undo()
        assert window.working.data == original.data
        assert window.working_size == 0
        window.redo()
        assert window.working.data == longer
        window.write_session(project, False)
        drain(app, lambda: "save" not in window.pending_jobs)
        (saved,) = load_session(project).entries
        assert saved.frame.data == original.data and saved.working == longer

        assert window.open_path(project, True)
        drain(app, lambda: window.source_path == project and window.edit_udp_action.isEnabled())
        assert window.working.original == original.data and window.working.data == longer
        target = tmp_path / "working.pcapng"
        monkeypatch.setattr(QFileDialog, "getSaveFileName", lambda *_: (str(target), "PCAPNG"))
        window.export_working()
        drain(app, lambda: "export" not in window.pending_jobs)
        (exported,) = read_capture(target)
        assert exported.wire_length == len(longer) and exported.data == longer

        monkeypatch.setattr(QInputDialog, "getMultiLineText", lambda *_: ("", True))
        window.edit_udp_action.trigger()
        drain(app, lambda: "udp-resize" not in window.pending_jobs)
        assert len(window.working.data) == payload.start
        window.inspect_frame_evidence(original.number, payload)
        dialog = next(
            widget
            for widget in window.findChildren(QDialog)
            if widget.windowTitle().startswith("Original bytes") and widget.isVisible()
        )
        original_bytes = dialog.findChild(BytesPanel)
        assert not original_bytes.editable
        assert original_bytes.selected_span().read(original_bytes.model.working.data) == b"sample"
        dialog.close()
        window.restore()
        assert window.working.data == original.data
        window.saved_count = window.changed_count
    finally:
        assert window.close()
