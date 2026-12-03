import os
import time

from PySide6.QtCore import QSettings
from PySide6.QtWidgets import QApplication

from polymorph.core.frames import Span
from polymorph.gui.window import Window

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")


def drain(app, condition, limit=5):
    deadline = time.monotonic() + limit
    while not condition():
        assert time.monotonic() < deadline
        app.processEvents()
        time.sleep(0.01)
    app.processEvents()


def test_desktop_capture_selection_and_session(tmp_path, capture):
    app = QApplication.instance() or QApplication([])
    settings = QSettings(str(tmp_path / "settings.ini"), QSettings.Format.IniFormat)
    settings.setValue("limits/buffer_mib", 0)
    window = Window(settings)
    window.show()
    assert window.open_path(capture)
    drain(app, lambda: window.model.rowCount() == 4 and window.selected_frame is not None)
    assert window.workspace_limits.spool_memory_bytes == 0
    assert window.bytes.model.rowCount() > 0
    assert window.current == 0
    field = next(
        index
        for _span, _depth, index, field, _item in window.tree.byte_indexes
        if field.name == "udp.dstport"
    )
    window.tree.setCurrentIndex(field)
    assert window.bytes.selected_span() == Span(44, 2)
    window.bytes.table.setCurrentIndex(window.bytes.model.index(0, 13))
    assert window.active_field.name == "eth.type"
    window.tree.setCurrentIndex(field)
    original = window.working.original
    window.field_editor.number.setValue(8010)
    window.field_editor.apply()
    assert window.working.data[44:46] == (8010).to_bytes(2, "big")
    assert window.model.rows[0].entry.frame.data == original
    window.filter_type.setCurrentIndex(1)
    window.filter_entry.setEditText("65 6e 67 69 6e 65 65 72 69 6e 67")
    window.apply_filter()
    drain(app, lambda: "filter" not in window.pending_jobs)
    assert window.proxy.rowCount() == 1
    window.clear_filter()
    path = tmp_path / "sample.polymorph"
    window.analysis.set_views({"Rule totals": "VLAN: 2"})
    window.packets.setColumnHidden(4, True)
    window.write_session(path, False)
    drain(app, lambda: "save" not in window.pending_jobs)
    assert path.is_file()
    assert window.open_path(path, True)
    drain(app, lambda: "load" not in window.pending_jobs)
    assert window.model.rows[0].entry.working[44:46] == (8010).to_bytes(2, "big")
    assert window.packets.isColumnHidden(4)
    assert window.analysis.views == {"Rule totals": "VLAN: 2"}
    window.close()


def test_spanish_labels_and_help(tmp_path):
    from pathlib import Path

    from PySide6.QtCore import Qt, QTranslator

    from polymorph.gui import app as desktop
    from polymorph.gui.help import HelpCenter

    app = QApplication.instance() or QApplication([])
    translator = QTranslator()
    assert translator.load(str(Path(desktop.__file__).with_name("es.qm")))
    app.installTranslator(translator)
    settings = QSettings(str(tmp_path / "settings.ini"), QSettings.Format.IniFormat)
    window = Window(settings)
    assert window.model.headerData(0, Qt.Orientation.Horizontal) == "Número"
    help_center = HelpCenter(window)
    help_center.topic("tcp")
    assert "RFC" in help_center.browser.toHtml() or "rfc9293" in help_center.browser.toHtml()
    window.close()
    app.removeTranslator(translator)


def test_grouping_and_conversation_navigation(tmp_path, capture):
    app = QApplication.instance() or QApplication([])
    settings = QSettings(str(tmp_path / "settings.ini"), QSettings.Format.IniFormat)
    window = Window(settings)
    window.show()
    assert window.open_path(capture)
    drain(app, lambda: window.model.rowCount() == 4 and window.selected_frame is not None)

    window.set_grouping("conversation")
    order = [window.proxy.index(row, 0).data() for row in range(window.proxy.rowCount())]
    assert abs(order.index(1) - order.index(4)) == 1
    window.flows()
    drain(app, lambda: "flows" not in window.pending_jobs)
    udp = next(flow for flow in window.last_flows if flow.protocol == "UDP")
    assert udp.packets_ab == udp.packets_ba == 1
    window.filter_conversation(udp.key)
    assert [window.proxy.index(row, 0).data() for row in range(window.proxy.rowCount())] == [1, 4]
    window.filter_conversation(None)
    assert window.proxy.rowCount() == 4
    window.close()


def test_completion_preserves_expression_and_cursor():
    from PySide6.QtWidgets import QLineEdit

    from polymorph.gui.filter_editor import DisplayFilterCompleter, completion_parts

    app = QApplication.instance() or QApplication([])
    text = "ip.src && tcp.dst_old == 443"
    position = len("ip.src && tcp.dst")
    assert completion_parts(text, position) == ("ip.src && ", "tcp.dst", " == 443")
    assert completion_parts('http.host == "example" ', 17)[1] == ""
    edit = QLineEdit(text)
    edit.setCursorPosition(position)
    completer = DisplayFilterCompleter(("tcp.dstport",), edit)
    assert completer.splitPath(text) == ["tcp.dst"]
    assert completer.pathFromIndex(completer.model().index(0, 0)) == "ip.src && tcp.dstport == 443"
    app.processEvents()


def test_protocol_field_form_renames_dependencies_and_rejects_bad_order():
    from PySide6.QtCore import QTimer

    from polymorph.gui.protocol_editor import ProtocolFieldDialog
    from polymorph.gui.tools import DefinitionPanel

    app = QApplication.instance() or QApplication([])
    panel = DefinitionPanel("protocol")
    panel.set_document(
        {
            "version": 1,
            "name": "Length",
            "layers": [
                {
                    "name": "Fields",
                    "fields": [
                        {"name": "length", "offset": 0, "size": 1, "type": "uint"},
                        {"name": "body", "offset": 1, "size": "length"},
                    ],
                }
            ],
        }
    )
    selected = panel.tree.topLevelItem(0).child(0)
    panel.tree.setCurrentItem(selected)

    def rename():
        dialog = QApplication.activeModalWidget()
        assert isinstance(dialog, ProtocolFieldDialog)
        dialog.name.setText("body_length")
        dialog.accept()

    QTimer.singleShot(0, rename)
    panel.edit_protocol_item()
    first, second = panel.document()["layers"][0]["fields"]
    assert first["name"] == second["size"] == "body_length"
    assert panel.selected_path() == ["layers", 0, "fields", 0]
    panel.move_protocol_item(1)
    assert panel.document()["layers"][0]["fields"][0]["name"] == "body_length"
    assert "declared integer" in panel.result.text()
    panel.close()
    app.processEvents()


def test_protocol_comparison_navigates_to_the_selected_frame_offset(tmp_path, capture, monkeypatch):
    import json

    from PySide6.QtCore import QItemSelectionModel

    app = QApplication.instance() or QApplication([])
    settings = QSettings(str(tmp_path / "settings.ini"), QSettings.Format.IniFormat)
    window = Window(settings)
    window.show()
    assert window.open_path(capture)
    drain(app, lambda: window.model.rowCount() == 4 and window.selected_frame is not None)
    window.protocol.set_document(
        {
            "version": 1,
            "name": "Tagged UDP",
            "layers": [
                {
                    "name": "Headers",
                    "fields": [
                        {"name": "ihl", "offset": 18, "size": 1, "type": "uint", "mask": 15},
                        {"name": "udp_source", "offset": "18 + ihl * 4", "size": 2, "type": "uint"},
                    ],
                }
            ],
        }
    )
    select = QItemSelectionModel.SelectionFlag.Select | QItemSelectionModel.SelectionFlag.Rows
    window.packets.selectionModel().select(window.proxy.index(3, 0), select)
    window.test_template(window.protocol.source.toPlainText())
    drain(app, lambda: window.protocol_samples.comparison is not None)
    report = window.protocol_samples.comparison
    assert report.reference_number == 1
    assert report.fields[1].first_offset == 38 and report.fields[1].last_offset == 42
    window.protocol_samples.sample.setCurrentIndex(window.protocol_samples.sample.findData(4))
    window.protocol_samples.request("udp_source")
    drain(app, lambda: window.active_field is not None and window.active_field.name == "udp_source")
    assert window.selected_frame.number == 4
    assert window.bytes.selected_span() == Span(38, 2)

    destination = tmp_path / "comparison.json"
    monkeypatch.setattr(
        "polymorph.gui.window.QFileDialog.getSaveFileName", lambda *_args: (str(destination), "")
    )
    window.protocol_samples.export.click()
    drain(app, destination.is_file)
    exported = json.loads(destination.read_text())
    assert exported["definition"]["name"] == "Tagged UDP"
    assert exported["valid_samples"] == 2
    assert exported["fields"][1]["reference"]["start"] == 42

    project = tmp_path / "work.polymorph"
    window.write_session(project, False)
    drain(app, lambda: "save" not in window.pending_jobs)
    assert project.is_file()
    window.close()
