import os
import time
from dataclasses import replace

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


def test_filter_feedback_keeps_the_applied_results_and_opens_context_help(
    tmp_path, capture, monkeypatch
):
    app = QApplication.instance() or QApplication([])
    window = Window(QSettings(str(tmp_path / "settings.ini"), QSettings.Format.IniFormat))
    window.show()
    try:
        assert window.open_path(capture)
        drain(app, lambda: window.selected_frame is not None)
        window.filter_entry.setEditText("engineering")
        window.apply_filter()
        drain(app, lambda: "filter" not in window.pending_jobs)
        assert window.proxy.matches == {2} and window.filter_feedback.isHidden()

        window.filter_type.setCurrentIndex(1)
        window.filter_entry.setEditText("GG")
        window.apply_filter()
        assert window.proxy.matches == {2}
        assert "Enter hexadecimal byte pairs" in window.filter_feedback.text()
        assert "Active filter (Text search) — engineering" in window.filter_feedback.text()

        def invalid_display_filter(*_):
            raise ValueError("Invalid TShark expression")

        monkeypatch.setattr("polymorph.gui.window.display_matches", invalid_display_filter)
        window.tshark = True
        window.filter_type.model().item(3).setEnabled(True)
        window.filter_type.setCurrentIndex(3)
        window.filter_entry.setEditText("invalid")
        window.apply_filter()
        drain(app, lambda: "filter" not in window.pending_jobs)
        assert "Invalid TShark expression" in window.filter_feedback.text()
        assert window.proxy.matches == {2}

        window.filter_entry.lineEdit().setFocus()
        window.context_help()
        assert "Find and filter packets" in window.help_center.browser.toPlainText()
        window.help_center.search.setText("zzzz-no-topic")
        assert "No help topics match" in window.help_center.browser.toPlainText()
        window.help_center.search.setText("BPF udp.dstport")
        assert "Find and filter packets" in window.help_center.browser.toPlainText()
        window.help_center.close()
        window.clear_filter()
        assert window.proxy.rowCount() == 4 and window.filter_feedback.isHidden()
    finally:
        assert window.close()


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


def test_hex_cell_editor_preserves_original_and_undo(tmp_path, capture):
    from PySide6.QtCore import Qt
    from PySide6.QtTest import QTest
    from PySide6.QtWidgets import QLineEdit

    app = QApplication.instance() or QApplication([])
    window = Window(QSettings(str(tmp_path / "settings.ini"), QSettings.Format.IniFormat))
    window.show()
    try:
        assert window.open_path(capture)
        drain(app, lambda: window.selected_frame is not None)
        table = window.bytes.table
        model = window.bytes.model
        initial = window.working.original
        cell = model.index(0, 1)
        table.setCurrentIndex(cell)
        table.setFocus()
        QTest.keyClick(table, Qt.Key.Key_F2)
        editor = app.focusWidget()
        assert isinstance(editor, QLineEdit)
        QTest.keyClicks(editor, "7a")
        QTest.keyClick(editor, Qt.Key.Key_Return)
        drain(app, lambda: window.working.data[0] == 0x7A)
        assert window.model.rows[0].entry.frame.data == initial
        assert len(window.working.undo_stack) == 1

        window.bytes.mode.setCurrentIndex(1)
        table.setCurrentIndex(model.index(0, 2))
        QTest.keyClick(table, Qt.Key.Key_F2)
        editor = app.focusWidget()
        assert isinstance(editor, QLineEdit)
        QTest.keyClicks(editor, "Q")
        QTest.keyClick(editor, Qt.Key.Key_Return)
        drain(app, lambda: window.working.data[:2] == b"zQ")
        window.undo()
        assert window.working.data == b"z" + initial[1:]
        window.redo()
        assert window.working.data[:2] == b"zQ"
        window.reveal("interpret_bytes")
        window.bytes.show_span(Span(0, 2))
        assert window.byte_interpreter.values.records.rows[1] == (
            16,
            str(0x7A51),
            str(0x517A),
            str(0x7A51),
            str(0x517A),
        )
        assert "01111010 01010001" in window.byte_interpreter.preview.toPlainText()
        assert "zQ" in window.byte_interpreter.preview.toPlainText()
        window.bytes.set_editable(False)
        assert not bool(model.flags(cell) & Qt.ItemFlag.ItemIsEditable)
        assert not model.setData(cell, b"x")
        window.saved_count = window.changed_count
    finally:
        assert window.close()


def test_display_filter_snapshot_can_be_reapplied_during_capture(
    tmp_path, capture, frames, monkeypatch
):
    from polymorph.core.storage import FrameStore
    from polymorph.gui.workspace import capture_row

    app = QApplication.instance() or QApplication([])
    window = Window(QSettings(str(tmp_path / "settings.ini"), QSettings.Format.IniFormat))
    window.show()
    try:
        assert window.open_path(capture)
        drain(app, lambda: window.selected_frame is not None)
        window.capture = object()
        seen = []

        def display_filter(snapshot, expression):
            batch = tuple(snapshot)
            seen.append((expression, tuple(frame.number for frame in batch)))
            return {frame.number for frame in batch if b"engineering" in frame.data}

        monkeypatch.setattr("polymorph.gui.window.display_matches", display_filter)
        window.tshark = True
        window.filter_type.model().item(3).setEnabled(True)
        window.filter_type.setCurrentIndex(3)
        window.filter_entry.setEditText("udp")
        window.apply_filter()
        drain(app, lambda: "filter" not in window.pending_jobs)
        assert seen == [("udp", (1, 2, 3, 4))]
        assert "4 of 4" in window.filter_coverage.text()
        assert window.proxy.rowCount() == 1

        later = replace(next(frame for frame in frames if b"engineering" in frame.data), number=5)
        window.capture_queue.put(capture_row(FrameStore(window.workspace_limits), later))
        window.drain_capture()
        assert "4 of 5" in window.filter_coverage.text()
        assert window.proxy.rowCount() == 1
        window.apply_filter()
        drain(app, lambda: "filter" not in window.pending_jobs)
        assert seen[-1] == ("udp", (1, 2, 3, 4, 5))
        assert window.proxy.rowCount() == 2
        window.capture = None
        window.update_status()
        assert window.filter_coverage.isHidden()
    finally:
        window.capture = None
        window.saved_count = window.changed_count
        assert window.close()


def test_desktop_capture_comments_and_optional_note_export(tmp_path, frames, monkeypatch):
    from PySide6.QtWidgets import QFileDialog, QMessageBox

    from polymorph.backends.capture import export_capture, read_capture
    from polymorph.core.capture_metadata import CaptureMetadata

    source = tmp_path / "source.pcapng"
    imported = replace(frames[0], capture=CaptureMetadata(comments=("imported diagnosis",)))
    untimestamped = replace(frames[1], timestamp_ns=None)
    export_capture(source, (imported, untimestamped))
    app = QApplication.instance() or QApplication([])
    settings = QSettings(str(tmp_path / "settings.ini"), QSettings.Format.IniFormat)
    window = Window(settings)
    window.show()
    assert window.open_path(source)
    drain(app, lambda: window.selected_frame is not None)
    assert window.current_fields[0].name == "capture.metadata"
    assert any(field.value == "imported diagnosis" for field in window.current_fields[0].children)
    assert not window.tree.isExpanded(window.tree.model().index(0, 0))

    window.filter_entry.setEditText("imported diagnosis")
    window.apply_filter()
    drain(app, lambda: "filter" not in window.pending_jobs)
    assert window.proxy.rowCount() == 1
    window.clear_filter()
    window.tree.expand(window.tree.model().index(0, 0))
    window.annotate(0, replace(window.model.rows[0].entry, comment="local note"))
    window.annotate(1, replace(window.model.rows[1].entry, comment="local note without timestamp"))
    assert any(field.value == "local note" for field in window.current_fields[0].children)
    assert window.tree.isExpanded(window.tree.model().index(0, 0))

    target = tmp_path / "export.pcapng"
    monkeypatch.setattr(
        QFileDialog, "getSaveFileName", lambda *_: (str(target), "PCAPNG (*.pcapng)")
    )
    prompts = []

    def include_notes(_parent, _title, message, *_buttons):
        prompts.append(message)
        return QMessageBox.StandardButton.Yes

    monkeypatch.setattr(QMessageBox, "question", include_notes)
    window.export_original()
    drain(app, lambda: "export" not in window.pending_jobs)
    assert "without timestamps will stay in the project" in prompts[0]
    saved = tuple(read_capture(target))
    assert saved[0].capture.comments == ("imported diagnosis", "local note")
    assert saved[1].timestamp_ns is None and not saved[1].capture.comments
    assert window.model.rows[0].entry.frame.capture.comments == ("imported diagnosis",)

    project = tmp_path / "notes.polymorph"
    window.write_session(project, False)
    drain(app, lambda: "save" not in window.pending_jobs)
    assert window.close()


def test_spanish_labels_and_help(tmp_path):
    from pathlib import Path

    from PySide6.QtCore import Qt, QTranslator

    from polymorph.gui import app as desktop
    from polymorph.gui.help import FIELD_HELP, GLOSSARY, PROTOCOLS, HelpCenter

    app = QApplication.instance() or QApplication([])
    translator = QTranslator()
    assert translator.load(str(Path(desktop.__file__).with_name("es.qm")))
    app.installTranslator(translator)
    settings = QSettings(str(tmp_path / "settings.ini"), QSettings.Format.IniFormat)
    window = Window(settings)
    assert window.model.headerData(0, Qt.Orientation.Horizontal) == "Número"
    help_center = HelpCenter(window, language="es")
    assert set(help_center.protocols) == set(PROTOCOLS)
    assert set(help_center.glossary) == set(GLOSSARY)
    assert set(help_center.field_help) == set(FIELD_HELP)
    help_center.topic("tcp")
    assert "RFC" in help_center.browser.toHtml() or "rfc9293" in help_center.browser.toHtml()
    assert "flujo fiable" in help_center.browser.toPlainText()
    help_center.topic("tcp.seq_raw")
    assert "SYN consume una posición" in help_center.browser.toPlainText()
    help_center.search.setText("reensamblado")
    assert "Reensamblado" in [
        help_center.listing.item(row).text() for row in range(help_center.listing.count())
    ]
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


def test_statistics_timeline_and_tcp_source_navigation(tmp_path, capture, monkeypatch):
    import json

    from PySide6.QtCore import QPointF, Qt
    from PySide6.QtTest import QTest
    from PySide6.QtWidgets import QFileDialog

    app = QApplication.instance() or QApplication([])
    window = Window(QSettings(str(tmp_path / "settings.ini"), QSettings.Format.IniFormat))
    window.show()
    assert window.open_path(capture)
    drain(app, lambda: window.selected_frame is not None)
    window.flows()
    drain(app, lambda: window.statistics_panel.report is not None)
    panel = window.statistics_panel
    stats = panel.report
    assert stats.frames == 4 and len(stats.timeline) > 1

    panel.tabs.setCurrentWidget(panel.protocols)
    panel.protocols.select_record(
        next(row for row, item in enumerate(stats.protocols) if item.protocol == "UDP")
    )
    panel.show_packets.click()
    assert [window.proxy.index(row, 0).data() for row in range(window.proxy.rowCount())] == [1, 4]
    window.clear_scope_button.click()
    assert window.proxy.rowCount() == 4

    panel.tabs.setCurrentIndex(3)
    bucket = max(index for index, item in enumerate(stats.timeline) if item.frames)
    panel.metric.setCurrentIndex(1)
    app.processEvents()
    plot = panel.chart.plot()
    point = QPointF(
        plot.left() + (bucket + 0.5) * plot.width() / len(stats.timeline), plot.center().y()
    )
    QTest.mouseClick(panel.chart, Qt.MouseButton.LeftButton, pos=point.toPoint())
    assert panel.chart.selected == bucket
    assert panel.chart.values[bucket] == stats.timeline[bucket].wire_bytes
    assert panel.timeline.record(panel.timeline.currentIndex()) == stats.timeline[bucket]
    panel.show_packets.click()
    assert window.proxy.rowCount() == stats.timeline[bucket].frames
    window.clear_scope_button.click()

    target = tmp_path / "capture-report"
    monkeypatch.setattr(QFileDialog, "getSaveFileName", lambda *_: (str(target), "JSON (*.json)"))
    panel.export.click()
    drain(app, lambda: "statistics-export" not in window.pending_jobs)
    assert json.loads(target.with_suffix(".json").read_text(encoding="utf-8"))["frames"] == 4

    window.packets.setCurrentIndex(window.proxy.index(0, 0))
    drain(app, lambda: window.selected_frame is not None and window.selected_frame.number == 1)
    tcp = next(flow for flow in stats.conversations if flow.protocol == "TCP")
    window.open_stream(tcp.a, tcp.b)
    drain(app, lambda: window.stream_panel.stream is not None)
    stream_panel = window.stream_panel
    assert stream_panel.stream.contributions[0].frame_number == 2
    assert "engineering" in stream_panel.bytes.toPlainText()
    stream_panel.inspect.click()
    drain(app, lambda: window.selected_frame is not None and window.selected_frame.number == 2)
    assert window.bytes.selected_span() == Span(82, 11)
    assert window.close()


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


def test_rule_builder_edits_conditions_and_switches_group_operator(monkeypatch):
    from PySide6.QtCore import QTimer

    from polymorph.core.rules import compile_rules
    from polymorph.gui.rule_editor import ConditionDialog
    from polymorph.gui.tools import DefinitionPanel

    app = QApplication.instance() or QApplication([])
    panel = DefinitionPanel("rules")
    panel.set_document(
        {
            "version": 1,
            "rules": [
                {
                    "name": "TCP sample",
                    "match": {
                        "all": [
                            {"field": "ip", "op": "exists"},
                            {"field": "tcp.dstport", "op": "eq", "value": 443},
                        ]
                    },
                }
            ],
        }
    )
    panel.set_selected_path(["rules", 0, "match", "all", 1])

    def edit():
        dialog = QApplication.activeModalWidget()
        assert isinstance(dialog, ConditionDialog)
        assert dialog.operation.findText("contains") == -1
        dialog.operation.setCurrentText("ge")
        dialog.value.setText("08000")
        dialog.accept()

    QTimer.singleShot(0, edit)
    panel.edit_rule_item()
    rule = compile_rules(panel.source.toPlainText())[0]
    assert rule.match({"ip": ["IPv4"], "tcp.dstport": [8000]})
    assert not rule.match({"ip": ["IPv4"], "tcp.dstport": [443]})

    panel.set_selected_path(["rules", 0, "match"])
    monkeypatch.setattr(
        "polymorph.gui.tools.QInputDialog.getItem",
        lambda _parent, _title, _label, choices, *_args: (choices[1], True),
    )
    panel.edit_rule_item()
    changed = panel.document()["rules"][0]["match"]
    assert changed["any"][1]["value"] == 8000
    assert compile_rules(panel.source.toPlainText())[0].match({"tcp.dstport": [8100]})
    panel.close()
    app.processEvents()
