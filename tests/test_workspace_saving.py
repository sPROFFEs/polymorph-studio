import json
import os
import sys
from dataclasses import replace
from threading import Event

import pytest
from PySide6.QtCore import QSettings
from PySide6.QtWidgets import QApplication, QFileDialog, QMessageBox
from test_gui import drain

from polymorph.cli import main
from polymorph.core.decode import decode
from polymorph.core.frames import Span
from polymorph.core.sample_layout import compare_layout
from polymorph.core.sessions import load_session, save_session
from polymorph.core.storage import FrameStore, WorkspaceLimits
from polymorph.core.templates import ProtocolTemplate, from_fields
from polymorph.gui.window import Window
from polymorph.gui.workspace import ImportCancelled, read_workspace


@pytest.fixture
def desktop(tmp_path):
    app = QApplication.instance() or QApplication([])
    window = Window(QSettings(str(tmp_path / "settings.ini"), QSettings.Format.IniFormat))
    window.show()
    try:
        yield app, window
    finally:
        drain(app, lambda: not window.pending_writes)
        window.saved_count = window.changed_count
        assert window.close()


def test_export_and_save_protect_the_open_capture_or_session(
    desktop, capture, tmp_path, monkeypatch
):
    app, window = desktop
    original = capture.read_bytes()
    destination = capture
    notices = []
    monkeypatch.setattr(
        QFileDialog, "getSaveFileName", lambda *_: (str(destination), "PCAPNG (*.pcapng)")
    )
    monkeypatch.setattr(
        QMessageBox, "warning", lambda _parent, _title, error: notices.append(error)
    )
    assert window.open_path(capture)
    drain(app, lambda: window.selected_frame is not None)
    window.working.replace(Span(0, 1), b"X")
    window.edited()
    window.export_working()
    drain(app, lambda: not window.pending_writes)
    assert capture.read_bytes() == original and len(notices) == 1

    window.write_session(capture, False)
    drain(app, lambda: not window.pending_writes)
    assert capture.read_bytes() == original and len(notices) == 2
    assert window.project_path is None

    destination = tmp_path / "new.pcapng"
    window.export_working()
    drain(app, lambda: not window.pending_writes)
    assert destination.is_file() and destination.read_bytes() != original
    assert capture.read_bytes() == original

    project = tmp_path / "project.polymorph"
    window.write_session(project, False)
    drain(app, lambda: not window.pending_writes)
    window.mark_dirty()
    window.save()
    drain(app, lambda: not window.pending_writes)
    assert window.saved_count == window.changed_count
    assert window.open_path(project, True)
    drain(app, lambda: window.source_path == project and window.selected_frame is not None)
    project_bytes = project.read_bytes()
    destination = project
    window.export_original()
    drain(app, lambda: not window.pending_writes)
    assert project.read_bytes() == project_bytes and len(notices) == 3
    assert all("different from the source capture or session" in error for error in notices)


def test_cli_convert_rejects_source_and_hard_link(capture, tmp_path, monkeypatch, capsys):
    before = capture.read_bytes()
    alias = tmp_path / "alias.pcapng"
    os.link(capture, alias)
    for destination in (capture, alias):
        monkeypatch.setattr(sys, "argv", ["polymorph", "convert", str(capture), str(destination)])
        assert main() == 1
        assert "different from the original capture" in capsys.readouterr().err
    assert capture.read_bytes() == alias.read_bytes() == before
    assert capture.samefile(alias)


def test_recovery_failure_stays_visible_until_a_successful_retry(desktop, capture, monkeypatch):
    app, window = desktop
    assert window.open_path(capture)
    drain(app, lambda: window.selected_frame is not None)
    window.mark_dirty()
    window.autosave()
    drain(app, lambda: not window.pending_writes)
    previous = window.recovery_path().read_bytes()
    revision = window.autosaved_count
    assert revision == window.changed_count

    window.annotate(0, replace(window.model.rows[0].entry, comment="new recovery note"))
    with monkeypatch.context() as failing:

        def fail(*_):
            raise OSError("the recovery disk is full")

        failing.setattr("polymorph.gui.window.save_session", fail)
        window.autosave()
        drain(app, lambda: not window.pending_writes)
    assert window.autosaved_count == revision
    assert window.recovery_path().read_bytes() == previous
    assert "the recovery disk is full" in window.statusBar().currentMessage()
    window.statusBar().clearMessage()
    assert window.recovery_warning.isVisible()
    assert window.recovery_warning.toolTip() == "the recovery disk is full"

    window.autosave()
    drain(app, lambda: not window.pending_writes)
    assert window.autosaved_count == window.changed_count
    assert window.recovery_warning.isHidden()
    assert load_session(window.recovery_path()).entries[0].comment == "new recovery note"


@pytest.mark.parametrize(
    ("action", "job"),
    (
        ("save_statistics", "statistics-export"),
        ("save_flows", "csv"),
        ("export_template_comparison", "template-export"),
    ),
)
def test_close_waits_for_analysis_exports(
    desktop, capture, frames, tmp_path, monkeypatch, action, job
):
    app, window = desktop
    assert window.open_path(capture)
    drain(app, lambda: window.selected_frame is not None)
    window.flows()
    drain(app, lambda: window.statistics_panel.report is not None)
    definition = from_fields("Fixture", decode(frames[0]).fields)
    window.protocol.set_document(json.loads(definition))
    window.protocol_samples.set_comparison(
        compare_layout(ProtocolTemplate.from_json(definition), (frames[0],))
    )
    window.saved_count = window.changed_count

    output = tmp_path / ("export.csv" if job == "csv" else "export.json")
    monkeypatch.setattr(QFileDialog, "getSaveFileName", lambda *_: (str(output), ""))
    finished = Event()
    regular_write = window.write_file

    def hold(key, destination, operation, *args, **kwargs):
        def write():
            assert finished.wait(5)
            operation()

        return regular_write(key, destination, write, *args, **kwargs)

    monkeypatch.setattr(window, "write_file", hold)
    try:
        getattr(window, action)()
        assert window.pending_writes == {job}
        assert not window.close()
        assert window.isVisible() and not output.exists()
    finally:
        finished.set()
    drain(app, lambda: not window.isVisible())
    assert not window.pending_writes and output.stat().st_size > 0


def test_session_restores_only_the_applied_filter_and_handles_legacy_results(
    desktop, capture, tmp_path
):
    app, window = desktop
    assert window.open_path(capture)
    drain(app, lambda: window.selected_frame is not None)
    window.filter_entry.setEditText("engineering")
    window.apply_filter()
    drain(app, lambda: "filter" not in window.pending_jobs)
    assert window.proxy.matches == {2}
    window.filter_type.setCurrentIndex(1)
    window.filter_entry.setEditText("41 43 4B")
    project = tmp_path / "filtered.polymorph"
    window.write_session(project, False)
    drain(app, lambda: not window.pending_writes)
    assert window.open_path(project, True)
    drain(app, lambda: "load" not in window.pending_jobs)
    assert window.filter_type.currentData() == "text"
    assert window.filter_entry.currentText() == "engineering"
    assert window.proxy.matches == {2}
    assert window.filter_snapshot_size == 4

    legacy = load_session(project)
    legacy.metadata["view"].pop("filter_applied")
    legacy.metadata["view"]["expression"] = "never applied"
    old_project = tmp_path / "legacy.polymorph"
    save_session(old_project, legacy.entries, legacy.metadata)
    assert window.open_path(old_project, True)
    drain(app, lambda: "load" not in window.pending_jobs)
    assert window.filter_entry.currentText() == "never applied"
    assert window.proxy.matches is None and window.proxy.rowCount() == 4
    assert "Apply the saved expression" in window.statusBar().currentMessage()


@pytest.mark.parametrize("project", [False, True])
def test_import_checks_cancellation_between_frames_and_closes_spool(
    project, capture, frames, tmp_path, monkeypatch
):
    source = capture
    if project:
        source = tmp_path / "source.polymorph"
        from polymorph.core.sessions import Entry

        save_session(source, (Entry(frame) for frame in frames), {})
    counts = []
    closed = []
    close = FrameStore.close

    def close_store(store):
        closed.append(store)
        close(store)

    monkeypatch.setattr(FrameStore, "close", close_store)
    with pytest.raises(ImportCancelled):
        read_workspace(
            source,
            project,
            WorkspaceLimits(spool_memory_bytes=0),
            cancelled=lambda: bool(counts),
            progress=counts.append,
        )
    assert counts == [1]
    assert len(closed) == 1
    with pytest.raises(ValueError, match="closed"):
        closed[0].read(0, 1)
    source.rename(tmp_path / "moved")


@pytest.mark.parametrize("action", ["cancel", "close", "edit"])
def test_pending_import_respects_cancellation_and_late_edits(
    action, desktop, capture, tmp_path, monkeypatch
):
    app, window = desktop
    assert window.open_path(capture)
    drain(app, lambda: window.selected_frame is not None)
    second = tmp_path / "other.pcapng"
    second.write_bytes(capture.read_bytes())
    release = Event()
    prompts = []

    def slow_import(path, session, limits, *, cancelled, progress):
        def first_frame(count):
            progress(count)
            assert release.wait(5)

        return read_workspace(path, session, limits, cancelled=cancelled, progress=first_frame)

    monkeypatch.setattr("polymorph.gui.window.read_workspace", slow_import)
    monkeypatch.setattr(
        QMessageBox,
        "question",
        lambda *_: prompts.append(True) or QMessageBox.StandardButton.Cancel,
    )
    try:
        assert window.open_path(second)
        drain(app, lambda: window.import_status.text() == "Frames read: 1")
        assert window.cancel_import_button.isVisible() and not window.open_action.isEnabled()
        if action == "cancel":
            window.cancel_import_button.click()
            assert not window.cancel_import_button.isEnabled()
        elif action == "close":
            assert not window.close() and window.isVisible()
            assert not window.cancel_import_button.isEnabled()
        else:
            window.working.replace(Span(0, 1), b"X")
            window.edited()
    finally:
        release.set()
        drain(app, lambda: "load" not in window.pending_jobs)
    assert window.source_path == capture and window.model.rowCount() == 4
    assert window.cancel_import_button.isHidden() and window.open_action.isEnabled()
    assert window.recent_files == [(capture, False)]
    if action == "close":
        drain(app, lambda: not window.isVisible())
    if action == "edit":
        assert prompts == [True] and window.working.data.startswith(b"X")
        assert window.statusBar().currentMessage() == "Kept the current workspace."
    else:
        assert not prompts and window.statusBar().currentMessage() == "Import canceled."


def test_recent_files_reopen_projects_and_persist_removal(desktop, capture, tmp_path):
    app, window = desktop
    assert window.open_path(capture)
    drain(app, lambda: "load" not in window.pending_jobs)
    project = tmp_path / "session with custom extension.db"
    window.write_session(project, False)
    drain(app, lambda: "save" not in window.pending_jobs)
    window.settings.sync()
    settings = QSettings(window.settings.fileName(), QSettings.Format.IniFormat)
    reopened = Window(settings)
    try:
        assert reopened.recent_files == [(project, True), (capture, False)]
        reopened.recent_menu.actions()[0].trigger()
        drain(app, lambda: "load" not in reopened.pending_jobs)
        assert reopened.project_path == project and reopened.model.rowCount() == 4
        assert reopened.recent_files == [(project, True), (capture, False)]
        reopened.recent_menu.actions()[-1].trigger()
        assert not reopened.recent_menu.isEnabled()
        assert not settings.contains("files/recent")
    finally:
        assert reopened.close()
