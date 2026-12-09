"""Qt desktop workspace for inspection, editing and passive capture."""

import csv
import errno
import json
import logging
import queue
import subprocess
from collections import Counter, OrderedDict
from dataclasses import asdict, replace
from html import escape
from itertools import groupby, islice, zip_longest
from pathlib import Path
from threading import Event, Thread

from PySide6.QtCore import QByteArray, QSettings, QSortFilterProxyModel, Qt, QTimer, Signal
from PySide6.QtGui import QAction, QActionGroup, QKeySequence
from PySide6.QtNetwork import QNetworkInterface
from PySide6.QtWidgets import (
    QAbstractItemView,
    QApplication,
    QCheckBox,
    QComboBox,
    QCompleter,
    QDialog,
    QDialogButtonBox,
    QDockWidget,
    QFileDialog,
    QFormLayout,
    QHBoxLayout,
    QInputDialog,
    QLabel,
    QListWidget,
    QListWidgetItem,
    QMainWindow,
    QMenu,
    QMessageBox,
    QPushButton,
    QSpinBox,
    QStyle,
    QTableView,
    QToolBar,
    QVBoxLayout,
    QWidget,
)

from polymorph.backends.capture import export_capture, pcap_omits_metadata
from polymorph.backends.http_audit import (
    AuditTlsConfigurationError,
    LocalHttpAudit,
    export_audit_report,
)
from polymorph.backends.wireshark import (
    PassiveCapture,
    display_matches,
    dissect,
    dissect_in_context,
    executable,
    field_catalog,
    interfaces,
    validate_capture_filter,
)
from polymorph.core.analysis import inspect_payload, tcp_stream
from polymorph.core.audit_correlation import correlate_audit_packets, verify_http_evidence
from polymorph.core.decode import decode
from polymorph.core.diagnostics import diagnostics
from polymorph.core.editing import MAX_UDP_PAYLOAD, WorkingCopy, resize_udp_payload, working_frame
from polymorph.core.files import atomic_path, paths_alias
from polymorph.core.frames import Field, Span
from polymorph.core.functions import run_source
from polymorph.core.neighbor_audit import audit_neighbors, export_neighbor_audit
from polymorph.core.provisioning_audit import audit_provisioning, export_provisioning_audit
from polymorph.core.rules import compile_rules, field_values
from polymorph.core.sample_layout import (
    MAX_SAMPLE_BYTES,
    MAX_SAMPLES,
    PREVIEW_BYTES,
    compare_layout,
)
from polymorph.core.sessions import save_session
from polymorph.core.statistics import capture_statistics, export_statistics
from polymorph.core.storage import (
    MAX_FRAMES,
    MAX_SPOOL_MEMORY_BYTES,
    MAX_WORKING_BYTES,
    MAX_WORKSPACE_BYTES,
    MIB,
    FrameStore,
    WorkspaceLimitError,
    WorkspaceLimits,
)
from polymorph.core.templates import ProtocolTemplate, fields_in, from_fields
from polymorph.core.validation import validate
from polymorph.gui.byte_interpreter import ByteInterpreter
from polymorph.gui.capture_fields import capture_fields
from polymorph.gui.conversations import ConversationPanel, endpoint_label
from polymorph.gui.filter_editor import DisplayFilterCompleter
from polymorph.gui.help import HelpCenter
from polymorph.gui.http_audit import HttpAuditPanel, HttpPayloadEvidence
from polymorph.gui.icons import toolbar_icon
from polymorph.gui.inspectors import BytesPanel, FieldEditor, PacketTree, compact_table
from polymorph.gui.models import HEADERS, SORT, PacketModel
from polymorph.gui.neighbor_audit import NeighborAuditPanel
from polymorph.gui.protocol_samples import ProtocolSamplesPanel
from polymorph.gui.provisioning_audit import ProvisioningAuditPanel
from polymorph.gui.statistics import StatisticsPanel
from polymorph.gui.tcp_stream import StreamPanel
from polymorph.gui.tools import DefinitionPanel, PythonPanel, TextViews
from polymorph.gui.workspace import (
    ImportCancelled,
    Workspace,
    capture_export_frames,
    capture_row,
    read_workspace,
)

LOG = logging.getLogger(__name__)
AREA = Qt.DockWidgetArea
CAPTURE_TYPES = "Capture files (*.pcap *.pcapng *.cap);;All files (*)"
PROJECT_TYPES = "Polymorph sessions (*.polymorph);;All files (*)"
RECENT_FILES_LIMIT = 10


class PacketFilter(QSortFilterProxyModel):
    def __init__(self):
        super().__init__()
        self.matches = None
        self.analysis_scope = None
        self.grouping = "none"
        self.hide_ignored = False
        self.setSortRole(SORT)

    def filterAcceptsRow(self, row, parent):
        frame = self.sourceModel().rows[row]
        entry = frame.entry
        return (
            (not self.hide_ignored or not entry.flags & 4)
            and (self.matches is None or entry.frame.number in self.matches)
            and (self.analysis_scope is None or self.analysis_scope(frame))
        )

    def lessThan(self, left, right):
        if self.grouping != "none":
            rows = self.sourceModel().rows
            lhs, rhs = rows[left.row()], rows[right.row()]
            if self.grouping == "protocol":
                a, b = lhs.summary.protocol, rhs.summary.protocol
            else:
                a = lhs.flow or (lhs.summary.protocol, ("", 0), ("", 0))
                b = rhs.flow or (rhs.summary.protocol, ("", 0), ("", 0))
            if a != b:
                return a < b
        return super().lessThan(left, right)


class Window(QMainWindow):
    completed = Signal(str, object, object, object)
    import_progress = Signal(object, int)

    def __init__(self, settings=None):
        super().__init__()
        self.settings = settings if settings is not None else QSettings()
        self.setWindowTitle("Polymorph Studio")
        self.setDockNestingEnabled(True)
        self.resize(1440, 900)
        self.project_path = None
        self.source_path = None
        self.workspace_revision = 0
        self.protocol_definition = None
        self.protocol_navigation = None
        self.protocol_request_id = 0
        self.evidence_navigation = None
        self.workspace_limits = self.preferences_limits()
        self.capture = None
        self.capture_setup = None
        self.capture_queue = queue.Queue(256)
        self.paused_rows = []
        self.pending_jobs = set()
        self.pending_writes = set()
        self.import_cancel = None
        self.changed_count = 0
        self.saved_count = 0
        self.autosaved_count = 0
        self.working = WorkingCopy(b"")
        self.copies = OrderedDict()
        self.original_size = 0
        self.working_size = 0
        self.toolbar_icons = []
        self.current = None
        self.requested_frame = None
        self.selected_frame = None
        self.original_frame = None
        self.active_field = None
        self.current_fields = ()
        self.last_flows = ()
        self.syncing = False
        self.tshark = executable("tshark") is not None
        self.dumpcap = executable("dumpcap") is not None
        self.completed.connect(self.finish, Qt.ConnectionType.QueuedConnection)
        self.import_progress.connect(self.show_import_progress, Qt.ConnectionType.QueuedConnection)
        self.model = PacketModel()
        self.proxy = PacketFilter()
        self.proxy.setSourceModel(self.model)
        self.packets = QTableView()
        self.packets.setAccessibleName(self.tr("Captured frames"))
        self.packets.setModel(self.proxy)
        compact_table(self.packets, 24)
        self.packets.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.packets.setSelectionMode(QAbstractItemView.SelectionMode.ExtendedSelection)
        self.packets.setSortingEnabled(True)
        self.packets.sortByColumn(0, Qt.SortOrder.AscendingOrder)
        self.packets.selectionModel().currentRowChanged.connect(self.packet_changed)
        self.packets.setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)
        self.packets.customContextMenuRequested.connect(self.packet_menu)
        header = self.packets.horizontalHeader()
        header.setSectionsMovable(True)
        for column, width in enumerate((96, 176, 176, 176, 105, 78)):
            self.packets.setColumnWidth(column, width)
        header.setStretchLastSection(True)
        header.setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)
        header.customContextMenuRequested.connect(self.columns_menu)
        self.configure_workspace()
        self.configure_docks()
        self.configure_actions()
        self.stats = QLabel()
        self.stats.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        self.recovery_warning = QLabel(self.tr("Recovery save failed"))
        self.recovery_warning.hide()
        self.import_status = QLabel()
        self.import_status.hide()
        self.cancel_import_button = QPushButton(self.tr("Cancel import"))
        self.cancel_import_button.setToolTip(
            self.tr("Stop reading the file and keep the current workspace")
        )
        self.cancel_import_button.clicked.connect(self.cancel_import)
        self.cancel_import_button.hide()
        self.statusBar().addPermanentWidget(self.import_status)
        self.statusBar().addPermanentWidget(self.cancel_import_button)
        self.statusBar().addPermanentWidget(self.recovery_warning)
        self.statusBar().addPermanentWidget(self.stats)
        self.statusBar().showMessage(self.tr("Ready. Open a capture or select a live interface."))
        self.capture_timer = QTimer(self)
        self.capture_timer.timeout.connect(self.drain_capture)
        self.capture_timer.start(70)
        self.autosave_timer = QTimer(self)
        self.autosave_timer.timeout.connect(self.autosave)
        self.configure_autosave()
        self.close_timer = QTimer(self)
        self.close_timer.setSingleShot(True)
        self.close_timer.setInterval(200)
        self.close_timer.timeout.connect(self.close)
        for key, restore in (
            ("layout/geometry", self.restoreGeometry),
            ("layout/docks", self.restoreState),
            ("layout/columns", header.restoreState),
        ):
            value = self.settings.value(key)
            if isinstance(value, QByteArray):
                restore(value)
        self.refresh_actions()
        self.update_status()
        if self.tshark:
            self.work("catalog", field_catalog, self.install_catalog, quiet=True)

    def configure_workspace(self):
        central = QWidget()
        layout = QVBoxLayout(central)
        layout.setContentsMargins(6, 5, 6, 2)
        layout.setSpacing(5)
        bar = QHBoxLayout()
        bar.setSpacing(5)
        self.filter_type = QComboBox()
        for label, key in (
            (self.tr("Text search"), "text"),
            (self.tr("Hex search"), "hex"),
            (self.tr("Field search"), "field"),
            (self.tr("TShark display filter"), "display"),
        ):
            self.filter_type.addItem(label, key)
        if not self.tshark:
            self.filter_type.model().item(3).setEnabled(False)
            self.filter_type.model().item(3).setToolTip(self.tr("TShark is required"))
        self.filter_type.currentIndexChanged.connect(self.update_filter_context)
        self.filter_type.setToolTip(self.tr("Search locally or apply a TShark display expression"))
        self.filter_entry = QComboBox()
        self.filter_entry.setEditable(True)
        self.filter_entry.setInsertPolicy(QComboBox.InsertPolicy.NoInsert)
        self.filter_entry.lineEdit().setClearButtonEnabled(True)
        self.filter_entry.lineEdit().setAccessibleName(self.tr("Search expression"))
        self.filter_entry.lineEdit().returnPressed.connect(self.apply_filter)
        self.filter_apply = QPushButton(self.tr("Apply"))
        self.filter_apply.clicked.connect(self.apply_filter)
        self.filter_apply.setToolTip(
            self.tr("Validate and apply the current expression (F1 for help)")
        )
        reset = QPushButton(self.tr("Clear"))
        reset.clicked.connect(self.clear_filter)
        reset.setToolTip(self.tr("Show all frames"))
        bar.addWidget(self.filter_type)
        bar.addWidget(self.filter_entry, 1)
        bar.addWidget(self.filter_apply)
        bar.addWidget(reset)
        self.clear_scope_button = QPushButton(self.tr("Clear analysis filter"))
        self.clear_scope_button.setToolTip(
            self.tr("Remove the filter applied from analysis results")
        )
        self.clear_scope_button.clicked.connect(lambda: self.set_analysis_scope(None))
        self.clear_scope_button.hide()
        bar.addWidget(self.clear_scope_button)
        self.filter_coverage = QLabel()
        self.filter_coverage.hide()
        bar.addWidget(self.filter_coverage)
        layout.addLayout(bar)
        self.filter_feedback = QLabel()
        self.filter_feedback.setTextFormat(Qt.TextFormat.PlainText)
        self.filter_feedback.setWordWrap(True)
        self.filter_feedback.hide()
        layout.addWidget(self.filter_feedback)
        layout.addWidget(self.packets)
        self.setCentralWidget(central)
        self.catalog = ()
        self.filter_revision = 0
        self.applied_filter = None
        self.filter_snapshot_size = None
        self.update_filter_context()
        self.filter_entry.editTextChanged.connect(lambda: self.update_filter_feedback())

    def install_catalog(self, names):
        self.catalog = names
        if self.filter_type.currentData() == "display":
            expression = self.filter_entry.currentText()
            position = self.filter_entry.lineEdit().cursorPosition()
            self.update_filter_context()
            self.filter_entry.setEditText(expression)
            self.filter_entry.lineEdit().setCursorPosition(position)

    def update_filter_context(self):
        key = self.filter_type.currentData()
        placeholders = {
            "text": self.tr("Search addresses, summaries and packet text"),
            "hex": self.tr("Example: 48 65 6c 6c 6f"),
            "field": self.tr("Example: ip.src=192.0.2.10 or tcp.dstport"),
            "display": self.tr("Example: tcp.port == 443"),
        }
        self.filter_entry.lineEdit().setPlaceholderText(placeholders[key])
        existing = self.settings.value(f"filters/{key}", [], list)
        self.filter_entry.blockSignals(True)
        self.filter_entry.clear()
        self.filter_entry.addItems(existing)
        self.filter_entry.setEditText("")
        self.filter_entry.blockSignals(False)
        edit = self.filter_entry.lineEdit()
        if key == "display":
            completer = DisplayFilterCompleter(self.catalog, edit)
        else:
            completer = QCompleter([], edit)
        self.filter_entry.setCompleter(completer)
        self.update_filter_feedback()

    def setup_dock(self, name, key, widget, area):
        dock = QDockWidget(name, self)
        dock.setObjectName(key)
        dock.setWidget(widget)
        self.addDockWidget(area, dock)
        self.docks.append(dock)
        return dock

    def configure_docks(self):
        self.docks = []
        self.tree = PacketTree()
        self.tree.frame_referenced.connect(lambda number: self.inspect_frame_evidence(number, None))
        self.tree.field_selected.connect(self.field_changed)
        self.tree.help_requested.connect(self.show_help)
        self.bytes = BytesPanel()
        self.bytes.byte_selected.connect(self.byte_changed)
        self.bytes.edited.connect(self.edited)
        inspector = self.setup_dock(
            self.tr("Packet Inspector"), "inspector", self.tree, AREA.BottomDockWidgetArea
        )
        self.hex_dock = self.setup_dock(
            self.tr("Hex Editor"), "hex", self.bytes, AREA.BottomDockWidgetArea
        )
        self.splitDockWidget(inspector, self.hex_dock, Qt.Orientation.Horizontal)
        self.resizeDocks([inspector, self.hex_dock], [680, 720], Qt.Orientation.Horizontal)
        self.resizeDocks([inspector, self.hex_dock], [350, 350], Qt.Orientation.Vertical)
        self.field_editor = FieldEditor()
        self.field_editor.edited.connect(self.edited)
        self.byte_interpreter = ByteInterpreter()
        self.bytes.range_changed.connect(
            lambda span: self.byte_interpreter.set_selection(self.bytes.model.working, span)
        )
        self.payload = TextViews()
        self.analysis = TextViews()
        self.conversation_panel = ConversationPanel()
        self.conversation_panel.show_frames.connect(self.filter_conversation)
        self.conversation_panel.follow_direction.connect(self.open_stream)
        self.statistics_panel = StatisticsPanel(self.conversation_panel)
        self.statistics_panel.filter_requested.connect(self.filter_statistics)
        self.statistics_panel.export_requested.connect(self.save_statistics)
        self.stream_panel = StreamPanel()
        self.stream_panel.inspect_requested.connect(self.inspect_frame_evidence)
        self.http_audit = HttpAuditPanel()
        self.http_audit.start_requested.connect(self.start_http_audit)
        self.http_audit.export_requested.connect(self.save_http_audit)
        self.http_audit.help_requested.connect(lambda: self.show_help("http-audit"))
        self.http_audit.packets_requested.connect(self.find_http_audit_packets)
        self.http_audit.evidence_requested.connect(self.inspect_frame_evidence)
        self.neighbor_audit = NeighborAuditPanel()
        self.neighbor_audit.refresh_requested.connect(self.scan_neighbors)
        self.neighbor_audit.inspect_requested.connect(self.inspect_frame_evidence)
        self.neighbor_audit.export_requested.connect(self.save_neighbor_audit)
        self.provisioning_audit = ProvisioningAuditPanel()
        self.provisioning_audit.refresh_requested.connect(self.scan_provisioning)
        self.provisioning_audit.inspect_requested.connect(self.inspect_frame_evidence)
        self.provisioning_audit.export_requested.connect(self.save_provisioning_audit)
        self.protocol = DefinitionPanel("protocol")
        self.protocol.run_requested.connect(self.test_template)
        self.protocol.changed.connect(self.protocol_changed)
        self.protocol.save_requested.connect(
            lambda path, text: self.export_text(
                "protocol-export", path, text, self.protocol.result.setText
            )
        )
        self.protocol_samples = ProtocolSamplesPanel()
        self.protocol_samples.inspect_requested.connect(self.inspect_template_sample)
        self.protocol_samples.export_requested.connect(self.export_template_comparison)
        self.rules = DefinitionPanel("rules")
        self.rules.run_requested.connect(self.simulate)
        self.rules.changed.connect(self.mark_dirty)
        self.rules.save_requested.connect(
            lambda path, text: self.export_text(
                "rule-export", path, text, self.rules.result.setText
            )
        )
        self.python = PythonPanel()
        self.python.requested.connect(self.run_python)
        self.python.changed.connect(self.mark_dirty)
        self.python.save_requested.connect(
            lambda path, text: self.export_text(
                "python-export", path, text, self.python.console.setPlainText
            )
        )
        self.panels = {}
        for title, key, panel in (
            (self.tr("Packet Editor"), "fields", self.field_editor),
            (self.tr("Payload Inspector"), "payload", self.payload),
            (self.tr("Byte Interpreter"), "interpret_bytes", self.byte_interpreter),
            (self.tr("Analysis Results"), "analysis", self.analysis),
            (self.tr("Capture Statistics"), "conversations", self.statistics_panel),
            (self.tr("TCP Stream"), "tcp_stream", self.stream_panel),
            (self.tr("Local HTTP Audit"), "http_audit", self.http_audit),
            (self.tr("Neighbor Audit"), "neighbor_audit", self.neighbor_audit),
            (self.tr("Provisioning Audit"), "provisioning_audit", self.provisioning_audit),
            (self.tr("Protocol Builder"), "protocol", self.protocol),
            (self.tr("Protocol Samples"), "protocol_samples", self.protocol_samples),
            (self.tr("Rule Builder"), "rules", self.rules),
            (self.tr("Python Functions"), "python", self.python),
        ):
            dock = self.setup_dock(title, key, panel, AREA.RightDockWidgetArea)
            if self.panels:
                self.tabifyDockWidget(next(iter(self.panels.values())), dock)
            self.panels[key] = dock
            dock.hide()

    def configure_actions(self):
        menus = {
            key: self.menuBar().addMenu(label)
            for key, label in (
                ("file", self.tr("&File")),
                ("edit", self.tr("&Edit")),
                ("view", self.tr("&View")),
                ("capture", self.tr("&Capture")),
                ("analyze", self.tr("&Analyze")),
                ("intercept", self.tr("&Intercept")),
                ("tools", self.tr("&Tools")),
                ("window", self.tr("&Window")),
                ("help", self.tr("&Help")),
            )
        }
        bar = QToolBar(self.tr("Capture toolbar"))
        bar.setObjectName("captureToolbar")
        bar.setMovable(True)
        bar.setToolButtonStyle(Qt.ToolButtonStyle.ToolButtonTextBesideIcon)
        self.addToolBar(bar)

        def action(menu, label, slot, shortcut=None, icon=None, toolbar=False):
            result = QAction(label, self)
            result.setToolTip(label.replace("&", "").rstrip("…"))
            result.triggered.connect(slot)
            if shortcut:
                result.setShortcut(shortcut)
            if icon:
                self.toolbar_icons.append((result, icon))
            menus[menu].addAction(result)
            if toolbar:
                bar.addAction(result)
            return result

        standard = QStyle.StandardPixmap
        self.open_action = action(
            "file",
            self.tr("&Open Capture…"),
            self.open_capture,
            QKeySequence.StandardKey.Open,
            standard.SP_DialogOpenButton,
            True,
        )
        self.open_session_action = action(
            "file", self.tr("Open Session…"), self.open_session, "Ctrl+Shift+O"
        )
        self.recent_menu = menus["file"].addMenu(self.tr("Open Recent"))
        self.recent_menu.setToolTipsVisible(True)
        self.recent_files = [
            (Path(item["path"]), item["session"])
            for item in self.settings.value("files/recent", [], list)[:RECENT_FILES_LIMIT]
            if isinstance(item, dict)
            and isinstance(item.get("path"), str)
            and Path(item["path"]).is_absolute()
            and bool(Path(item["path"]).name)
            and type(item.get("session")) is bool
        ]
        self.populate_recent_files()
        self.export_action = action(
            "file",
            self.tr("&Export Capture…"),
            self.export_original,
            "Ctrl+E",
            standard.SP_DialogSaveButton,
            True,
        )
        self.export_working_action = action(
            "file", self.tr("Export Working Copies…"), self.export_working
        )
        self.resize_udp_action = action(
            "file", self.tr("Export Packet with New UDP Payload…"), self.export_resized_udp
        )
        self.resize_udp_action.setToolTip(
            self.tr("Export a derived IPv4 or IPv6 UDP frame with adjusted lengths and checksums")
        )
        self.save_action = action(
            "file", self.tr("&Save Session"), self.save, QKeySequence.StandardKey.Save
        )
        action("file", self.tr("Save Session As…"), lambda: self.save(as_new=True), "Ctrl+Shift+S")
        self.recovery_action = action("file", self.tr("Open Recovery Session"), self.open_recovery)
        menus["file"].addSeparator()
        action("file", self.tr("E&xit"), self.close, QKeySequence.StandardKey.Quit)
        self.undo_action = action(
            "edit", self.tr("&Undo Packet Edit"), self.undo, QKeySequence.StandardKey.Undo
        )
        self.redo_action = action(
            "edit", self.tr("&Redo Packet Edit"), self.redo, QKeySequence.StandardKey.Redo
        )
        self.restore_action = action("edit", self.tr("Restore Original Packet"), self.restore)
        self.edit_udp_action = action(
            "edit", self.tr("Resize UDP Payload…"), self.resize_working_udp
        )
        self.find_action = action(
            "edit",
            self.tr("&Find Packets"),
            self.focus_filter,
            QKeySequence.StandardKey.Find,
            standard.SP_FileDialogContentsView,
            True,
        )
        action(
            "view",
            self.tr("Apply Filter"),
            self.apply_filter,
            "Ctrl+Return",
            standard.SP_DialogApplyButton,
            True,
        )
        action("view", self.tr("Clear Filter"), self.clear_filter, "Ctrl+Shift+F")
        self.ignored_action = action("view", self.tr("Hide Ignored Packets"), self.toggle_ignored)
        self.ignored_action.setCheckable(True)
        grouping = menus["view"].addMenu(self.tr("Group packet table"))
        self.group_actions = {}
        choices = QActionGroup(grouping)
        for key, label in (
            ("none", self.tr("None")),
            ("protocol", self.tr("By Protocol")),
            ("conversation", self.tr("By Conversation")),
        ):
            choice = grouping.addAction(label)
            choice.setCheckable(True)
            choice.triggered.connect(lambda _checked=False, key=key: self.set_grouping(key))
            choices.addAction(choice)
            self.group_actions[key] = choice
        self.group_actions["none"].setChecked(True)
        self.interface_action = action(
            "capture",
            self.tr("&Interfaces…"),
            self.configure_capture,
            "Ctrl+I",
            standard.SP_DriveNetIcon,
            True,
        )
        self.start_action = action(
            "capture", self.tr("&Start"), self.start_capture, "Ctrl+K", standard.SP_MediaPlay, True
        )
        self.stop_action = action(
            "capture",
            self.tr("S&top"),
            self.stop_capture,
            "Ctrl+Shift+K",
            standard.SP_MediaStop,
            True,
        )
        self.restart_action = action(
            "capture",
            self.tr("&Restart"),
            self.restart_capture,
            None,
            standard.SP_BrowserReload,
            True,
        )
        self.pause_action = action("capture", self.tr("&Pause Updates"), self.toggle_pause)
        self.pause_action.setCheckable(True)
        self.full_action = action(
            "analyze", self.tr("Dissect Selected Frame with TShark"), self.full_details
        )
        self.context_dissection_action = action(
            "analyze", self.tr("Dissect Selected Frame in Capture Context"), self.context_dissection
        )
        self.payload_action = action("analyze", self.tr("Inspect Payload"), self.show_payload)
        self.diff_action = action(
            "analyze", self.tr("Compare Original and Working Copy"), self.compare
        )
        self.stream_action = action("analyze", self.tr("Follow TCP Direction…"), self.follow_tcp)
        self.flow_action = action("analyze", self.tr("Endpoints and Conversations"), self.flows)
        self.neighbor_action = action("analyze", self.tr("Neighbor Audit"), self.scan_neighbors)
        self.neighbor_action.setToolTip(self.tr("Audit observed MAC claims in the capture"))
        self.provisioning_action = action(
            "analyze", self.tr("Provisioning Audit"), self.scan_provisioning
        )
        self.provisioning_action.setToolTip(
            self.tr("Audit advertised gateways and DNS servers in the capture")
        )
        self.export_flow_action = action(
            "analyze", self.tr("Export Conversation Statistics…"), self.save_flows
        )
        self.validation_action = action(
            "analyze", self.tr("Validate Structure and Checksums"), lambda: self.checksums(False)
        )
        self.repair_action = action(
            "analyze", self.tr("Recalculate Supported Checksums"), lambda: self.checksums(True)
        )
        self.template_action = action(
            "analyze", self.tr("Generate Protocol Template"), self.generate_template
        )
        bar.addSeparator()
        action(
            "intercept",
            self.tr("Local HTTP Audit"),
            self.interception,
            None,
            standard.SP_MessageBoxInformation,
            True,
        )
        action(
            "tools",
            self.tr("&Preferences…"),
            self.preferences,
            "Ctrl+,",
            standard.SP_FileDialogDetailedView,
            True,
        )
        action("tools", self.tr("Diagnostics…"), self.show_diagnostics)
        for dock in self.docks:
            menus["window"].addAction(dock.toggleViewAction())
        action("help", self.tr("Help Center"), self.context_help, "F1")
        action("help", self.tr("Diagnostics…"), self.show_diagnostics)
        self.refresh_icons()

    def refresh_icons(self):
        for action, symbol in self.toolbar_icons:
            action.setIcon(toolbar_icon(symbol, self.devicePixelRatioF(), self.palette()))

    def work(self, key, fn, callback, quiet=False, *, write=False, on_error=None):
        if key in self.pending_jobs:
            return False
        self.pending_jobs.add(key)
        if write:
            self.pending_writes.add(key)

        def run():
            try:
                result = fn()
            except Exception as error:
                LOG.info("%s: %s", key, error)
                self.completed.emit(key, None, None if quiet else str(error), on_error)
            else:
                self.completed.emit(key, result, None, callback)

        Thread(target=run, daemon=True, name=f"polymorph-{key}").start()
        self.refresh_actions()
        return True

    def write_file(self, key, path, operation, done=None, *, protected=None, on_error=None):
        if protected is None:
            protected = (self.source_path, self.project_path, self.recovery_path())
        conflict = self.tr("Choose a path different from the source capture or session.")

        def write():
            if any(source is not None and paths_alias(path, source) for source in protected):
                raise ValueError(conflict)
            operation()
            return str(path)

        def saved(name):
            self.statusBar().showMessage(self.tr("Exported %1").replace("%1", name), 5000)

        return self.work(key, write, done or saved, write=True, on_error=on_error)

    def export_text(self, job, filename, content, on_error=None):
        destination = Path(filename)

        def write():
            with atomic_path(destination) as temporary:
                temporary.write_text(content, encoding="utf-8")

        self.write_file(job, destination, write, on_error=on_error)

    def finish(self, key, result, error, callback):
        self.pending_jobs.discard(key)
        self.pending_writes.discard(key)
        if key == "load":
            canceled = self.import_cancel is not None and self.import_cancel.is_set()
            self.import_cancel = None
            self.import_status.hide()
            self.cancel_import_button.hide()
            if canceled:
                self.statusBar().showMessage(self.tr("Import canceled."), 5000)
                result, error = None, None
        if key == "capture":
            self.capture = None
            self.pause_action.setChecked(False)
            self.drain_capture()
        if error is not None:
            (callback or self.report_error)(error)
        elif callback is not None and result is not None:
            callback(result)
        if key == "selection":
            self.load_selection()
        if key in ("selection", "template-preview"):
            self.load_template_preview()
        self.refresh_actions()
        self.update_status()

    def report_error(self, message):
        self.statusBar().showMessage(message, 10000)
        QMessageBox.warning(self, self.tr("Polymorph Studio"), message)

    def mark_dirty(self):
        self.changed_count += 1
        self.refresh_actions()

    def refresh_actions(self):
        if not hasattr(self, "open_action") or not hasattr(self, "stop_action"):
            return
        busy = bool({"load", "capture-config", "save"} & self.pending_jobs)
        active = self.capture is not None
        selected = self.selected_frame is not None
        can_edit = not active and self.workspace_limits.working_bytes > 0
        self.bytes.set_editable(can_edit)
        self.field_editor.set_editable(can_edit)
        count = bool(self.model.rows)
        self.open_action.setEnabled(not busy and not active)
        self.open_session_action.setEnabled(not busy and not active)
        self.recent_menu.setEnabled(not busy and not active and bool(self.recent_files))
        self.interface_action.setEnabled(self.dumpcap and not busy and not active)
        self.start_action.setEnabled(self.dumpcap and not busy and not active)
        self.restart_action.setEnabled(self.dumpcap and self.capture_setup is not None and not busy)
        self.stop_action.setEnabled(active)
        self.pause_action.setEnabled(active)
        if not self.dumpcap:
            for action in (self.start_action, self.interface_action, self.restart_action):
                action.setToolTip(self.tr("Install Wireshark dumpcap to enable passive capture"))
        self.export_action.setEnabled(count and "export" not in self.pending_jobs)
        self.export_working_action.setEnabled(
            count and bool(self.working_size) and "export" not in self.pending_jobs
        )
        self.resize_udp_action.setEnabled(
            not active
            and selected
            and self.model.rows[self.current].summary.protocol == "UDP"
            and "udp-export" not in self.pending_jobs
        )
        self.edit_udp_action.setEnabled(
            self.resize_udp_action.isEnabled()
            and can_edit
            and "udp-resize" not in self.pending_jobs
        )
        self.save_action.setEnabled(
            (count or self.changed_count != self.saved_count)
            and not {"load", "save"} & self.pending_jobs
        )
        self.recovery_action.setEnabled(self.recovery_path().is_file() and not busy and not active)
        self.full_action.setEnabled(selected and self.tshark and "tshark" not in self.pending_jobs)
        self.context_dissection_action.setEnabled(
            selected and self.tshark and not active and "context" not in self.pending_jobs
        )
        if not self.tshark:
            tip = self.tr("Install TShark for extended protocol dissection")
            self.full_action.setToolTip(tip)
            self.context_dissection_action.setToolTip(tip)
        self.filter_apply.setEnabled(count and "filter" not in self.pending_jobs)
        for action in (
            self.payload_action,
            self.validation_action,
            self.template_action,
        ):
            action.setEnabled(selected)
        self.protocol.run_button.setEnabled(count and "template" not in self.pending_jobs)
        self.rules.run_button.setEnabled(count and "rules" not in self.pending_jobs)
        self.protocol_samples.export.setEnabled(
            self.protocol_samples.comparison is not None
            and "template-export" not in self.pending_jobs
        )
        self.flow_action.setEnabled(count and "flows" not in self.pending_jobs)
        can_scan_neighbors = bool(count) and "neighbor-audit" not in self.pending_jobs
        self.neighbor_action.setEnabled(can_scan_neighbors)
        self.neighbor_audit.refresh.setEnabled(can_scan_neighbors)
        self.neighbor_audit.export.setEnabled(
            self.neighbor_audit.report is not None and "neighbor-export" not in self.pending_jobs
        )
        can_scan_provisioning = bool(count) and "provisioning-audit" not in self.pending_jobs
        self.provisioning_action.setEnabled(can_scan_provisioning)
        self.provisioning_audit.refresh.setEnabled(can_scan_provisioning)
        self.provisioning_audit.export.setEnabled(
            self.provisioning_audit.report is not None
            and "provisioning-export" not in self.pending_jobs
        )
        self.export_flow_action.setEnabled(bool(self.last_flows) and "csv" not in self.pending_jobs)
        self.statistics_panel.export.setEnabled(
            self.statistics_panel.report is not None
            and "statistics-export" not in self.pending_jobs
        )
        self.http_audit.exporting = "audit-export" in self.pending_jobs
        self.http_audit.can_search_capture = (
            bool(count) and "audit-correlation" not in self.pending_jobs
        )
        self.http_audit.update_session()
        self.stream_action.setEnabled(
            count
            and any(flow.protocol == "TCP" for flow in self.last_flows)
            and "stream" not in self.pending_jobs
        )
        self.diff_action.setEnabled(selected and "compare" not in self.pending_jobs)
        self.repair_action.setEnabled(selected and can_edit and "checksum" not in self.pending_jobs)
        self.validation_action.setEnabled(selected and "checksum" not in self.pending_jobs)
        self.undo_action.setEnabled(can_edit and bool(self.working.undo_stack))
        self.redo_action.setEnabled(can_edit and bool(self.working.redo_stack))
        self.restore_action.setEnabled(can_edit and self.working.original != self.working.data)

    def update_status(self):
        self.stats.setText(
            self.tr("%1 shown / %2 frames · %3")
            .replace("%1", str(self.proxy.rowCount()))
            .replace("%2", str(len(self.model.rows)))
            .replace("%3", self.tr("Passive capture") if self.capture else self.tr("Offline"))
        )
        scanned = self.filter_snapshot_size
        total = len(self.model.rows)
        partial = scanned is not None and (self.capture is not None or scanned < total)
        if partial:
            text = self.tr("Filter snapshot · %1 of %2 frames scanned")
            self.filter_coverage.setText(text.replace("%1", str(scanned)).replace("%2", str(total)))
            self.filter_coverage.setToolTip(self.tr("Reapply the filter to include later packets."))
        self.filter_coverage.setVisible(partial)

    def discard_ok(self):
        if self.changed_count == self.saved_count:
            return True
        return (
            QMessageBox.question(
                self,
                self.tr("Unsaved session changes"),
                self.tr("Continue without saving the current session?"),
                QMessageBox.StandardButton.Discard | QMessageBox.StandardButton.Cancel,
                QMessageBox.StandardButton.Cancel,
            )
            == QMessageBox.StandardButton.Discard
        )

    def preferences_limits(self):
        defaults = WorkspaceLimits()
        return WorkspaceLimits(
            frames=max(
                1, min(MAX_FRAMES, self.settings.value("limits/frames", defaults.frames, int))
            ),
            total_bytes=MIB
            * max(
                1,
                min(
                    MAX_WORKSPACE_BYTES // MIB,
                    self.settings.value("limits/storage_mib", defaults.total_bytes // MIB, int),
                ),
            ),
            working_bytes=MIB
            * max(
                0,
                min(
                    MAX_WORKING_BYTES // MIB,
                    self.settings.value("limits/working_mib", defaults.working_bytes // MIB, int),
                ),
            ),
            spool_memory_bytes=MIB
            * max(
                0,
                min(
                    MAX_SPOOL_MEMORY_BYTES // MIB,
                    self.settings.value(
                        "limits/buffer_mib", defaults.spool_memory_bytes // MIB, int
                    ),
                ),
            ),
        )

    def open_path(self, path: Path, session=False):
        if self.capture is not None or {"load", "capture-config", "save"} & self.pending_jobs:
            return False
        if not self.discard_ok():
            return False
        path = path.absolute()
        revision = self.workspace_revision
        changes = self.changed_count
        cancel = Event()
        self.import_cancel = cancel
        self.import_status.setText(self.tr("Reading file…"))
        self.import_status.show()
        self.cancel_import_button.setEnabled(True)
        self.cancel_import_button.show()
        self.statusBar().showMessage(self.tr("Reading %1…").replace("%1", path.name))
        limits = self.preferences_limits()

        def read():
            try:
                return read_workspace(
                    path,
                    session,
                    limits,
                    cancelled=cancel.is_set,
                    progress=lambda count: self.import_progress.emit(cancel, count),
                )
            except ImportCancelled:
                return None

        def opened(workspace):
            if revision != self.workspace_revision or (
                changes != self.changed_count and not self.discard_ok()
            ):
                self.statusBar().showMessage(self.tr("Kept the current workspace."), 5000)
                return
            self.install_rows(workspace)
            if path != self.recovery_path():
                self.remember_recent_file(path, session)

        return self.work("load", read, opened)

    def show_import_progress(self, cancel, count):
        if cancel is self.import_cancel and not cancel.is_set():
            self.import_status.setText(self.tr("Frames read: %1").replace("%1", str(count)))

    def cancel_import(self):
        if self.import_cancel is not None:
            self.import_cancel.set()
            self.import_status.setText(self.tr("Canceling import…"))
            self.cancel_import_button.setEnabled(False)

    def populate_recent_files(self):
        self.recent_menu.clear()
        names = Counter(path.name for path, _session in self.recent_files)
        for path, session in self.recent_files:
            name = path.name if names[path.name] == 1 else str(path)
            action = self.recent_menu.addAction(name.replace("&", "&&"))
            action.setToolTip(f"<qt>{escape(str(path))}</qt>")
            action.triggered.connect(
                lambda checked=False, file=path, project=session: self.open_path(file, project)
            )
        self.recent_menu.addSeparator()
        self.recent_menu.addAction(self.tr("Clear Recent Files"), self.clear_recent_files)

    def remember_recent_file(self, path, session):
        path = path.absolute()
        self.recent_files = [
            (path, session),
            *((other, kind) for other, kind in self.recent_files if other != path),
        ][:RECENT_FILES_LIMIT]
        self.settings.setValue(
            "files/recent",
            [{"path": str(path), "session": session} for path, session in self.recent_files],
        )
        self.populate_recent_files()

    def clear_recent_files(self):
        self.recent_files.clear()
        self.settings.remove("files/recent")
        self.populate_recent_files()
        self.refresh_actions()

    def open_capture(self):
        path, _ = QFileDialog.getOpenFileName(self, self.tr("Open Capture"), filter=CAPTURE_TYPES)
        if path:
            self.open_path(Path(path))

    def open_session(self):
        path, _ = QFileDialog.getOpenFileName(self, self.tr("Open Session"), filter=PROJECT_TYPES)
        if path:
            self.open_path(Path(path), True)

    def open_recovery(self):
        if self.recovery_path().is_file():
            self.open_path(self.recovery_path(), True)

    def install_rows(self, workspace: Workspace):
        rows, metadata, path = workspace.rows, workspace.metadata, workspace.path
        self.source_path = workspace.source
        self.workspace_revision += 1
        self.reset_protocol_samples()
        self.evidence_navigation = None
        self.stream_panel.set_stream(None)
        self.workspace_limits = workspace.limits
        self.packets.selectionModel().clear()
        self.copies.clear()
        self.last_flows = ()
        self.statistics_panel.set_report(None)
        self.neighbor_audit.set_report(None)
        self.provisioning_audit.set_report(None)
        self.http_audit.clear_evidence()
        self.original_size = sum(row.entry.frame.captured_length for row in rows)
        self.working_size = sum(len(row.entry.working or b"") for row in rows)
        self.analysis.set_views({})
        self.clear_filter()
        self.recovery_warning.hide()
        self.model.set_rows(rows)
        self.project_path = None if path == self.recovery_path() else path
        self.python.set_sources(metadata.get("functions", {}))
        for key, panel in (("templates", self.protocol), ("rules", self.rules)):
            panel.source.setPlainText(metadata.get(key, "") or json.dumps(panel.initial, indent=2))
            panel.refresh()
        for key, restore in (
            ("layout", self.restoreState),
            ("columns", self.packets.horizontalHeader().restoreState),
        ):
            value = metadata.get(key)
            if isinstance(value, str) and len(value) < 131072:
                try:
                    restore(QByteArray(bytes.fromhex(value)))
                except ValueError:
                    pass
        view = metadata.get("view", {})
        if not isinstance(view, dict):
            view = {}
        kind = view.get("filter_type")
        kind_index = self.filter_type.findData(kind) if isinstance(kind, str) else -1
        self.filter_type.setCurrentIndex(max(0, kind_index))
        expression = view.get("expression")
        if not isinstance(expression, str):
            expression = ""
        self.filter_entry.setEditText(expression[: self.filter_entry.lineEdit().maxLength()])
        numbers = view.get("matches")
        restore_filter = (
            view.get("filter_applied") is True
            and kind_index >= 0
            and bool(expression.strip())
            and expression == self.filter_entry.currentText()
            and isinstance(numbers, list)
        )
        if restore_filter:
            self.applied_filter = (kind, expression)
            self.proxy.matches = {number for number in numbers[:MAX_FRAMES] if type(number) is int}
            scan_size = view.get("scanned_frames")
            if type(scan_size) is int and 0 <= scan_size <= len(rows):
                self.filter_snapshot_size = scan_size
        self.update_filter_feedback()
        ignored = view.get("hide_ignored") is True
        self.ignored_action.setChecked(ignored)
        self.toggle_ignored(ignored)
        group = view.get("grouping")
        if isinstance(group, str) and group in self.group_actions:
            self.set_grouping(group)
        elif path is not None:
            self.set_grouping("none")
        results = metadata.get("analysis")
        if isinstance(results, dict):
            self.analysis.set_views(
                {
                    key: value[:100_000]
                    for key, value in list(results.items())[:8]
                    if isinstance(key, str) and isinstance(value, str)
                }
            )
        self.changed_count = 0
        self.saved_count = 0
        self.autosaved_count = 0
        self.setWindowTitle(
            f"{self.project_path.name} — Polymorph Studio"
            if self.project_path
            else "Polymorph Studio"
        )
        self.packet_changed(self.proxy.index(0, 0), self.proxy.index(-1, -1))
        if self.proxy.rowCount():
            self.packets.setCurrentIndex(self.proxy.index(0, 0))
        message = self.tr("Loaded %1 frames").replace("%1", str(len(rows)))
        if isinstance(numbers, list) and not restore_filter:
            message += " · " + self.tr("Apply the saved expression to refresh the filter.")
        self.statusBar().showMessage(message, 5000)

    def export_original(self):
        self.export(False)

    def export_working(self):
        self.export(True)

    def export_resized_udp(self):
        reference = self.selected_frame
        if reference is None or not self.resize_udp_action.isEnabled():
            return
        data = self.working.data
        replacement = self.request_udp_replacement(
            self.tr("Derived UDP packet"),
            self.tr("Enter the full UDP payload in hexadecimal. The output is a new PCAPNG."),
        )
        if replacement is None:
            return
        filename, _ = QFileDialog.getSaveFileName(
            self, self.tr("Export Derived UDP Packet"), "derived-udp.pcapng", "PCAPNG (*.pcapng)"
        )
        if not filename:
            return
        destination = Path(filename)
        if destination.suffix.casefold() != ".pcapng":
            destination = destination.with_suffix(".pcapng")

        def write():
            derived = resize_udp_payload(working_frame(reference.load(), data), replacement)
            export_capture(destination, (derived,))

        self.write_file("udp-export", destination, write)

    def request_udp_replacement(self, title, prompt):
        data = self.working.data
        payload = next((field.span for field in self.current_fields if field.name == "data"), None)
        initial = data[payload.start : payload.end].hex(" ") if payload else ""
        replacement, accepted = QInputDialog.getMultiLineText(self, title, prompt, initial)
        if accepted:
            if len(replacement) > MAX_UDP_PAYLOAD * 4:
                self.report_error(self.tr("The hexadecimal input exceeds the UDP payload limit."))
                return None
            try:
                return bytes.fromhex(replacement)
            except ValueError:
                self.report_error(self.tr("Enter pairs of hexadecimal digits."))
        return None

    def resize_working_udp(self):
        original = self.original_frame
        if original is None or not self.edit_udp_action.isEnabled():
            return
        data = self.working.data
        replacement = self.request_udp_replacement(
            self.tr("Resize UDP Payload"),
            self.tr("Enter the complete new UDP payload as hexadecimal bytes."),
        )
        if replacement is None:
            return

        def apply(derived):
            if self.original_frame is not original or self.working.data is not data:
                self.statusBar().showMessage(
                    self.tr("The selected packet changed before the UDP edit finished."), 5000
                )
                return
            if data != derived.data:
                self.working.replace_packet(derived.data, "Resize UDP payload")
                self.edited(structure=True)

        self.work(
            "udp-resize",
            lambda: resize_udp_payload(working_frame(original, data), replacement),
            apply,
        )

    def export(self, working):
        pcapng_filter, pcap_filter = self.tr("PCAPNG (*.pcapng)"), self.tr("PCAP (*.pcap)")
        path, selected_filter = QFileDialog.getSaveFileName(
            self, self.tr("Export Capture"), "capture.pcapng", f"{pcapng_filter};;{pcap_filter}"
        )
        if not path:
            return
        destination = Path(path)
        if not destination.suffix:
            destination = destination.with_suffix(
                ".pcap" if selected_filter == pcap_filter else ".pcapng"
            )
        entries = tuple(row.entry for row in self.model.rows)
        if not entries:
            return
        allow_loss = include_notes = False
        if destination.suffix.casefold() == ".pcap":
            first_interface = entries[0].frame.capture.interface
            if any(
                pcap_omits_metadata(entry.frame.interface, entry.frame.capture, first_interface)
                for entry in entries
            ):
                answer = QMessageBox.question(
                    self,
                    self.tr("Classic PCAP metadata"),
                    self.tr(
                        "Classic PCAP will omit comments or capture interface metadata. Export anyway?"
                    ),
                    QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.Cancel,
                    QMessageBox.StandardButton.Cancel,
                )
                if answer != QMessageBox.StandardButton.Yes:
                    return
                allow_loss = True
        elif any(entry.comment and entry.frame.timestamp_ns is not None for entry in entries):
            message = self.tr("Include workspace notes as additional PCAPNG packet comments?")
            if any(entry.comment and entry.frame.timestamp_ns is None for entry in entries):
                message = self.tr(
                    "Include workspace notes as PCAPNG comments for timestamped packets? "
                    "Notes on packets without timestamps will stay in the project."
                )
            answer = QMessageBox.question(
                self,
                self.tr("Export workspace notes"),
                message,
                QMessageBox.StandardButton.Yes
                | QMessageBox.StandardButton.No
                | QMessageBox.StandardButton.Cancel,
                QMessageBox.StandardButton.No,
            )
            if answer == QMessageBox.StandardButton.Cancel:
                return
            include_notes = answer == QMessageBox.StandardButton.Yes
        frames = capture_export_frames(entries, working=working, include_notes=include_notes)

        self.write_file(
            "export",
            destination,
            lambda: export_capture(destination, frames, allow_metadata_loss=allow_loss),
        )

    def capture_configuration(self, devices, start):
        dialog = QDialog(self)
        dialog.setWindowTitle(self.tr("Passive Capture Interfaces"))
        form = QFormLayout(dialog)
        listing = QListWidget()
        listing.setSelectionMode(QAbstractItemView.SelectionMode.ExtendedSelection)
        listing.setAccessibleName(self.tr("Network interfaces"))
        qt_devices = QNetworkInterface.allInterfaces()
        for device in devices:
            interface = next(
                (
                    item
                    for item in qt_devices
                    if item.name().casefold() == device.name.casefold()
                    or item.name().strip("{}").casefold() in device.name.casefold()
                ),
                None,
            )
            line = device.name
            if device.description:
                line += " — " + device.description
            if interface is not None:
                up = bool(interface.flags() & QNetworkInterface.InterfaceFlag.IsUp)
                addresses = ", ".join(item.ip().toString() for item in interface.addressEntries())
                line += f" · {self.tr('Up') if up else self.tr('Down')}"
                if addresses:
                    line += " · " + addresses
            item = QListWidgetItem(line)
            item.setData(Qt.ItemDataRole.UserRole, device.name)
            listing.addItem(item)
            if self.capture_setup and device.name in self.capture_setup[0]:
                item.setSelected(True)
        form.addRow(listing)
        bpf = QComboBox()
        bpf.setEditable(True)
        bpf.setInsertPolicy(QComboBox.InsertPolicy.NoInsert)
        bpf.addItems(self.settings.value("filters/bpf", [], list))
        bpf.setEditText(self.capture_setup[1] if self.capture_setup else "")
        bpf.lineEdit().setPlaceholderText("tcp port 443")
        bpf.lineEdit().setAccessibleName(self.tr("Capture filter (BPF)"))
        bpf.setToolTip(self.tr("BPF is compiled by dumpcap when opening the selected interfaces"))
        form.addRow(self.tr("Capture filter (BPF)"), bpf)
        feedback = QLabel()
        feedback.setWordWrap(True)
        feedback.setTextFormat(Qt.TextFormat.PlainText)
        check = QPushButton(self.tr("Validate BPF…"))
        form.addRow(check, feedback)

        def selected_names():
            return tuple(item.data(Qt.ItemDataRole.UserRole) for item in listing.selectedItems())

        def validate_bpf():
            names, expression = selected_names(), bpf.currentText().strip()
            if not names:
                feedback.setText(self.tr("Select at least one capture interface."))
                return
            check.setEnabled(False)
            feedback.setText(self.tr("Validating capture filter…"))

            def compile_filter():
                try:
                    validate_capture_filter(names, expression)
                except (OSError, RuntimeError, ValueError, subprocess.SubprocessError) as error:
                    return False, str(error)
                return True, ""

            def show(result):
                if not dialog.isVisible():
                    return
                check.setEnabled(True)
                if (names, expression) != (selected_names(), bpf.currentText().strip()):
                    feedback.clear()
                    return
                ok, error = result
                feedback.setText(
                    self.tr("Dumpcap compiled the filter for the selected interfaces.")
                    if ok
                    else error
                )

            if not self.work("validate-bpf", compile_filter, show):
                check.setEnabled(True)

        check.clicked.connect(validate_bpf)
        help_button = QPushButton("?")
        help_button.setAccessibleName(self.tr("Help for capture filters"))
        help_button.clicked.connect(lambda: self.show_help("bpf"))
        form.addRow(self.tr("Capture filter help"), help_button)
        buttons = QDialogButtonBox(
            QDialogButtonBox.StandardButton.Ok | QDialogButtonBox.StandardButton.Cancel
        )
        buttons.accepted.connect(dialog.accept)
        buttons.rejected.connect(dialog.reject)
        form.addRow(buttons)
        if dialog.exec() == QDialog.DialogCode.Accepted:
            names = selected_names()
            if not names:
                self.report_error(self.tr("Select at least one capture interface."))
                return
            expression = bpf.currentText().strip()
            self.capture_setup = names, expression
            if expression:
                old = self.settings.value("filters/bpf", [], list)
                self.settings.setValue(
                    "filters/bpf",
                    ([expression] + [item for item in old if item != expression])[:20],
                )
            self.refresh_actions()
            if start:
                self.start_capture()

    def configure_capture(self, start=False):
        self.work(
            "capture-config", interfaces, lambda devices: self.capture_configuration(devices, start)
        )

    def start_capture(self):
        if self.capture or {"load", "save"} & self.pending_jobs:
            return
        if not self.capture_setup:
            self.configure_capture(start=True)
            return
        if not self.discard_ok():
            return
        limits = self.preferences_limits()
        self.install_rows(Workspace([], {}, None, limits))
        self.capture = PassiveCapture(*self.capture_setup)
        capture = self.capture
        self.paused_rows.clear()

        def run():
            store = FrameStore(limits)

            def handle(frame):
                row = capture_row(store, frame)
                while not capture.stop_requested.is_set():
                    try:
                        self.capture_queue.put(row, timeout=0.1)
                        break
                    except queue.Full:
                        pass

            try:
                capture.run(handle)
            except WorkspaceLimitError as error:
                return str(error)
            return self.tr("Capture stopped")

        self.work("capture", run, lambda notice: self.statusBar().showMessage(notice, 8000))
        self.statusBar().showMessage(self.tr("Passive capture running"))
        self.update_status()

    def stop_capture(self):
        if self.capture:
            self.capture.stop()
            self.statusBar().showMessage(self.tr("Stopping capture…"))

    def restart_capture(self):
        if self.capture:
            self.stop_capture()
            QTimer.singleShot(100, self.restart_capture)
        elif "capture" not in self.pending_jobs:
            self.start_capture()

    def drain_capture(self):
        rows = []
        for _ in range(512):
            try:
                rows.append(self.capture_queue.get_nowait())
            except queue.Empty:
                break
        if self.pause_action.isChecked():
            self.paused_rows.extend(rows)
            return
        if self.paused_rows or rows:
            rows = self.paused_rows + rows
            self.paused_rows.clear()
            empty = not self.model.rows
            self.original_size += sum(row.entry.frame.captured_length for row in rows)
            self.model.append(rows)
            if empty and self.proxy.rowCount():
                self.packets.setCurrentIndex(self.proxy.index(0, 0))
            self.mark_dirty()
            self.update_status()

    def toggle_pause(self):
        if not self.pause_action.isChecked():
            self.drain_capture()

    def toggle_ignored(self, checked):
        self.proxy.hide_ignored = checked
        self.proxy.invalidateFilter()
        self.update_status()

    def focus_filter(self):
        self.filter_entry.setFocus()
        self.filter_entry.lineEdit().selectAll()

    def clear_filter(self):
        self.filter_revision += 1
        self.applied_filter = None
        self.filter_snapshot_size = None
        self.filter_entry.setEditText("")
        self.update_filter_feedback()
        self.proxy.matches = None
        self.proxy.analysis_scope = None
        self.clear_scope_button.hide()
        self.proxy.invalidateFilter()
        if hasattr(self, "stats"):
            self.update_status()

    def apply_filter(self):
        key, expression = self.filter_draft()
        if not expression:
            self.clear_filter()
            return
        if "filter" in self.pending_jobs:
            return
        if key == "display" and not self.tshark:
            self.update_filter_feedback(self.tr("TShark is required"))
            return
        field, sep, expected = expression.partition("=")
        field, expected = field.strip(), expected.strip()
        if key == "field" and not field:
            self.update_filter_feedback(self.tr("Enter a field name before the equals sign."))
            return
        folded = expression.casefold()
        try:
            needle = bytes.fromhex(expression) if key == "hex" else folded.encode("utf-8")
        except ValueError:
            self.update_filter_feedback(self.tr("Enter hexadecimal byte pairs such as 48 65 6c."))
            return
        rows = tuple((row.entry, row.summary) for row in self.model.rows)
        self.filter_revision += 1
        revision = self.filter_revision
        self.update_filter_feedback()

        def matches():
            if key == "display":
                return display_matches((entry.frame.load() for entry, _ in rows), expression)
            found = set()
            for entry, summary in rows:
                frame = entry.frame
                if key == "hex":
                    ok = needle in frame.data
                elif key == "field":
                    ok = any(
                        node.name == field and (not sep or node.value == expected)
                        for node in fields_in(decode(frame.load()).fields)
                    )
                else:
                    values = " ".join(
                        (
                            summary.source,
                            summary.destination,
                            summary.protocol,
                            summary.info,
                            entry.comment,
                            *frame.capture.comments,
                        )
                    ).casefold()
                    ok = folded in values or needle in frame.data.lower()
                if ok:
                    found.add(frame.number)
            return found

        def show(found):
            if revision != self.filter_revision:
                return
            self.applied_filter = (key, expression)
            self.proxy.matches = found
            self.filter_snapshot_size = len(rows)
            self.proxy.invalidateFilter()
            history = self.settings.value(f"filters/{key}", [], list)
            history = [expression] + [item for item in history if item != expression]
            self.settings.setValue(f"filters/{key}", history[:20])
            if self.filter_type.currentData() == key and self.filter_entry.findText(expression) < 0:
                self.filter_entry.addItem(expression)
            self.statusBar().showMessage(self.tr("Filter applied"), 3000)
            self.update_filter_feedback()
            self.update_status()

        def failed(message):
            if revision == self.filter_revision and (key, expression) == self.filter_draft():
                self.update_filter_feedback(message)

        self.work("filter", matches, show, on_error=failed)

    def filter_draft(self):
        return self.filter_type.currentData(), self.filter_entry.currentText().strip()

    def update_filter_feedback(self, error=""):
        parts = []
        details = error[:1024]
        if error:
            summary = " ".join(details.split())
            if len(summary) > 160:
                summary = summary[:159] + "…"
            parts.append(self.tr("Filter could not be applied. %1").replace("%1", summary))
        if self.applied_filter is not None and self.applied_filter != self.filter_draft():
            mode, expression = self.applied_filter
            name = self.filter_type.itemText(self.filter_type.findData(mode))
            label = expression if len(expression) <= 80 else expression[:79] + "…"
            parts.append(
                self.tr("Active filter (%1) — %2").replace("%1", name).replace("%2", label)
            )
            if not details:
                details = expression
        self.filter_feedback.setText("  ".join(parts))
        self.filter_feedback.setToolTip(f"<qt>{escape(details)}</qt>" if details else "")
        self.filter_feedback.setVisible(bool(parts))

    def filter_conversation(self, flow):
        if flow is None:
            self.set_analysis_scope(None)
            return
        protocol, a, b = flow
        self.set_analysis_scope(
            lambda row: row.flow == flow, f"{protocol} · {endpoint_label(a)} ↔ {endpoint_label(b)}"
        )

    def filter_statistics(self, kind, value):
        if kind == "endpoint":
            address = value.address
            self.set_analysis_scope(
                lambda row: address in (row.summary.source, row.summary.destination), address
            )
        elif kind == "protocol":
            protocol = value.protocol
            self.set_analysis_scope(
                lambda row: row.summary.protocol == protocol, protocol or self.tr("Undecoded")
            )
        elif kind == "interval":

            def contains_timestamp(row):
                timestamp = row.entry.frame.timestamp_ns
                return timestamp is not None and value.start_ns <= timestamp < value.end_ns

            self.set_analysis_scope(contains_timestamp, self.tr("Selected timeline interval"))
        elif kind == "untimed":
            self.set_analysis_scope(
                lambda row: row.entry.frame.timestamp_ns is None, self.tr("Untimestamped packets")
            )

    def set_analysis_scope(self, predicate, label=""):
        self.proxy.analysis_scope = predicate
        self.clear_scope_button.setVisible(predicate is not None)
        self.clear_scope_button.setToolTip(
            label or self.tr("Remove the filter applied from analysis results")
        )
        self.proxy.invalidateFilter()
        if label:
            self.statusBar().showMessage(label, 5000)
        self.update_status()

    def set_grouping(self, key):
        self.group_actions[key].setChecked(True)
        if key != self.proxy.grouping:
            self.proxy.grouping = key
            self.proxy.invalidate()

    def columns_menu(self, point):
        menu = QMenu(self)
        for index in range(len(HEADERS)):
            action = menu.addAction(self.model.headerData(index, Qt.Orientation.Horizontal))
            action.setCheckable(True)
            action.setChecked(not self.packets.isColumnHidden(index))
            action.triggered.connect(
                lambda show, index=index: self.packets.setColumnHidden(index, not show)
            )
        menu.exec(self.packets.horizontalHeader().mapToGlobal(point))

    def packet_menu(self, point):
        index = self.packets.indexAt(point)
        if not index.isValid():
            return
        row = self.proxy.mapToSource(index).row()
        entry = self.model.rows[row].entry
        menu = QMenu(self)
        for bit, label in (
            (1, self.tr("Mark Packet")),
            (
                2,
                self.tr("Favorite"),
            ),
            (4, self.tr("Ignore Packet")),
        ):
            action = menu.addAction(label)
            action.setCheckable(True)
            action.setChecked(bool(entry.flags & bit))
            action.triggered.connect(
                lambda _checked, bit=bit: self.annotate(
                    row, replace(entry, flags=entry.flags ^ bit)
                )
            )
        menu.addAction(self.tr("Edit Workspace Note…"), lambda: self.comment(row))
        menu.exec(self.packets.viewport().mapToGlobal(point))

    def annotate(self, row, entry):
        previous = self.model.rows[row].entry
        self.model.rows[row].entry = entry
        if self.selected_frame is entry.frame and entry.comment != previous.comment:
            groups = tuple(
                field for field in self.current_fields if field.name != "capture.metadata"
            )
            self.current_fields = (capture_fields(entry.frame, entry.comment), *groups)
            self.tree.set_fields(self.current_fields, self.working)
        self.model.row_changed(row)
        self.proxy.invalidateFilter()
        self.mark_dirty()
        self.update_status()

    def comment(self, row):
        entry = self.model.rows[row].entry
        text, ok = QInputDialog.getMultiLineText(
            self, self.tr("Workspace Note"), self.tr("Note"), entry.comment
        )
        if ok:
            self.annotate(row, replace(entry, comment=text[:8192]))

    def packet_changed(self, current, previous):
        self.current = self.proxy.mapToSource(current).row() if current.isValid() else None
        reference = self.model.rows[self.current].entry.frame if self.current is not None else None
        if reference is self.requested_frame:
            return
        if self.protocol_navigation is not None and self.protocol_navigation[1] is not reference:
            self.protocol_navigation = None
            self.protocol_request_id += 1
        if self.evidence_navigation is not None and self.evidence_navigation[0] is not reference:
            self.evidence_navigation = None
        self.requested_frame = reference
        self.selected_frame = None
        self.original_frame = None
        self.active_field = None
        self.current_fields = ()
        self.working = WorkingCopy(b"")
        self.payload.set_views({})
        self.tree.set_fields((), self.working)
        self.bytes.reset(self.working)
        self.field_editor.set_field(None, self.working)
        self.load_selection()
        self.refresh_actions()

    def load_selection(self):
        reference = self.requested_frame
        if (
            reference is None
            or self.current is None
            or self.selected_frame is reference
            or "selection" in self.pending_jobs
        ):
            return
        entry = self.model.rows[self.current].entry

        def read():
            try:
                frame = reference.load()
            except OSError as error:
                return None, str(error)
            display = working_frame(frame, entry.working) if entry.working is not None else frame
            return frame, decode(display).fields

        def show(result):
            if self.requested_frame is not reference or self.current is None:
                return
            frame, fields = result
            if frame is None:
                self.requested_frame = None
                self.report_error(fields)
                return
            self.selected_frame = reference
            self.original_frame = frame
            entry = self.model.rows[self.current].entry
            self.working = self.copies.get(frame.number) or WorkingCopy(frame.data, entry.working)
            self.current_fields = (capture_fields(frame, entry.comment), *fields)
            self.tree.set_fields(self.current_fields, self.working)
            self.bytes.reset(self.working)
            self.field_editor.set_field(None, self.working)
            self.highlight_frame_evidence()

        self.work("selection", read, show)

    def field_changed(self, field):
        self.active_field = field if isinstance(field, Field) else None
        self.field_editor.set_field(self.active_field, self.working)
        if not self.syncing and self.active_field and self.active_field.span:
            self.bytes.show_span(self.active_field.span)

    def byte_changed(self, offset):
        self.syncing = True
        try:
            self.tree.select_byte(offset)
        finally:
            self.syncing = False

    def refresh_working_layout(self, entry):
        self.active_field = None
        self.protocol_request_id += 1
        frame = working_frame(self.original_frame, self.working.data)
        self.current_fields = (capture_fields(entry.frame, entry.comment), *decode(frame).fields)
        self.bytes.reset(self.working)
        self.tree.set_fields(self.current_fields, self.working)
        self.field_editor.set_field(None, self.working)
        self.payload.set_views({})

    def edited(self, structure=False):
        if self.current is None or self.selected_frame is None or self.capture is not None:
            return
        row = self.model.rows[self.current]
        entry = row.entry
        updated = self.working.data if self.working.data != self.working.original else None
        new_size = self.working_size - len(entry.working or b"") + len(updated or b"")
        try:
            self.workspace_limits.check(len(self.model.rows), self.original_size, new_size)
        except WorkspaceLimitError as error:
            self.working = WorkingCopy(self.working.original, entry.working)
            self.copies.pop(entry.frame.number, None)
            self.refresh_working_layout(entry)
            self.report_error(str(error))
            return
        self.working_size = new_size
        self.copies[entry.frame.number] = self.working
        self.copies.move_to_end(entry.frame.number)
        if len(self.copies) > 16:
            self.copies.popitem(last=False)
        patches = tuple(
            f"{patch.label} @ 0x{patch.span.start:X} "
            + (
                f"({len(patch.before)} → {len(patch.after)} bytes)"
                if len(patch.before) != len(patch.after)
                else f"({patch.span.size} bytes)"
            )
            for patch in self.working.undo_stack
        )
        row.entry = replace(entry, working=updated, history=patches or entry.history)
        if structure:
            self.refresh_working_layout(row.entry)
        else:
            self.bytes.model.changed()
            self.bytes.update_selection()
            self.tree.refresh_values()
            self.field_editor.set_field(self.active_field, self.working)
        self.mark_dirty()

    def undo(self):
        if self.packets.hasFocus() or self.bytes.table.hasFocus() or self.tree.hasFocus():
            patch = self.working.undo()
            if patch is not None:
                self.edited(structure=patch.structure)

    def redo(self):
        if self.packets.hasFocus() or self.bytes.table.hasFocus() or self.tree.hasFocus():
            patch = self.working.redo()
            if patch is not None:
                self.edited(structure=patch.structure)

    def restore(self):
        self.working.replace_packet(self.working.original, "Restore original")
        self.edited(structure=True)

    def reveal(self, key):
        dock = self.panels[key]
        dock.show()
        dock.raise_()

    def full_details(self):
        if self.original_frame is None:
            return
        original, data = self.original_frame, self.working.data

        def show(nodes):
            if self.original_frame is not original or self.working.data is not data:
                return
            self.add_dissected_fields("tshark", "TShark", nodes)

        self.work("tshark", lambda: dissect(working_frame(original, data)), show)

    def add_dissected_fields(self, name, label, nodes):
        self.current_fields = tuple(field for field in self.current_fields if field.name != name)
        self.current_fields += (Field(name, label, children=nodes),)
        self.tree.set_fields(self.current_fields, self.working)

    def context_dissection(self):
        reference = self.selected_frame
        if reference is None or self.capture is not None:
            return
        frames = tuple(row.entry.frame for row in self.model.rows)

        def read():
            return dissect_in_context((item.load() for item in frames), reference.number)

        def show(nodes):
            if self.selected_frame is reference:
                self.add_dissected_fields(
                    "tshark.context", self.tr("TShark capture context"), nodes
                )
                self.statusBar().showMessage(self.tr("Context dissection complete"), 5000)

        if self.work("context", read, show):
            self.statusBar().showMessage(self.tr("Dissecting capture context…"))

    def show_payload(self):
        reference = self.selected_frame
        if reference is None:
            return
        data = self.working.data

        def read():
            span = decode(working_frame(reference.load(), data)).payload
            return inspect_payload(span.read(data)) if span is not None else {}

        def show(views):
            if self.selected_frame is reference and self.working.data is data:
                if not views:
                    views = {
                        self.tr("Summary"): self.tr("The selected frame has no mapped payload.")
                    }
                self.payload.set_views(views)
                self.reveal("payload")

        self.work("payload", read, show)

    def flows(self):
        revision = self.workspace_revision
        rows = tuple((row.entry.frame, row.summary) for row in self.model.rows)

        def calculate():
            report = capture_statistics(rows)
            details = (
                "\n".join(
                    f"{flow.protocol:4}  {endpoint_label(flow.a)} ↔ {endpoint_label(flow.b)}  "
                    f"{flow.packets_ab}/{flow.packets_ba} frames  {flow.bytes_ab}/{flow.bytes_ba} B"
                    for flow in report.conversations[:10000]
                ),
                "\n".join(
                    f"{item.protocol:20} {item.frames:8} frames  {item.wire_bytes} B"
                    for item in report.protocols
                ),
                "\n".join(
                    f"{item.address:40} {item.sent_frames}/{item.received_frames} frames  "
                    f"{item.sent_bytes}/{item.received_bytes} B"
                    for item in report.endpoints[:10000]
                ),
                "\n".join(
                    f"{item.start_ns}…{item.end_ns}  {item.frames} frames  {item.wire_bytes} B"
                    for item in report.timeline
                ),
            )
            return report, details

        def show(result):
            if revision != self.workspace_revision:
                return
            report, (flows, protocols, endpoints, distribution) = result
            self.last_flows = report.conversations
            self.statistics_panel.set_report(report)
            self.analysis.set_views(
                {
                    self.tr("Conversations"): flows
                    or self.tr("No TCP or UDP conversations in this capture."),
                    self.tr("Protocols"): protocols,
                    self.tr("Endpoints"): endpoints,
                    self.tr("Timeline"): distribution,
                }
            )
            self.reveal("conversations")

        self.work("flows", calculate, show)

    def scan_neighbors(self):
        self.scan_network_audit(
            "neighbor-audit",
            "neighbor_audit",
            audit_neighbors,
            lambda info: info.protocol in ("ARP", "ICMPv6"),
            self.tr("Analyzing address claims…"),
        )

    def scan_provisioning(self):
        self.scan_network_audit(
            "provisioning-audit",
            "provisioning_audit",
            audit_provisioning,
            lambda info: info.protocol == "ICMPv6"
            or (info.protocol == "UDP" and info.source_port == 67),
            self.tr("Reading gateway and DNS announcements…"),
        )

    def scan_network_audit(self, job, dock, analyze, accepts, message):
        revision = self.workspace_revision
        rows = tuple(self.model.rows)

        def find():
            return analyze(
                row.entry.frame.load()
                for row in rows
                if row.entry.frame.link_type == 1 and accepts(row.summary)
            )

        def show(report):
            if revision != self.workspace_revision:
                return
            self.panels[dock].widget().set_report(report)
            self.reveal(dock)
            self.statusBar().clearMessage()

        if self.work(job, find, show):
            self.statusBar().showMessage(message, 5000)

    def save_neighbor_audit(self):
        self.save_network_audit(
            "neighbor-export",
            self.neighbor_audit.report,
            self.tr("Export neighbor audit…"),
            "neighbor-audit.json",
            export_neighbor_audit,
        )

    def save_provisioning_audit(self):
        self.save_network_audit(
            "provisioning-export",
            self.provisioning_audit.report,
            self.tr("Export provisioning audit…"),
            "provisioning-audit.json",
            export_provisioning_audit,
        )

    def save_network_audit(self, job, report, title, suggestion, export):
        if report is None or job in self.pending_jobs:
            return
        filename, _ = QFileDialog.getSaveFileName(self, title, suggestion, "JSON (*.json)")
        if not filename:
            return
        path = Path(filename)
        if not path.suffix:
            path = path.with_suffix(".json")

        self.write_file(job, path, lambda: export(path, report))

    def save_statistics(self):
        report = self.statistics_panel.report
        if report is None or "statistics-export" in self.pending_jobs:
            return
        filename, _ = QFileDialog.getSaveFileName(
            self, self.tr("Export capture statistics"), "capture-statistics.json", "JSON (*.json)"
        )
        if not filename:
            return
        path = Path(filename)
        if not path.suffix:
            path = path.with_suffix(".json")

        self.write_file("statistics-export", path, lambda: export_statistics(path, report))

    def save_flows(self):
        if not self.last_flows:
            return
        path, _ = QFileDialog.getSaveFileName(
            self, self.tr("Export Conversations"), "conversations.csv", "CSV (*.csv)"
        )
        if not path:
            return
        destination = Path(path)
        flows = self.last_flows

        def write():
            with (
                atomic_path(destination) as temporary,
                temporary.open("w", newline="", encoding="utf-8") as file,
            ):
                writer = csv.writer(file)
                writer.writerow(
                    (
                        "protocol",
                        "a_ip",
                        "a_port",
                        "b_ip",
                        "b_port",
                        "frames_a_b",
                        "frames_b_a",
                        "bytes_a_b",
                        "bytes_b_a",
                        "first_ns",
                        "last_ns",
                    )
                )
                for flow in flows:
                    writer.writerow(
                        (
                            flow.protocol,
                            *flow.a,
                            *flow.b,
                            flow.packets_ab,
                            flow.packets_ba,
                            flow.bytes_ab,
                            flow.bytes_ba,
                            flow.first,
                            flow.last,
                        )
                    )

        self.write_file("csv", destination, write)

    def follow_tcp(self):
        choices = [
            (source, destination)
            for flow in islice((item for item in self.last_flows if item.protocol == "TCP"), 5000)
            for source, destination in ((flow.a, flow.b), (flow.b, flow.a))
        ]
        if not choices:
            self.statusBar().showMessage(self.tr("No TCP conversation is available."), 5000)
            return
        labels = [f"[{a[0]}]:{a[1]} → [{b[0]}]:{b[1]}" for a, b in choices]
        label, accepted = QInputDialog.getItem(
            self, self.tr("Follow TCP Direction…"), self.tr("Select direction"), labels, 0, False
        )
        if not accepted:
            return
        self.open_stream(*choices[labels.index(label)])

    def open_stream(self, source, destination):
        label = f"{endpoint_label(source)} → {endpoint_label(destination)}"
        revision = self.workspace_revision
        a, b = sorted((source, destination))
        flow = ("TCP", a, b)
        frames = tuple(row.entry.frame for row in self.model.rows if row.flow == flow)

        def calculate():
            result = tcp_stream((frame.load() for frame in frames), source, destination)
            remaining = 32768
            sections = []
            for offset, data in result.chunks:
                if not remaining:
                    break
                sample = data[:remaining]
                sections.append(f"[{offset:+d}] {sample.hex(' ')}")
                remaining -= len(sample)
            return result, "\n".join(sections)

        def show(data):
            if revision != self.workspace_revision:
                return
            result, sections = data
            self.stream_panel.set_stream(result, label)
            self.analysis.set_views(
                {
                    self.tr("Stream summary"): self.stream_panel.summary.text(),
                    self.tr("First 32768 stream bytes"): sections,
                }
            )
            self.reveal("tcp_stream")

        self.work("stream", calculate, show)

    def inspect_frame_evidence(self, number, span):
        for row, item in enumerate(self.model.rows):
            if item.entry.frame.number == number:
                break
        else:
            return
        index = self.proxy.mapFromSource(self.model.index(row, 0))
        if not index.isValid():
            self.statusBar().showMessage(
                self.tr("Clear the packet filter to inspect this evidence frame."), 5000
            )
            return
        self.evidence_navigation = (item.entry.frame, span) if span is not None else None
        self.packets.setCurrentIndex(index)
        self.packets.scrollTo(index)
        self.highlight_frame_evidence()

    def highlight_frame_evidence(self):
        if self.evidence_navigation is None:
            return
        reference, span = self.evidence_navigation
        if reference is not self.selected_frame:
            return
        self.evidence_navigation = None
        self.hex_dock.show()
        self.hex_dock.raise_()
        if span.end > len(self.working.original):
            return
        original = span.read(self.working.original)
        if self.working.data[span.start : span.end] == original:
            self.byte_changed(span.start)
            self.bytes.show_span(span)
            return
        dialog = QDialog(self)
        dialog.setAttribute(Qt.WidgetAttribute.WA_DeleteOnClose)
        dialog.setWindowTitle(
            self.tr("Original bytes · Frame %1").replace("%1", str(reference.number))
        )
        dialog.resize(780, 440)
        layout = QVBoxLayout(dialog)
        layout.addWidget(
            QLabel(
                self.tr(
                    "The working copy differs in this range. This evidence uses original bytes."
                )
            )
        )
        original_bytes = BytesPanel()
        original_bytes.set_editable(False)
        original_bytes.reset(WorkingCopy(self.working.original))
        layout.addWidget(original_bytes)
        buttons = QDialogButtonBox(QDialogButtonBox.StandardButton.Close)
        buttons.rejected.connect(dialog.reject)
        layout.addWidget(buttons)
        dialog.show()
        original_bytes.show_span(span)

    def compare(self):
        if self.current is None:
            return
        before, after = self.working.original, self.working.data
        history = self.model.rows[self.current].entry.history

        def changes():
            ranges = []
            positions = (
                index for index, (old, new) in enumerate(zip_longest(before, after)) if old != new
            )
            for _, group in groupby(enumerate(positions), key=lambda pair: pair[1] - pair[0]):
                _, start = next(group)
                end = start + 1
                for _, offset in group:
                    end = offset + 1
                shown = min(end, start + 64)
                ranges.append(
                    f"0x{start:06X}–0x{end - 1:06X} ({end - start} B)\n"
                    f"  {before[start:shown].hex(' ')}\n  {after[start:shown].hex(' ')}"
                )
                if len(ranges) == 10000:
                    break
            return ranges

        def show(ranges):
            self.analysis.set_views(
                {
                    self.tr("Changes"): "\n\n".join(ranges) or self.tr("No bytes were changed."),
                    self.tr("Edit history"): "\n".join(history),
                }
            )
            self.reveal("analysis")

        self.work("compare", changes, show)

    def checksums(self, fix):
        reference = self.selected_frame
        if reference is None or (fix and self.capture is not None):
            return
        data = self.working.data

        def check():
            return validate(working_frame(reference.load(), data), fix)

        def show(result):
            if self.selected_frame is not reference or self.working.data is not data:
                return
            corrected, checks = result
            if fix and corrected != data:
                self.working.replace(Span(0, len(corrected)), corrected, "Recalculate checksums")
                self.edited()
            results = "\n".join(f"{item.name}: {item.detail}" for item in checks)
            self.analysis.set_views(
                {
                    self.tr("Validation"): results
                    + "\n\n"
                    + self.tr("Cryptographic integrity was not assessed.")
                }
            )
            self.reveal("analysis")

        self.work("checksum", check, show)

    def generate_template(self):
        if self.current is None or self.selected_frame is None:
            return
        previous = self.protocol.source.toPlainText()
        if (
            previous != json.dumps(self.protocol.initial, indent=2)
            and QMessageBox.question(
                self,
                self.tr("Generate Protocol Template"),
                self.tr("Replace the current protocol definition?"),
            )
            != QMessageBox.StandardButton.Yes
        ):
            return
        entry = self.model.rows[self.current].entry
        try:
            layers = (field for field in self.current_fields if field.name != "template")
            source = from_fields(f"Packet {entry.frame.number}", layers)
            ProtocolTemplate.from_json(source)
        except ValueError as error:
            self.report_error(str(error))
            return
        self.protocol.source.setPlainText(source)
        self.protocol.refresh()
        self.reveal("protocol")

    def reset_protocol_samples(self):
        self.protocol_definition = None
        self.protocol_navigation = None
        self.protocol_request_id += 1
        if self.protocol_samples.comparison is not None:
            self.protocol_samples.set_comparison(None)

    def protocol_changed(self):
        self.reset_protocol_samples()
        fields = tuple(field for field in self.current_fields if field.name != "template")
        if fields != self.current_fields:
            self.current_fields = fields
            self.tree.set_fields(fields, self.working)
        self.mark_dirty()

    def test_template(self, source):
        selection = self.packets.selectionModel().selectedRows()
        if not selection:
            self.protocol.result.setText(self.tr("Select one or more sample frames."))
            return
        if len(selection) > MAX_SAMPLES:
            self.protocol.result.setText(self.tr("Select at most 1,024 samples per test."))
            return
        references = tuple(
            sorted(
                (
                    self.model.rows[self.proxy.mapToSource(index).row()].entry.frame
                    for index in selection
                ),
                key=lambda frame: frame.number,
            )
        )
        if sum(frame.captured_length for frame in references) > MAX_SAMPLE_BYTES:
            self.protocol.result.setText(self.tr("Select at most 256 MiB of sample data."))
            return
        revision = self.workspace_revision

        def run():
            try:
                definition = ProtocolTemplate.from_json(source)
                return (
                    definition,
                    compare_layout(definition, (frame.load() for frame in references)),
                ), None
            except (OSError, ValueError) as error:
                return None, str(error)

        def show(result):
            if revision != self.workspace_revision or source != self.protocol.source.toPlainText():
                return
            completed, error = result
            if error is not None:
                self.protocol.result.setText(error)
                return
            self.reset_protocol_samples()
            self.protocol_definition, report = completed
            self.protocol_samples.set_comparison(report)
            self.protocol.result.setText(self.tr("Sample comparison complete"))
            self.reveal("protocol_samples")
            if len(references) == 1 and report.valid_samples == 1:
                self.inspect_template_sample(references[0].number, None)

        if self.work("template", run, show):
            self.protocol.result.setText(self.tr("Validating selected samples…"))

    def inspect_template_sample(self, number, target):
        if self.protocol_definition is None:
            return
        for row, item in enumerate(self.model.rows):
            if item.entry.frame.number == number:
                break
        else:
            return
        index = self.proxy.mapFromSource(self.model.index(row, 0))
        if not index.isValid():
            self.statusBar().showMessage(
                self.tr("Clear the packet filter to inspect this sample."), 5000
            )
            return
        self.protocol_request_id += 1
        self.protocol_navigation = (
            self.protocol_request_id,
            item.entry.frame,
            target,
            self.protocol_definition,
        )
        self.packets.setCurrentIndex(index)
        self.packets.scrollTo(index)
        self.load_template_preview()

    def load_template_preview(self):
        request = self.protocol_navigation
        if request is None or "template-preview" in self.pending_jobs:
            return
        identifier, reference, target, definition = request
        if self.selected_frame is not reference:
            return
        self.protocol_navigation = None

        def read():
            try:
                return definition.apply(reference.data, preview_bytes=PREVIEW_BYTES), None
            except (OSError, ValueError) as error:
                return (), str(error)

        def show(result):
            if identifier != self.protocol_request_id or self.selected_frame is not reference:
                return
            layers, error = result
            if error is None:
                self.add_dissected_fields("template", definition.name, layers)
            else:
                self.statusBar().showMessage(error, 8000)
            if isinstance(target, str):
                self.tree.select_protocol_field(target)
            elif isinstance(target, Span):
                available = max(0, min(len(self.working.original), target.end) - target.start)
                if available:
                    self.bytes.show_span(Span(target.start, available))
                if available < target.size:
                    self.statusBar().showMessage(
                        self.tr("The selected byte region extends beyond this captured frame."),
                        5000,
                    )

        self.work("template-preview", read, show)

    def export_template_comparison(self):
        report = self.protocol_samples.comparison
        if report is None or "template-export" in self.pending_jobs:
            return
        filename, _ = QFileDialog.getSaveFileName(
            self,
            self.tr("Export protocol sample comparison"),
            "protocol-comparison.json",
            "JSON (*.json)",
        )
        if not filename:
            return
        destination = Path(filename)
        if not destination.suffix:
            destination = destination.with_suffix(".json")
        definition = self.protocol.source.toPlainText()

        def write():
            document = {"version": 1, "definition": json.loads(definition), **asdict(report)}
            with (
                atomic_path(destination) as temporary,
                temporary.open("w", encoding="utf-8") as file,
            ):
                json.dump(document, file, ensure_ascii=False, indent=2)
                file.write("\n")

        self.write_file("template-export", destination, write)

    def simulate(self, source):
        frames = tuple(row.entry.frame for row in self.model.rows)

        def run():
            rules = [rule for rule in compile_rules(source) if rule.enabled]
            count = Counter({rule.name: 0 for rule in rules})
            results = []
            for reference in frames:
                frame = reference.load()
                values = field_values(frame.data, decode(frame).fields)
                for rule in rules:
                    if rule.match(values):
                        count[rule.name] += 1
                        if len(results) < 10000:
                            results.append(f"#{frame.number}  {rule.name}")
            return count, results

        def show(results):
            count, matches = results
            self.rules.result.setText(
                self.tr("Simulation complete. %1 total matches.").replace(
                    "%1", str(sum(count.values()))
                )
            )
            self.analysis.set_views(
                {
                    self.tr("Rule totals"): "\n".join(f"{name}: {n}" for name, n in count.items()),
                    self.tr("Matches (first 10,000)"): "\n".join(matches),
                }
            )
            self.reveal("analysis")

        self.work("rules", run, show)

    def run_python(self, source):
        if self.current is None or self.capture:
            self.python.console.setPlainText(self.tr("Select an offline sample packet."))
            return
        if (
            QMessageBox.question(
                self,
                self.tr("Run Python source"),
                self.tr("Run this source with your user permissions in a separate process?"),
            )
            != QMessageBox.StandardButton.Yes
        ):
            return
        data = self.working.data

        def show(result):
            ok, output = result
            self.python.console.setPlainText(
                (self.tr("Completed") if ok else self.tr("Execution failed")) + "\n" + output
            )

        self.work("python", lambda: run_source(source, data), show)

    def session_metadata(self):
        results = {key: value[:100_000] for key, value in list(self.analysis.views.items())[:8]}
        filter_kind, expression = self.applied_filter or (
            self.filter_type.currentData(),
            self.filter_entry.currentText(),
        )
        return {
            "templates": self.protocol.source.toPlainText(),
            "rules": self.rules.source.toPlainText(),
            "functions": self.python.functions.copy(),
            "layout": bytes(self.saveState()).hex(),
            "columns": bytes(self.packets.horizontalHeader().saveState()).hex(),
            "analysis": results,
            "view": {
                "filter_type": filter_kind,
                "expression": expression,
                "filter_applied": self.applied_filter is not None,
                "matches": sorted(self.proxy.matches) if self.proxy.matches is not None else None,
                "scanned_frames": self.filter_snapshot_size,
                "hide_ignored": self.proxy.hide_ignored,
                "grouping": self.proxy.grouping,
            },
        }

    def save(self, as_new=False):
        if {"load", "save"} & self.pending_jobs:
            return
        path = self.project_path
        if as_new or path is None:
            filename, _ = QFileDialog.getSaveFileName(
                self, self.tr("Save Session"), "session.polymorph", PROJECT_TYPES
            )
            if not filename:
                return
            path = Path(filename)
            if not path.suffix:
                path = path.with_suffix(".polymorph")
        self.write_session(path, False)

    def write_session(self, path, recovery):
        entries = tuple(row.entry for row in self.model.rows)
        limits = self.workspace_limits
        metadata = self.session_metadata()
        revision = self.changed_count
        workspace = self.workspace_revision
        allowed = self.recovery_path() if recovery else self.project_path
        protected = tuple(
            source
            for source in (self.source_path, self.project_path, self.recovery_path())
            if path != allowed or source != allowed
        )

        def write():
            if recovery:
                path.parent.mkdir(parents=True, exist_ok=True)
            save_session(path, (entry.load() for entry in entries), metadata, limits)

        def done(_):
            if workspace != self.workspace_revision:
                return
            if recovery:
                self.autosaved_count = revision
                self.recovery_warning.hide()
            else:
                self.project_path, self.saved_count = path, revision
                self.remember_recent_file(path, True)
                self.setWindowTitle(f"{path.name} — Polymorph Studio")
                self.statusBar().showMessage(self.tr("Session saved"), 5000)

        def recovery_failed(error):
            if workspace == self.workspace_revision:
                self.recovery_warning.setToolTip(error)
                self.recovery_warning.show()
                self.statusBar().showMessage(
                    self.tr("Could not save the recovery session. %1").replace("%1", error), 10000
                )

        self.write_file(
            "autosave" if recovery else "save",
            path,
            write,
            done,
            protected=protected,
            on_error=recovery_failed if recovery else None,
        )

    def recovery_path(self):
        return Path(self.settings.fileName()).parent / "polymorph-recovery.polymorph"

    def configure_autosave(self):
        minutes = self.settings.value("session/autosave_minutes", 0, int)
        self.autosave_timer.stop()
        if minutes > 0:
            self.autosave_timer.start(minutes * 60_000)
        else:
            self.recovery_warning.hide()

    def autosave(self):
        if (
            self.changed_count == self.saved_count
            or self.changed_count == self.autosaved_count
            or self.close_timer.isActive()
        ):
            return
        self.write_session(self.recovery_path(), True)

    def preferences(self):
        from polymorph.gui.app import apply_theme

        dialog = QDialog(self)
        dialog.setWindowTitle(self.tr("Preferences"))
        form = QFormLayout(dialog)
        theme = QComboBox()
        for label, key in (
            (self.tr("System"), "system"),
            (self.tr("Light"), "light"),
            (self.tr("Dark"), "dark"),
        ):
            theme.addItem(label, key)
        theme.setCurrentIndex(
            max(0, theme.findData(self.settings.value("appearance/theme", "system")))
        )
        font = QSpinBox()
        font.setRange(8, 24)
        font.setValue(self.settings.value("appearance/font", 10, int))
        language = QComboBox()
        language.addItem("English", "en")
        language.addItem("Español", "es")
        language.setCurrentIndex(
            max(0, language.findData(self.settings.value("appearance/language", "en")))
        )
        autosave = QSpinBox()
        autosave.setRange(0, 60)
        autosave.setSpecialValueText(self.tr("Disabled"))
        autosave.setValue(self.settings.value("session/autosave_minutes", 0, int))
        limits = self.preferences_limits()
        workspace_options = (
            (
                "limits/frames",
                self.tr("Frame limit for new workspaces"),
                1,
                MAX_FRAMES,
                limits.frames,
            ),
            (
                "limits/storage_mib",
                self.tr("Workspace storage limit (MiB)"),
                1,
                MAX_WORKSPACE_BYTES // MIB,
                limits.total_bytes // MIB,
            ),
            (
                "limits/buffer_mib",
                self.tr("Original frame buffer in memory (MiB)"),
                0,
                MAX_SPOOL_MEMORY_BYTES // MIB,
                limits.spool_memory_bytes // MIB,
            ),
            (
                "limits/working_mib",
                self.tr("Working copy memory limit (MiB)"),
                0,
                MAX_WORKING_BYTES // MIB,
                limits.working_bytes // MIB,
            ),
        )
        limit_fields = {}
        for key, label, low, high, value in workspace_options:
            spin = QSpinBox()
            spin.setRange(low, high)
            spin.setValue(value)
            if key == "limits/buffer_mib":
                spin.setSpecialValueText(self.tr("Use temporary disk storage from the start"))
            limit_fields[key] = (label, spin)
        for label, widget in (
            (self.tr("Theme"), theme),
            (self.tr("Font size (pt)"), font),
            (self.tr("Language (after restart)"), language),
            (self.tr("Recovery interval (minutes)"), autosave),
        ):
            form.addRow(label, widget)
        for label, spin in limit_fields.values():
            form.addRow(label, spin)
        buttons = QDialogButtonBox(
            QDialogButtonBox.StandardButton.Ok | QDialogButtonBox.StandardButton.Cancel
        )
        buttons.accepted.connect(dialog.accept)
        buttons.rejected.connect(dialog.reject)
        form.addRow(buttons)
        if dialog.exec() == QDialog.DialogCode.Accepted:
            self.settings.setValue("appearance/theme", theme.currentData())
            self.settings.setValue("appearance/font", font.value())
            self.settings.setValue("appearance/language", language.currentData())
            self.settings.setValue("session/autosave_minutes", autosave.value())
            for key, (_label, spin) in limit_fields.items():
                self.settings.setValue(key, spin.value())
            apply_theme(QApplication.instance(), self.settings)
            self.refresh_icons()
            self.configure_autosave()

    def interception(self):
        self.reveal("http_audit")

    def start_http_audit(self, config):
        if self.http_audit.session is not None or "http-audit" in self.pending_jobs:
            return
        session = LocalHttpAudit(config)
        self.http_audit.attach(session)

        def run():
            try:
                session.run()
            except OSError as error:
                LOG.info("Unable to start local HTTP audit on loopback: %s", error)
                if error.errno in (errno.EADDRINUSE, 10048):
                    return "occupied"
                if error.errno in (errno.EACCES, errno.EPERM, 10013):
                    return "denied"
                return "unavailable"
            except AuditTlsConfigurationError as error:
                return f"tls-{error.role}"
            except ValueError:
                return "overlap"
            except Exception as error:
                LOG.info("Local HTTP audit stopped with an error: %s", type(error).__name__)
                return "unavailable"
            return "finished"

        def show(result):
            errors = {
                "occupied": self.tr("The listener port is already in use. Choose another port."),
                "denied": self.tr(
                    "The system denied access to the listener port. Choose another port."
                ),
                "unavailable": self.tr("Could not run the loopback HTTP listener."),
                "overlap": self.tr(
                    "The listener would overlap the service port. Choose another port."
                ),
                "tls-service": self.tr("Could not load the service CA. Check the PEM file."),
                "tls-listener": self.tr(
                    "Could not load the listener certificate and unencrypted PEM key."
                ),
            }
            self.http_audit.finish(errors.get(result, ""))

        self.work("http-audit", run, show)

    def save_http_audit(self):
        records = self.http_audit.table.records.rows
        if not records or "audit-export" in self.pending_jobs:
            return
        filename, _ = QFileDialog.getSaveFileName(
            self, self.tr("Export redacted HTTP audit"), "http-audit.json", "JSON (*.json)"
        )
        if not filename:
            return
        path = Path(filename)
        if not path.suffix:
            path = path.with_suffix(".json")

        self.write_file("audit-export", path, lambda: export_audit_report(path, records))

    def find_http_audit_packets(self, record, connections):
        revision = self.workspace_revision
        rows = tuple(self.model.rows)
        audit = self.http_audit

        def find():
            matches = correlate_audit_packets(
                ((row.entry.frame.number, row.entry.frame.timestamp_ns, row.flow) for row in rows),
                connections,
            )
            evidence = []
            available = verified = 0
            for connection in connections:
                references = tuple(
                    row.entry.frame
                    for row in rows
                    if row.entry.frame.number in matches and row.flow == connection.flow
                )
                for response, source, destination, wire in (
                    (False, connection.source, connection.destination, connection.request),
                    (True, connection.destination, connection.source, connection.response),
                ):
                    if wire is None:
                        continue
                    available += 1
                    parts = verify_http_evidence(
                        (reference.load() for reference in references),
                        source,
                        destination,
                        wire,
                        response=response,
                    )
                    verified += bool(parts)
                    evidence.extend(
                        HttpPayloadEvidence(connection, response, part) for part in parts
                    )
            return matches, evidence, available, verified

        def show(result):
            if (
                revision != self.workspace_revision
                or audit.table.record(audit.table.currentIndex()) is not record
                or audit.legs.currentData() != connections
            ):
                return
            matches, evidence, available, verified = result
            if not matches:
                audit.clear_evidence()
                self.statusBar().showMessage(
                    self.tr("No candidate TCP frames in this capture."), 5000
                )
                return
            label = self.tr("Audit correlation · %1 candidate frames").replace(
                "%1", str(len(matches))
            )
            self.set_analysis_scope(lambda row: row.entry.frame.number in matches, label)
            audit.set_evidence(tuple(evidence), available, verified)
            first = self.proxy.index(0, 0)
            if first.isValid():
                self.packets.setCurrentIndex(first)
                self.packets.scrollTo(first)
            else:
                self.statusBar().showMessage(
                    self.tr("The current packet filters hide all audit candidates."), 5000
                )

        self.work("audit-correlation", find, show)

    def context_help(self):
        focus = QApplication.focusWidget()
        if focus in (
            self.filter_type,
            self.filter_entry,
            self.filter_entry.lineEdit(),
            self.filter_apply,
        ):
            self.show_help("finding-packets")
        elif focus is self.cancel_import_button:
            self.show_help("opening-captures")
        elif focus is not None and self.http_audit.isAncestorOf(focus):
            self.show_help("http-audit")
        elif focus is not None and self.neighbor_audit.isAncestorOf(focus):
            self.show_help("neighbor-audit")
        elif focus is not None and self.provisioning_audit.isAncestorOf(focus):
            self.show_help("provisioning-audit")
        elif focus is not None and self.byte_interpreter.isAncestorOf(focus):
            self.show_help("endianness")
        else:
            self.show_help(self.active_field.name if self.active_field else "")

    def show_help(self, topic=""):
        if not hasattr(self, "help_center"):
            self.help_center = HelpCenter(self, self.settings.value("appearance/language", "en"))
        self.help_center.topic(topic)
        self.help_center.show()
        self.help_center.raise_()
        self.help_center.activateWindow()

    def show_diagnostics(self):
        config_path = Path(self.settings.fileName()).parent

        def show(report):
            dialog = QDialog(self)
            dialog.setWindowTitle(self.tr("Diagnostics"))
            dialog.resize(640, 480)
            layout = QVBoxLayout(dialog)
            private = QCheckBox(self.tr("Include interface names and the configuration path"))
            private.setToolTip(self.tr("These details may identify this machine or user account."))
            layout.addWidget(private)
            content = TextViews()
            layout.addWidget(content)
            buttons = QDialogButtonBox(QDialogButtonBox.StandardButton.Close)
            buttons.rejected.connect(dialog.reject)
            copy = buttons.addButton(self.tr("Copy"), QDialogButtonBox.ButtonRole.ActionRole)
            data = ""
            copy.clicked.connect(lambda: QApplication.clipboard().setText(data))

            def export():
                path, _ = QFileDialog.getSaveFileName(
                    dialog,
                    self.tr("Save Diagnostic Report"),
                    "polymorph-diagnostics.json",
                    "JSON (*.json)",
                )
                if path:
                    self.export_text("diagnostics-export", path, data + "\n")

            def display(include_details):
                nonlocal data
                result = report.copy()
                if not include_details:
                    result.pop("Capture interfaces", None)
                    result.pop("Configuration path", None)
                result["Workspace settings"] = (
                    "Writable" if self.settings.isWritable() else "Read-only"
                )
                data = json.dumps(result, indent=2)
                title = self.tr("Full report") if include_details else self.tr("Redacted report")
                content.set_views({title: data})

            save_button = buttons.addButton(
                self.tr("Export…"), QDialogButtonBox.ButtonRole.ActionRole
            )
            save_button.clicked.connect(export)
            private.toggled.connect(display)
            layout.addWidget(buttons)
            display(False)
            dialog.exec()

        self.work(
            "diagnostics",
            lambda: diagnostics(configuration=config_path, include_private=True),
            show,
        )

    def closeEvent(self, event):
        if self.import_cancel is not None:
            self.cancel_import()
            event.ignore()
            self.close_timer.start()
            return
        if self.http_audit.session is not None:
            self.http_audit.stop_session()
            event.ignore()
            self.close_timer.start()
            return
        if self.capture:
            self.stop_capture()
            event.ignore()
            self.close_timer.start()
            return
        if self.pending_writes:
            self.statusBar().showMessage(self.tr("Waiting for the current write to finish."))
            event.ignore()
            self.close_timer.start()
            return
        self.close_timer.stop()
        if not self.discard_ok():
            event.ignore()
            return
        self.settings.setValue("layout/geometry", self.saveGeometry())
        self.settings.setValue("layout/docks", self.saveState())
        self.settings.setValue("layout/columns", self.packets.horizontalHeader().saveState())
        self.settings.sync()
        super().closeEvent(event)
