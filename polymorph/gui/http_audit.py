"""Explicit, authenticated local HTTP audit session controls."""

from dataclasses import dataclass
from pathlib import Path

from PySide6.QtCore import Qt, QTimer, Signal
from PySide6.QtWidgets import (
    QApplication,
    QCheckBox,
    QComboBox,
    QFileDialog,
    QFormLayout,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QPushButton,
    QSpinBox,
    QSplitter,
    QTabWidget,
    QToolButton,
    QVBoxLayout,
    QWidget,
)

from polymorph.backends.http_audit import AuditConfig, AuditRecord, ListenerTls, LocalHttpAudit
from polymorph.core.audit_correlation import AuditConnection, HttpSpanEvidence
from polymorph.gui.conversations import endpoint_label
from polymorph.gui.models import timestamp
from polymorph.gui.report_table import ReportTable
from polymorph.gui.tools import TextViews

HISTORY_LIMIT = 500


@dataclass(frozen=True, slots=True)
class HttpPayloadEvidence:
    connection: AuditConnection
    response: bool
    contribution: HttpSpanEvidence


class HttpAuditPanel(QWidget):
    start_requested = Signal(object)
    export_requested = Signal()
    help_requested = Signal()
    packets_requested = Signal(object, object)
    evidence_requested = Signal(int, object)

    def __init__(self) -> None:
        super().__init__()
        self.session: LocalHttpAudit | None = None
        self.evicted = 0
        self.exporting = False
        self.can_search_capture = False
        self.last_state = None
        self.last_error = ""
        self.upstream = QSpinBox()
        self.upstream.setRange(1, 65535)
        self.upstream.setValue(8080)
        self.upstream.setToolTip(self.tr("Port of your HTTP service on 127.0.0.1"))
        self.listen = QSpinBox()
        self.listen.setRange(0, 65535)
        self.listen.setSpecialValueText(self.tr("Automatic"))
        self.listen.setToolTip(self.tr("Port clients will connect to on 127.0.0.1"))
        self.timeout = QSpinBox()
        self.timeout.setRange(1, 60)
        self.timeout.setValue(10)
        self.timeout.setSuffix(self.tr(" s"))
        self.timeout.setToolTip(self.tr("Deadline for the full request and response exchange"))
        for control in (self.upstream, self.listen, self.timeout):
            control.setMaximumWidth(185)
        self.previews = QCheckBox(self.tr("Retain the first 4096 bytes of each body in memory"))
        self.previews.setToolTip(
            self.tr("Body previews may contain private data and are excluded from reports")
        )
        self.service_tls = QCheckBox(self.tr("Verify TLS to the local service"))
        self.service_tls.setToolTip(self.tr("Requires a service certificate valid for localhost."))
        self.ca_path = QLineEdit()
        self.ca_path.setPlaceholderText(self.tr("System trust store"))
        self.ca_path.setClearButtonEnabled(True)
        self.ca_path.setAccessibleName(self.tr("Service CA certificate file"))
        self.ca_browse = QPushButton(self.tr("Browse…"))
        self.ca_browse.clicked.connect(self.browse_ca)
        self.service_tls.toggled.connect(self.update_tls_controls)
        self.listener_tls = QCheckBox(self.tr("Use HTTPS for the audit listener"))
        self.listener_tls.setToolTip(
            self.tr("Use your own localhost certificate and configure the client to trust its CA.")
        )
        self.listener_certificate = QLineEdit()
        self.listener_key = QLineEdit()
        self.listener_tls.toggled.connect(self.update_tls_controls)
        self.endpoint = QLineEdit()
        self.endpoint.setReadOnly(True)
        self.endpoint.setPlaceholderText(self.tr("Available when the audit starts"))
        self.endpoint.setAccessibleName(self.tr("Audit client URL"))
        self.copy_token = QPushButton(self.tr("Copy token"))
        self.copy_token.setToolTip(
            self.tr("Copy the session token for the X-Polymorph-Audit-Token header")
        )
        self.copy_token.clicked.connect(self.copy)
        self.start = QPushButton(self.tr("Start local audit"))
        self.start.setToolTip(self.tr("Start listening for explicitly configured clients"))
        self.start.clicked.connect(self.start_session)
        self.stop = QPushButton(self.tr("Stop immediately"))
        self.stop.setToolTip(self.tr("Close the listener and cancel in-flight exchanges"))
        self.stop.clicked.connect(self.stop_session)
        self.export = QPushButton(self.tr("Export redacted report…"))
        self.export.setToolTip(self.tr("Export HTTP metadata without body bytes or header values"))
        self.export.clicked.connect(self.export_requested)
        self.clear = QPushButton(self.tr("Clear history"))
        self.clear.clicked.connect(self.clear_history)
        self.state = QLabel()
        self.state.setTextFormat(Qt.TextFormat.PlainText)
        self.state.setWordWrap(True)

        self.table = ReportTable(
            self.tr("Audited HTTP exchanges"),
            (
                self.tr("Clock (UTC)"),
                self.tr("Method"),
                self.tr("HTTP status"),
                self.tr("Outcome"),
                self.tr("Request (B)"),
                self.tr("Response (B)"),
                self.tr("Duration (µs)"),
            ),
            self.render,
        )
        self.table.setColumnWidth(
            0, self.table.fontMetrics().horizontalAdvance("00:00:00.000000000") + 24
        )
        self.legs = QComboBox()
        self.legs.setAccessibleName(self.tr("Audit TCP connection"))
        self.legs.currentIndexChanged.connect(self.update_packet_action)
        self.legs.currentIndexChanged.connect(self.clear_evidence)
        self.find_packets = QPushButton(self.tr("Find TCP packets"))
        self.find_packets.setToolTip(
            self.tr("Find candidate frames in the capture by TCP endpoints and timestamps")
        )
        self.find_packets.clicked.connect(self.request_packets)
        self.details = TextViews()
        self.evidence = ReportTable(
            self.tr("Verified HTTP payload"),
            (
                self.tr("Connection"),
                self.tr("Message"),
                self.tr("HTTP part"),
                self.tr("Frame"),
                self.tr("Frame offset"),
                self.tr("Bytes"),
            ),
            self.render_evidence,
        )
        self.evidence.setColumnWidth(0, 170)
        self.evidence.row_activated.connect(self.open_evidence_row)
        self.evidence.row_selected.connect(self.update_evidence_action)
        self.evidence_message = QLabel()
        self.evidence_message.setWordWrap(True)
        self.evidence_button = QPushButton(self.tr("Open verified bytes"))
        self.evidence_button.setToolTip(
            self.tr("Open the selected frame and highlight the matching TCP payload bytes")
        )
        self.evidence_button.clicked.connect(self.open_selected_evidence)
        evidence_widget = QWidget()
        evidence_layout = QVBoxLayout(evidence_widget)
        evidence_layout.setContentsMargins(2, 4, 2, 2)
        evidence_layout.addWidget(self.evidence_message)
        evidence_layout.addWidget(self.evidence)
        evidence_layout.addWidget(self.evidence_button, alignment=Qt.AlignmentFlag.AlignLeft)
        self.views = QTabWidget()
        self.views.addTab(self.details, self.tr("Exchange details"))
        self.views.addTab(evidence_widget, self.tr("Capture evidence"))
        self.clear_evidence()
        self.table.row_selected.connect(self.show_details)
        split = QSplitter(Qt.Orientation.Vertical)
        split.addWidget(self.table)
        split.addWidget(self.views)
        split.setStretchFactor(0, 3)
        split.setStretchFactor(1, 2)

        layout = QVBoxLayout(self)
        layout.setContentsMargins(5, 5, 5, 5)
        instructions = QLabel(
            self.tr(
                "Route your HTTP/1.1 client to this loopback URL and send the X-Polymorph-Audit-Token header."
            )
        )
        instructions.setWordWrap(True)
        help_button = QToolButton()
        help_button.setText("?")
        help_button.setAccessibleName(self.tr("Local HTTP audit help"))
        help_button.setToolTip(self.tr("Open the offline guide for local HTTP audit"))
        help_button.clicked.connect(self.help_requested)
        heading = QHBoxLayout()
        heading.addWidget(instructions, 1)
        heading.addWidget(help_button)
        layout.addLayout(heading)
        controls = self.controls = QFormLayout()
        controls.addRow(self.tr("Local service port"), self.upstream)
        controls.addRow(self.tr("Audit listener port"), self.listen)
        controls.addRow(self.tr("Exchange deadline"), self.timeout)
        controls.addRow(self.service_tls)
        ca_control = QHBoxLayout()
        ca_control.addWidget(self.ca_path, 1)
        ca_control.addWidget(self.ca_browse)
        controls.addRow(self.tr("Trusted CA (PEM)"), ca_control)
        controls.addRow(self.listener_tls)
        controls.addRow(
            self.tr("Listener certificate (PEM)"),
            self.file_control(
                self.listener_certificate, self.tr("Select the listener certificate")
            ),
        )
        controls.addRow(
            self.tr("Listener private key (PEM)"),
            self.file_control(self.listener_key, self.tr("Select the unencrypted listener key")),
        )
        controls.addRow(self.previews)
        layout.addLayout(controls)
        address = QHBoxLayout()
        address.addWidget(self.endpoint, 1)
        address.addWidget(self.copy_token)
        layout.addLayout(address)
        actions = QHBoxLayout()
        for button in (self.start, self.stop, self.clear, self.export):
            actions.addWidget(button)
        actions.addStretch()
        layout.addLayout(actions)
        layout.addWidget(self.state)
        correlation = QHBoxLayout()
        correlation.addWidget(self.legs)
        correlation.addWidget(self.find_packets)
        correlation.addStretch()
        layout.addLayout(correlation)
        layout.addWidget(split)
        self.timer = QTimer(self)
        self.timer.setInterval(140)
        self.timer.timeout.connect(self.update_session)
        self.update_session()

    def start_session(self):
        use_tls = self.service_tls.isChecked()
        ca_path = self.ca_path.text().strip()
        listener = None
        if self.listener_tls.isChecked():
            certificate = self.listener_certificate.text().strip()
            key = self.listener_key.text().strip()
            if not certificate or not key:
                self.state.setText(
                    self.tr("Select a certificate and private key for the listener.")
                )
                return
            listener = ListenerTls(Path(certificate), Path(key))
        try:
            config = AuditConfig(
                self.upstream.value(),
                self.listen.value(),
                self.timeout.value(),
                self.previews.isChecked(),
                use_tls,
                Path(ca_path) if use_tls and ca_path else None,
                listener,
            )
        except ValueError:
            self.state.setText(self.tr("Choose different listener and service ports."))
            return
        self.start_requested.emit(config)

    def browse_ca(self):
        self.browse_certificate(self.ca_path, self.tr("Select a trusted CA certificate"))

    def file_control(self, field: QLineEdit, prompt: str) -> QWidget:
        container = QWidget()
        row = QHBoxLayout(container)
        row.setContentsMargins(0, 0, 0, 0)
        row.addWidget(field, 1)
        field.setAccessibleName(prompt)
        button = QPushButton(self.tr("Browse…"))
        button.clicked.connect(lambda: self.browse_certificate(field, prompt))
        row.addWidget(button)
        return container

    def browse_certificate(self, field, prompt):
        path, _ = QFileDialog.getOpenFileName(
            self, prompt, "", "PEM (*.pem *.crt *.key);;All files (*)"
        )
        if path:
            field.setText(path)

    def update_tls_controls(self, *_):
        self.service_tls.setEnabled(self.session is None)
        enabled = self.session is None and self.service_tls.isChecked()
        self.ca_path.setEnabled(enabled)
        self.ca_browse.setEnabled(enabled)
        self.listener_tls.setEnabled(self.session is None)
        for field in (self.listener_certificate, self.listener_key):
            widget = field.parentWidget()
            widget.setEnabled(self.session is None)
            self.controls.setRowVisible(widget, self.listener_tls.isChecked())

    def attach(self, session: LocalHttpAudit):
        self.clear_history()
        self.session = session
        self.last_error = ""
        self.last_state = None
        self.timer.start()
        self.update_session()

    def stop_session(self):
        if self.session is not None:
            self.session.stop()
            self.update_session()

    def finish(self, error: str):
        self.update_session(final=True)
        self.session = None
        self.timer.stop()
        self.previews.setChecked(False)
        self.last_error = error
        self.update_session()

    def copy(self):
        if self.session is not None and self.session.state().port is not None:
            QApplication.clipboard().setText(self.session.token)

    def clear_history(self):
        self.table.set_rows(())
        self.details.set_views({})
        self.clear_evidence()
        self.evicted = 0
        self.update_session()

    def update_session(self, *, final=False):
        if self.session is not None:
            self.last_state = self.session.state()
            rows = self.session.drain(256 if final else 64)
            if rows:
                self.evicted += self.table.records.append_rows(rows, HISTORY_LIMIT)
                if not self.table.currentIndex().isValid():
                    self.table.select_record(0)
        state = self.last_state
        port = state.port if state else None
        active = self.session is not None
        stopping = active and state.stopping
        address = self.session.client_url(port) if self.session and port and not stopping else ""
        if self.endpoint.text() != address:
            self.endpoint.setText(address)
        self.copy_token.setEnabled(bool(port and not stopping))
        self.start.setEnabled(not active)
        self.stop.setEnabled(active and not stopping)
        self.clear.setEnabled(bool(self.table.records.rows) and not active)
        self.export.setEnabled(bool(self.table.records.rows) and not self.exporting)
        for control in (self.upstream, self.listen, self.timeout, self.previews):
            control.setEnabled(not active)
        self.update_tls_controls()
        if active:
            if stopping:
                message = self.tr("Stopping local audit…")
            elif port:
                message = self.tr("Listening on loopback")
            else:
                message = self.tr("Starting local audit…")
        else:
            message = self.last_error or self.tr("Local audit stopped")
        if state is not None:
            counts = self.tr("Completed %1 · Rejected %2 · Failed %3 · Unretained records %4")
            for number, total in enumerate(
                (
                    state.completed,
                    state.rejected,
                    state.failed,
                    state.dropped_records + self.evicted,
                ),
                1,
            ):
                counts = counts.replace(f"%{number}", str(total))
            message += "\n" + counts
        self.state.setText(message)
        self.update_packet_action()

    def render(self, row: AuditRecord):
        outcome = {
            "completed": self.tr("Forwarded"),
            "rejected": self.tr("Rejected"),
            "failed": self.tr("Failed"),
        }[row.outcome]
        return (
            timestamp(row.started_ns),
            row.method,
            row.status,
            outcome,
            row.request_size,
            row.response_size,
            row.duration_ns // 1000,
        )

    def show_details(self, row):
        self.legs.clear()
        self.clear_evidence()
        if row < 0:
            self.details.set_views({})
            return
        result = self.table.records.rows[row]
        legs = [
            (label, connection)
            for label, connection in (
                (self.tr("Client ↔ Polymorph"), result.client_connection),
                (self.tr("Polymorph ↔ Service"), result.service_connection),
            )
            if connection is not None
        ]
        views = {
            self.tr("Request header names"): "\n".join(result.request_headers),
            self.tr("Response header names"): "\n".join(result.response_headers),
        }
        if result.service_tls:
            status = self.tr("The local service uses verified TLS.")
            if result.certificate_error:
                status = self.tr(
                    "Certificate verification failed. Check the trusted CA and localhost identity."
                )
            elif result.service_connection is None:
                status = self.tr(
                    "A verified TLS connection to the local service was not established."
                )
            views[self.tr("Service TLS")] = status
        if result.listener_tls:
            views[self.tr("Listener TLS")] = self.tr("The audit listener uses HTTPS.")
        if legs:
            views[self.tr("TCP connections")] = "\n".join(
                f"{label} · {endpoint_label(connection.source)} → {endpoint_label(connection.destination)}"
                for label, connection in legs
            )
        if len(legs) > 1:
            self.legs.addItem(self.tr("Both TCP connections"), tuple(item[1] for item in legs))
        for label, connection in legs:
            self.legs.addItem(label, (connection,))
        for label, preview in (
            (self.tr("Request body preview"), result.request_preview),
            (self.tr("Response body preview"), result.response_preview),
        ):
            if preview:
                views[label] = "\n".join(
                    f"{index:04X}  {preview[index : index + 16].hex(' '):47}  "
                    + "".join(
                        chr(byte) if 32 <= byte < 127 else "."
                        for byte in preview[index : index + 16]
                    )
                    for index in range(0, len(preview), 16)
                )
        self.details.set_views(views)
        self.update_packet_action()

    def update_packet_action(self, *_):
        self.legs.setEnabled(bool(self.legs.count()))
        self.find_packets.setEnabled(
            self.can_search_capture and self.legs.currentData() is not None
        )

    def request_packets(self):
        record = self.table.record(self.table.currentIndex())
        connections = self.legs.currentData()
        if record is not None and connections:
            self.packets_requested.emit(record, connections)

    def clear_evidence(self, *_):
        self.evidence.set_rows(())
        self.update_evidence_action(-1)
        self.views.setTabEnabled(1, False)

    def set_evidence(self, rows, available, checked):
        self.evidence.set_rows(rows)
        self.update_evidence_action(0 if rows else -1)
        if available:
            message = self.tr("%1 of %2 recorded HTTP directions verified from capture bytes.")
            message = message.replace("%1", str(checked)).replace("%2", str(available))
        else:
            message = self.tr(
                "This exchange has no complete HTTP directions for byte verification."
            )
        if checked < available:
            message += " " + self.tr("The remaining frames are endpoint and time candidates.")
        self.evidence_message.setText(message)
        self.views.setTabEnabled(1, True)
        self.views.setCurrentIndex(1)

    def render_evidence(self, row: HttpPayloadEvidence):
        record = self.table.record(self.table.currentIndex())
        label = (
            self.tr("Client ↔ Polymorph")
            if record and record.client_connection == row.connection
            else self.tr("Polymorph ↔ Service")
        )
        part = row.contribution
        description = {
            "start": self.tr("Start line"),
            "header": part.name,
            "framing": self.tr("HTTP framing"),
            "body": self.tr("Message body"),
            "wire": self.tr("Complete wire bytes"),
        }[part.part]
        return (
            label,
            self.tr("Response") if row.response else self.tr("Request"),
            description,
            part.frame_number,
            f"0x{part.span.start:X}",
            part.span.size,
        )

    def update_evidence_action(self, row):
        self.evidence_button.setEnabled(row >= 0)

    def open_evidence_row(self, row):
        if isinstance(row, HttpPayloadEvidence):
            part = row.contribution
            self.evidence_requested.emit(part.frame_number, part.span)

    def open_selected_evidence(self):
        self.open_evidence_row(self.evidence.record(self.evidence.currentIndex()))
