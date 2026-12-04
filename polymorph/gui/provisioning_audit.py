"""Read-only gateway and DNS evidence in the desktop workspace."""

from PySide6.QtCore import Qt, Signal
from PySide6.QtWidgets import QHBoxLayout, QLabel, QPushButton, QSplitter, QVBoxLayout, QWidget

from polymorph.core.provisioning_audit import (
    AnnouncedAddress,
    Announcement,
    Configuration,
    ProvisioningAudit,
)
from polymorph.gui.neighbor_audit import scope_label, vlan_label
from polymorph.gui.report_table import ReportTable


class ProvisioningAuditPanel(QWidget):
    inspect_requested = Signal(int, object)
    refresh_requested = Signal()
    export_requested = Signal()

    def __init__(self) -> None:
        super().__init__()
        self.report: ProvisioningAudit | None = None
        self.summary = QLabel()
        self.summary.setWordWrap(True)
        self.summary.setTextFormat(Qt.TextFormat.PlainText)
        self.refresh = QPushButton(self.tr("Analyze capture"))
        self.refresh.setToolTip(
            self.tr("Review DHCPv4 and IPv6 router announcements in the capture")
        )
        self.refresh.clicked.connect(self.refresh_requested)
        self.inspect = QPushButton(self.tr("Open evidence frame"))
        self.inspect.setToolTip(self.tr("Open the latest frame and highlight the selected value"))
        self.inspect.clicked.connect(self.inspect_selected)
        self.earlier = QPushButton(self.tr("Open earlier variant"))
        self.earlier.setToolTip(
            self.tr("Compare with the first observed configuration for this advertiser")
        )
        self.earlier.clicked.connect(self.inspect_earlier)
        self.export = QPushButton(self.tr("Export provisioning audit…"))
        self.export.setToolTip(self.tr("Save observed configurations and frame references as JSON"))
        self.export.clicked.connect(self.export_requested)

        self.configurations = ReportTable(
            self.tr("Observed network configurations"),
            (
                self.tr("Message"),
                self.tr("Advertiser"),
                self.tr("Capture interface"),
                self.tr("VLAN stack"),
                self.tr("Observations"),
                self.tr("Latest frame"),
                self.tr("Earlier variant"),
            ),
            self.render_configuration,
        )
        self.configurations.setColumnWidth(0, 205)
        self.configurations.setColumnWidth(1, 150)
        self.configurations.row_selected.connect(self.show_configuration)
        self.configurations.row_activated.connect(self.open_configuration)
        self.details = ReportTable(
            self.tr("Gateway and DNS evidence"),
            (
                self.tr("Role"),
                self.tr("Address"),
                self.tr("Status"),
                self.tr("Lifetime (s)"),
                self.tr("Offset"),
            ),
            self.render_address,
        )
        self.details.setColumnWidth(1, 205)
        self.details.row_activated.connect(self.inspect_address)

        actions = QHBoxLayout()
        for button in (self.refresh, self.inspect, self.earlier, self.export):
            actions.addWidget(button)
        actions.addStretch()

        self.detail_label = QLabel()
        self.detail_label.setTextFormat(Qt.TextFormat.PlainText)
        self.detail_label.setWordWrap(True)
        detail_panel = QWidget()
        detail_layout = QVBoxLayout(detail_panel)
        detail_layout.setContentsMargins(0, 3, 0, 0)
        detail_layout.addWidget(self.detail_label)
        detail_layout.addWidget(self.details)
        split = QSplitter(Qt.Orientation.Vertical)
        split.addWidget(self.configurations)
        split.addWidget(detail_panel)
        split.setStretchFactor(0, 2)
        split.setStretchFactor(1, 1)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(5, 5, 5, 5)
        layout.addLayout(actions)
        layout.addWidget(self.summary)
        layout.addWidget(split)
        self.set_report(None)

    def set_report(self, report: ProvisioningAudit | None):
        self.report = report
        self.configurations.set_rows(report.configurations if report else ())
        self.show_configuration(
            self.configurations.proxy.mapToSource(self.configurations.currentIndex()).row()
        )
        if report is None:
            summary = self.tr("Open a capture to inspect advertised gateways and DNS servers.")
        else:
            summary = self.tr("%1 announcements · %2 distinct configurations")
            summary = summary.replace("%1", str(report.observed)).replace(
                "%2", str(len(report.configurations))
            )
            if report.omitted:
                summary += "\n" + self.tr(
                    "%1 announcements were omitted at the report limit."
                ).replace("%1", str(report.omitted))
            if report.frame_limit_reached:
                summary += "\n" + self.tr("Analysis stopped at the frame limit.")
            if not report.observed:
                summary += "\n" + self.tr(
                    "No supported DHCPv4 or IPv6 router announcements were observed."
                )
        self.summary.setText(summary)

    def render_configuration(self, row: Configuration):
        message = {
            "dhcp_offer": self.tr("DHCPv4 Offer"),
            "dhcp_ack": self.tr("DHCPv4 ACK"),
            "ipv6_ra": self.tr("IPv6 Router Advertisement"),
        }[row.last.kind]
        return (
            message,
            row.last.advertiser,
            scope_label(row.scope),
            vlan_label(row.scope),
            row.count,
            row.last.frame,
            row.earlier.frame if row.earlier else "—",
        )

    def render_address(self, address: AnnouncedAddress):
        return (
            self.tr("Gateway") if address.role == "gateway" else self.tr("DNS server"),
            address.address,
            self.tr("Withdrawn") if address.withdrawn else self.tr("Advertised"),
            address.lifetime_seconds if address.lifetime_seconds is not None else "—",
            f"0x{address.span.start:X}",
        )

    def current(self):
        return self.configurations.record(self.configurations.currentIndex())

    def show_configuration(self, index):
        row = self.configurations.records.rows[index] if index >= 0 else None
        self.inspect.setEnabled(row is not None)
        self.earlier.setEnabled(isinstance(row, Configuration) and row.earlier is not None)
        if row is None:
            self.detail_label.clear()
            self.details.set_rows(())
            return
        label = self.tr("Packet source %1 · Frame %2")
        text = label.replace("%1", row.last.packet_source).replace("%2", str(row.last.frame))
        if row.last.relay is not None:
            text += " · " + self.tr("Relay %1").replace("%1", row.last.relay)
        self.detail_label.setText(text)
        self.details.set_rows(row.last.addresses)

    def open_evidence(self, announcement: Announcement, address: AnnouncedAddress | None = None):
        span = address.span if address is not None else announcement.advertiser_span
        self.inspect_requested.emit(announcement.frame, span)

    def open_configuration(self, row):
        if isinstance(row, Configuration):
            self.open_evidence(row.last)

    def inspect_address(self, address):
        row = self.current()
        if row is not None:
            self.open_evidence(row.last, address)

    def inspect_selected(self):
        self.inspect_address(self.details.record(self.details.currentIndex()))

    def inspect_earlier(self):
        row = self.current()
        if row is not None and row.earlier is not None:
            self.open_evidence(row.earlier)
