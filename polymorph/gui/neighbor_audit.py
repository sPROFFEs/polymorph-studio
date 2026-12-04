"""Audit tables for observed address claims and their original packet evidence."""

from PySide6.QtCore import QCoreApplication, Qt, Signal
from PySide6.QtWidgets import QHBoxLayout, QLabel, QPushButton, QTabWidget, QVBoxLayout, QWidget

from polymorph.core.link_scope import LinkScope
from polymorph.core.neighbor_audit import Binding, Finding, NeighborAudit
from polymorph.gui.report_table import ReportTable


def scope_label(scope: LinkScope) -> str:
    name = "".join(char for char in scope.interface[:100] if char.isprintable())
    if scope.section is not None:
        key = f"[{scope.section}:{scope.interface_id}]"
        return f"{name} {key}" if name else key
    return name or QCoreApplication.translate("NeighborAuditPanel", "Unspecified interface")


def vlan_label(scope: LinkScope) -> str:
    return (
        " / ".join(map(str, scope.vlan))
        if scope.vlan
        else QCoreApplication.translate("NeighborAuditPanel", "Untagged")
    )


class NeighborAuditPanel(QWidget):
    inspect_requested = Signal(int, object)
    refresh_requested = Signal()
    export_requested = Signal()

    def __init__(self) -> None:
        super().__init__()
        self.report: NeighborAudit | None = None
        self.summary = QLabel()
        self.summary.setWordWrap(True)
        self.summary.setTextFormat(Qt.TextFormat.PlainText)
        self.refresh = QPushButton(self.tr("Analyze capture"))
        self.refresh.setToolTip(self.tr("Scan the current capture for ARP and NDP address claims"))
        self.refresh.clicked.connect(self.refresh_requested)
        self.inspect = QPushButton(self.tr("Open evidence frame"))
        self.inspect.setToolTip(self.tr("Select the frame and highlight its advertised MAC bytes"))
        self.inspect.clicked.connect(lambda: self.request_evidence(self.current()))
        self.earlier = QPushButton(self.tr("Open earlier evidence"))
        self.earlier.setToolTip(self.tr("Inspect the earlier frame used for comparison"))
        self.earlier.clicked.connect(lambda: self.request_evidence(self.current(), True))
        self.export = QPushButton(self.tr("Export neighbor audit…"))
        self.export.setToolTip(self.tr("Save observed addresses and frame references as JSON"))
        self.export.clicked.connect(self.export_requested)

        self.bindings = ReportTable(
            self.tr("Neighbor bindings"),
            (
                self.tr("IP address"),
                self.tr("Advertised MAC"),
                self.tr("Protocol"),
                self.tr("Capture interface"),
                self.tr("VLAN stack"),
                self.tr("Observations"),
                self.tr("First frame"),
                self.tr("Last frame"),
            ),
            self.render_binding,
        )
        self.findings = ReportTable(
            self.tr("Neighbor findings"),
            (
                self.tr("Finding"),
                self.tr("IP address"),
                self.tr("Advertised MAC"),
                self.tr("Comparison MAC"),
                self.tr("Capture interface"),
                self.tr("VLAN stack"),
                self.tr("Evidence frame"),
                self.tr("Earlier frame"),
            ),
            self.render_finding,
        )
        finding_width = max(
            self.findings.fontMetrics().horizontalAdvance(label)
            for label in (self.tr("Multiple MAC claims"), self.tr("Ethernet source differs"))
        )
        self.findings.setColumnWidth(0, finding_width + 24)
        self.findings.setColumnWidth(1, 150)
        self.bindings.setColumnWidth(0, 150)
        self.tabs = QTabWidget()
        self.tabs.addTab(self.bindings, self.tr("Address claims"))
        self.tabs.addTab(self.findings, self.tr("Findings"))
        self.tabs.currentChanged.connect(self.update_controls)
        for table in (self.bindings, self.findings):
            table.row_activated.connect(self.request_evidence)
            table.row_selected.connect(self.update_controls)
        actions = QHBoxLayout()
        for button in (self.refresh, self.inspect, self.earlier, self.export):
            actions.addWidget(button)
        actions.addStretch()
        layout = QVBoxLayout(self)
        layout.setContentsMargins(5, 5, 5, 5)
        layout.addLayout(actions)
        layout.addWidget(self.summary)
        layout.addWidget(self.tabs)
        self.set_report(None)

    def set_report(self, report: NeighborAudit | None):
        self.report = report
        self.bindings.set_rows(report.bindings if report else ())
        self.findings.set_rows(report.findings if report else ())
        if report is None:
            summary = self.tr("Open a capture to inspect observed network identities.")
        else:
            summary = self.tr("%1 observations · %2 distinct claims · %3 findings")
            for number, total in enumerate(
                (
                    report.observations,
                    len(report.bindings),
                    len(report.findings) + report.omitted_findings,
                ),
                1,
            ):
                summary = summary.replace(f"%{number}", str(total))
            if report.omitted_findings:
                summary += "\n" + self.tr("%1 findings were omitted at the report limit.").replace(
                    "%1", str(report.omitted_findings)
                )
            if report.frame_limit_reached:
                summary += "\n" + self.tr("Analysis stopped at the frame limit.")
            if not report.observations:
                summary += "\n" + self.tr("No supported ARP or NDP address claims were observed.")
        self.summary.setText(summary)
        self.update_controls()

    def render_binding(self, row: Binding):
        return (
            row.first.address,
            row.first.advertised_mac,
            row.first.protocol,
            scope_label(row.scope),
            vlan_label(row.scope),
            row.count,
            row.first.number,
            row.last.number,
        )

    def render_finding(self, row: Finding):
        if row.previous is None:
            label = self.tr("Ethernet source differs")
            other = row.current.ethernet_source
        else:
            label = self.tr("Multiple MAC claims")
            other = row.previous.advertised_mac
        return (
            label,
            row.current.address,
            row.current.advertised_mac,
            other,
            scope_label(row.scope),
            vlan_label(row.scope),
            row.current.number,
            row.previous.number if row.previous else "—",
        )

    def current(self):
        table = self.tabs.currentWidget()
        return table.record(table.currentIndex())

    def update_controls(self, *_):
        row = self.current()
        self.inspect.setEnabled(row is not None)
        self.earlier.setEnabled(
            (isinstance(row, Binding) and row.first.number != row.last.number)
            or (isinstance(row, Finding) and row.previous is not None)
        )

    def request_evidence(self, row, earlier=False):
        if isinstance(row, Binding):
            evidence = row.first if earlier else row.last
        elif isinstance(row, Finding):
            evidence = row.previous if earlier else row.current
        else:
            return
        if evidence is not None:
            self.inspect_requested.emit(evidence.number, evidence.span)
