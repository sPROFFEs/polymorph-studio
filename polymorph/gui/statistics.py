"""Sortable capture statistics and a compact traffic timeline."""

from datetime import datetime, timedelta, timezone

from PySide6.QtCore import QRectF, Qt, Signal
from PySide6.QtGui import QPainter
from PySide6.QtWidgets import (
    QComboBox,
    QHBoxLayout,
    QLabel,
    QPushButton,
    QTabWidget,
    QVBoxLayout,
    QWidget,
)

from polymorph.core.statistics import CaptureStatistics, TimeBucket
from polymorph.gui.conversations import ConversationPanel
from polymorph.gui.report_table import ReportTable

NS = 1_000_000_000
EPOCH = datetime(1970, 1, 1, tzinfo=timezone.utc)


def seconds(nanos: int) -> str:
    whole, fraction = divmod(nanos, NS)
    return f"{whole}.{fraction:09d}".rstrip("0").rstrip(".")


class TimelineChart(QWidget):
    clicked = Signal(int)

    def __init__(self) -> None:
        super().__init__()
        self.setMinimumHeight(108)
        self.setAccessibleName(
            self.tr("Traffic timeline chart. Use the interval table for keyboard navigation.")
        )
        self.values: tuple[int, ...] = ()
        self.selected = -1

    def plot(self) -> QRectF:
        margin = max(
            55, self.fontMetrics().horizontalAdvance(str(max(self.values, default=0))) + 16
        )
        return QRectF(margin, 8, max(1, self.width() - margin - 8), max(1, self.height() - 24))

    def paintEvent(self, event):
        painter = QPainter(self)
        palette = self.palette()
        plot = self.plot()
        painter.fillRect(self.rect(), palette.base())
        painter.setPen(palette.mid().color())
        painter.drawRect(plot)
        if not self.values:
            return
        peak = max(self.values)
        if peak == 0:
            return
        width = plot.width() / len(self.values)
        for index, value in enumerate(self.values):
            height = plot.height() * value / peak
            left = plot.left() + width * index
            if index == self.selected:
                painter.fillRect(
                    QRectF(left, plot.top(), width, plot.height()), palette.alternateBase()
                )
            if value:
                painter.fillRect(
                    QRectF(left + 1, plot.bottom() - height, max(0.5, width - 2), height),
                    palette.highlight() if index == self.selected else palette.mid(),
                )
        painter.setPen(palette.text().color())
        label = QRectF(2, plot.top(), plot.left() - 8, self.fontMetrics().height())
        painter.drawText(label, Qt.AlignmentFlag.AlignRight, str(peak))
        label.moveBottom(plot.bottom())
        painter.drawText(label, Qt.AlignmentFlag.AlignRight, "0")

    def mousePressEvent(self, event):
        plot = self.plot()
        point = event.position()
        if event.button() == Qt.MouseButton.LeftButton and self.values and plot.contains(point):
            index = min(
                len(self.values) - 1, int((point.x() - plot.x()) * len(self.values) / plot.width())
            )
            self.clicked.emit(index)
        else:
            super().mousePressEvent(event)


class StatisticsPanel(QWidget):
    filter_requested = Signal(str, object)
    export_requested = Signal()

    def __init__(self, conversations: ConversationPanel) -> None:
        super().__init__()
        self.report: CaptureStatistics | None = None
        self.conversations = conversations
        self.tabs = QTabWidget()
        self.tabs.addTab(conversations, self.tr("Conversations"))
        self.endpoints = ReportTable(
            self.tr("Endpoints"),
            (
                self.tr("Address"),
                self.tr("Sent frames"),
                self.tr("Received frames"),
                self.tr("Sent wire bytes"),
                self.tr("Received wire bytes"),
            ),
            lambda row: (
                row.address,
                row.sent_frames,
                row.received_frames,
                row.sent_bytes,
                row.received_bytes,
            ),
        )
        self.endpoints.setColumnWidth(0, 186)
        self.endpoints.row_activated.connect(lambda row: self.request("endpoint", row))
        self.tabs.addTab(self.endpoints, self.tr("Endpoints"))

        self.protocols = ReportTable(
            self.tr("Protocol statistics"),
            (self.tr("Protocol"), self.tr("Frames"), self.tr("Wire bytes")),
            lambda row: (row.protocol or self.tr("Undecoded"), row.frames, row.wire_bytes),
        )
        self.protocols.row_activated.connect(lambda row: self.request("protocol", row))
        self.tabs.addTab(self.protocols, self.tr("Protocols"))

        self.metric = QComboBox()
        self.metric.addItem(self.tr("Frames"), "frames")
        self.metric.addItem(self.tr("Wire bytes"), "wire_bytes")
        self.metric.setAccessibleName(self.tr("Timeline metric"))
        self.metric.currentIndexChanged.connect(self.update_chart)
        self.chart = TimelineChart()
        self.timeline = ReportTable(
            self.tr("Timeline intervals"),
            (
                self.tr("Start (s)"),
                self.tr("End (s, exclusive)"),
                self.tr("Frames"),
                self.tr("Wire bytes"),
            ),
            self.render_interval,
            sortable=False,
        )
        self.timeline.row_activated.connect(lambda row: self.request("interval", row))
        self.timeline.row_selected.connect(self.highlight_interval)
        self.chart.clicked.connect(self.timeline.select_record)
        self.time_label = QLabel()
        self.untimed = QPushButton()
        self.untimed.setToolTip(self.tr("Show packets with no capture timestamp"))
        self.untimed.clicked.connect(lambda: self.filter_requested.emit("untimed", None))
        timeline_panel = QWidget()
        timeline_layout = QVBoxLayout(timeline_panel)
        timeline_layout.setContentsMargins(0, 4, 0, 0)
        controls = QHBoxLayout()
        controls.addWidget(self.metric)
        controls.addStretch()
        controls.addWidget(self.untimed)
        timeline_layout.addLayout(controls)
        timeline_layout.addWidget(self.time_label)
        timeline_layout.addWidget(self.chart)
        timeline_layout.addWidget(self.timeline, 1)
        self.tabs.addTab(timeline_panel, self.tr("Timeline"))

        self.summary = QLabel()
        self.show_packets = QPushButton(self.tr("Show packets"))
        self.show_packets.setToolTip(self.tr("Filter packets using the selected report row"))
        self.show_packets.clicked.connect(self.show_selected)
        self.export = QPushButton(self.tr("Export statistics…"))
        self.export.setToolTip(self.tr("Save the complete statistics report as JSON"))
        self.export.clicked.connect(self.export_requested)
        actions = QHBoxLayout()
        actions.addWidget(self.summary, 1)
        actions.addWidget(self.show_packets)
        actions.addWidget(self.export)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(5, 5, 5, 5)
        layout.addLayout(actions)
        layout.addWidget(self.tabs)
        self.tabs.currentChanged.connect(self.update_controls)
        for table in (self.endpoints, self.protocols, self.timeline):
            table.row_selected.connect(self.update_controls)
        self.set_report(None)

    def set_report(self, report: CaptureStatistics | None):
        self.report = report
        self.conversations.set_rows(report.conversations if report else ())
        self.endpoints.set_rows(report.endpoints if report else ())
        self.protocols.set_rows(report.protocols if report else ())
        self.timeline.set_rows(report.timeline if report else ())
        count = report.untimed_frames if report else 0
        self.untimed.setText(self.tr("Untimestamped (%1)").replace("%1", str(count)))
        self.untimed.setVisible(bool(count))
        if report and report.timeline:
            start = report.timeline[0].start_ns
            stamp = EPOCH + timedelta(seconds=start // NS)
            absolute = f"{stamp:%Y-%m-%d %H:%M:%S}.{start % NS:09d}"
            self.time_label.setText(self.tr("Seconds since %1 UTC").replace("%1", absolute))
        else:
            self.time_label.setText(self.tr("No capture timestamps are available."))
        if report:
            self.summary.setText(self.tr("Snapshot of %1 frames").replace("%1", str(report.frames)))
            if self.tabs.currentWidget() is self.conversations and not report.conversations:
                self.tabs.setCurrentWidget(self.protocols)
        else:
            self.summary.setText(
                self.tr("Run Endpoints and Conversations to calculate statistics.")
            )
        self.update_chart()
        self.update_controls()

    def render_interval(self, row: TimeBucket):
        start = self.report.timeline[0].start_ns if self.report else 0
        return (
            seconds(row.start_ns - start),
            seconds(row.end_ns - start),
            row.frames,
            row.wire_bytes,
        )

    def highlight_interval(self, index):
        self.chart.selected = index
        self.chart.update()

    def update_chart(self):
        rows = self.report.timeline if self.report else ()
        self.chart.values = tuple(
            row.frames if self.metric.currentData() == "frames" else row.wire_bytes for row in rows
        )
        self.chart.update()

    def selected_report(self):
        index = self.tabs.currentIndex()
        if index == 0:
            return "", None
        kind, table = (
            ("endpoint", self.endpoints),
            ("protocol", self.protocols),
            ("interval", self.timeline),
        )[index - 1]
        return kind, table.record(table.currentIndex())

    def update_controls(self, *_):
        kind, row = self.selected_report()
        self.show_packets.setVisible(bool(kind))
        self.show_packets.setEnabled(row is not None)

    def request(self, kind, row):
        if row is not None:
            self.filter_requested.emit(kind, row)

    def show_selected(self):
        self.request(*self.selected_report())
