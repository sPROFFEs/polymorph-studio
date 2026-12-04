"""Read-only TCP preview with navigation back to physical frame bytes."""

from PySide6.QtCore import Qt, Signal
from PySide6.QtGui import QFontDatabase
from PySide6.QtWidgets import (
    QHBoxLayout,
    QLabel,
    QPlainTextEdit,
    QPushButton,
    QSplitter,
    QVBoxLayout,
    QWidget,
)

from polymorph.core.analysis import Stream, StreamContribution
from polymorph.gui.report_table import ReportTable


class StreamPanel(QWidget):
    inspect_requested = Signal(int, object)

    def __init__(self) -> None:
        super().__init__()
        self.stream: Stream | None = None
        self.summary = QLabel()
        self.summary.setWordWrap(True)
        self.summary.setTextFormat(Qt.TextFormat.PlainText)
        self.summary.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        self.inspect = QPushButton(self.tr("Show source frame"))
        self.inspect.setToolTip(self.tr("Highlight the original bytes contributed by this frame"))
        self.inspect.clicked.connect(self.inspect_selected)
        self.table = ReportTable(
            self.tr("TCP byte sources"),
            (
                self.tr("Stream offset"),
                self.tr("Range"),
                self.tr("Frame"),
                self.tr("Frame offset"),
                self.tr("Bytes"),
            ),
            lambda row: (
                row.offset,
                row.chunk_index + 1,
                row.frame_number,
                row.span.start,
                row.span.size,
            ),
        )
        self.table.row_activated.connect(self.inspect_record)
        self.table.row_selected.connect(self.preview)
        self.bytes = QPlainTextEdit()
        self.bytes.setAccessibleName(self.tr("Selected contribution bytes"))
        self.bytes.setReadOnly(True)
        self.bytes.setFont(QFontDatabase.systemFont(QFontDatabase.SystemFont.FixedFont))
        split = QSplitter(Qt.Orientation.Vertical)
        split.addWidget(self.table)
        split.addWidget(self.bytes)
        split.setStretchFactor(0, 3)
        split.setStretchFactor(1, 2)
        actions = QHBoxLayout()
        actions.addStretch()
        actions.addWidget(self.inspect)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(5, 5, 5, 5)
        layout.addWidget(self.summary)
        layout.addLayout(actions)
        layout.addWidget(split)
        self.set_stream(None)

    def set_stream(self, stream: Stream | None, label: str = ""):
        self.stream = stream
        self.table.set_rows(stream.contributions if stream else ())
        self.preview(self.table.proxy.mapToSource(self.table.currentIndex()).row())
        if stream is None:
            self.summary.setText(self.tr("Select a TCP direction in Capture Statistics."))
            return
        summary = self.tr(
            "%1 continuous ranges · %2 missing bytes · %3 overlapping bytes (%4 conflicting)."
        )
        for index, value in enumerate(
            (len(stream.chunks), stream.gaps, stream.overlap_bytes, stream.conflicting_bytes), 1
        ):
            summary = summary.replace(f"%{index}", str(value))
        scope = self.tr(
            "Offsets are relative to the first captured payload segment. "
            "Bytes outside the observed sequence range are unknown."
        )
        detail = f"{label}\n{summary}\n{scope}"
        if not stream.chunks:
            detail += "\n" + self.tr("This direction has no captured TCP payload bytes.")
        if stream.clipped:
            detail += "\n" + self.tr("The preview reached its byte or segment limit.")
        self.summary.setText(detail)

    def preview(self, row):
        stream = self.stream
        if row < 0 or stream is None:
            self.inspect.setEnabled(False)
            self.bytes.clear()
            return
        part = stream.contributions[row]
        offset, chunk = stream.chunks[part.chunk_index]
        begin = part.offset - offset
        sample = chunk[begin : begin + min(part.span.size, 4096)]
        lines = []
        for start in range(0, len(sample), 16):
            data = sample[start : start + 16]
            readable = "".join(chr(byte) if 32 <= byte < 127 else "." for byte in data)
            lines.append(f"{part.span.start + start:06X}  {data.hex(' '):47}  {readable}")
        if len(sample) < part.span.size:
            lines.append(self.tr("Showing the first 4096 bytes of this contribution."))
        self.bytes.setPlainText("\n".join(lines))
        self.inspect.setEnabled(True)

    def inspect_record(self, record: StreamContribution | None):
        if record is not None:
            self.inspect_requested.emit(record.frame_number, record.span)

    def inspect_selected(self):
        self.inspect_record(self.table.record(self.table.currentIndex()))
