"""Numeric and text views of the selected working-copy bytes."""

from PySide6.QtGui import QFontDatabase
from PySide6.QtWidgets import QLabel, QPlainTextEdit, QStyle, QVBoxLayout, QWidget

from polymorph.core.editing import WorkingCopy
from polymorph.core.frames import Span
from polymorph.gui.report_table import ReportTable

PREVIEW_LIMIT = 64


class ByteInterpreter(QWidget):
    def __init__(self) -> None:
        super().__init__()
        self.summary = QLabel()
        self.summary.setWordWrap(True)
        self.values = ReportTable(
            self.tr("Integers at the selection start"),
            (
                self.tr("Bits"),
                self.tr("Big-endian unsigned"),
                self.tr("Little-endian unsigned"),
                self.tr("Big-endian signed"),
                self.tr("Little-endian signed"),
            ),
            lambda row: row,
            sortable=False,
        )
        self.values.setColumnWidth(0, 62)
        integer_width = self.values.fontMetrics().horizontalAdvance("-9223372036854775808") + 24
        for column in range(1, 5):
            self.values.setColumnWidth(column, max(self.values.columnWidth(column), integer_width))
        height = (
            self.values.horizontalHeader().sizeHint().height()
            + 4 * self.values.verticalHeader().defaultSectionSize()
            + self.values.style().pixelMetric(QStyle.PixelMetric.PM_ScrollBarExtent)
            + 2 * self.values.frameWidth()
        )
        self.values.setFixedHeight(height)
        self.preview = QPlainTextEdit()
        self.preview.setAccessibleName(self.tr("Binary and text representations"))
        self.preview.setReadOnly(True)
        self.preview.setFont(QFontDatabase.systemFont(QFontDatabase.SystemFont.FixedFont))
        layout = QVBoxLayout(self)
        layout.setContentsMargins(5, 5, 5, 5)
        layout.addWidget(self.summary)
        layout.addWidget(self.values)
        layout.addWidget(self.preview)
        self.set_selection(WorkingCopy(b""), None)

    def set_selection(self, working: WorkingCopy, span: Span | None) -> None:
        if span is None:
            self.summary.setText(self.tr("Select a contiguous byte range in the Hex Editor."))
            self.values.set_rows(())
            self.preview.clear()
            return
        data = working.data[span.start : min(span.end, span.start + PREVIEW_LIMIT)]
        label = (
            self.tr("Working copy · offset %1 · %2 bytes")
            .replace("%1", f"0x{span.start:X}")
            .replace("%2", str(span.size))
        )
        if len(data) < span.size:
            label += "\n" + self.tr("Text and binary preview limited to the first 64 bytes.")
        self.summary.setText(label)
        rows = []
        for width in (1, 2, 4, 8):
            if width <= len(data):
                sample = data[:width]
                rows.append(
                    (
                        width * 8,
                        str(int.from_bytes(sample, "big")),
                        str(int.from_bytes(sample, "little")),
                        str(int.from_bytes(sample, "big", signed=True)),
                        str(int.from_bytes(sample, "little", signed=True)),
                    )
                )
        self.values.set_rows(tuple(rows))
        lines = [self.tr("Binary")]
        lines.extend(
            " ".join(f"{byte:08b}" for byte in data[start : start + 8])
            for start in range(0, len(data), 8)
        )
        lines.extend(
            ("", "ASCII", "".join(chr(byte) if 32 <= byte < 127 else "·" for byte in data))
        )
        for encoding, eligible in (
            ("UTF-8", True),
            ("UTF-16", data.startswith((b"\xff\xfe", b"\xfe\xff"))),
        ):
            if eligible:
                try:
                    value = data.decode(encoding)
                except UnicodeDecodeError:
                    continue
                lines.extend(("", encoding, repr(value)))
        self.preview.setPlainText("\n".join(lines))
