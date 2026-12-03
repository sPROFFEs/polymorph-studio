"""Virtual tables for protocol sample validation and byte comparisons."""

from collections.abc import Callable, Sequence
from typing import Any

from PySide6.QtCore import QAbstractTableModel, QModelIndex, Qt, Signal
from PySide6.QtWidgets import (
    QAbstractItemView,
    QComboBox,
    QHBoxLayout,
    QLabel,
    QPushButton,
    QTableView,
    QTabWidget,
    QVBoxLayout,
    QWidget,
)

from polymorph.core.frames import Span
from polymorph.core.sample_layout import ByteRegion, FieldVariation, LayoutComparison, SampleStatus
from polymorph.gui.inspectors import compact_table


class ComparisonModel(QAbstractTableModel):
    def __init__(self, headers: list[str], render: Callable[[Any], tuple]) -> None:
        super().__init__()
        self.headers = headers
        self.render = render
        self.rows: Sequence = ()

    def set_rows(self, rows: Sequence) -> None:
        self.beginResetModel()
        self.rows = rows
        self.endResetModel()

    def rowCount(self, parent=QModelIndex()):
        return 0 if parent.isValid() else len(self.rows)

    def columnCount(self, parent=QModelIndex()):
        return 0 if parent.isValid() else len(self.headers)

    def headerData(self, section, orientation, role=Qt.ItemDataRole.DisplayRole):
        if role == Qt.ItemDataRole.DisplayRole and orientation == Qt.Orientation.Horizontal:
            return self.headers[section]
        return None

    def data(self, index, role=Qt.ItemDataRole.DisplayRole):
        if index.isValid() and role in (Qt.ItemDataRole.DisplayRole, Qt.ItemDataRole.ToolTipRole):
            return self.render(self.rows[index.row()])[index.column()]
        return None


class ProtocolSamplesPanel(QWidget):
    inspect_requested = Signal(int, object)
    export_requested = Signal()

    def __init__(self) -> None:
        super().__init__()
        self.comparison: LayoutComparison | None = None
        self.summary = QLabel()
        self.summary.setWordWrap(True)
        self.summary.setTextFormat(Qt.TextFormat.PlainText)
        self.summary.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        self.sample = QComboBox()
        self.sample.setAccessibleName(self.tr("Sample frame to inspect"))
        self.sample.setToolTip(self.tr("Target frame for field and byte-range navigation"))
        self.inspect = QPushButton(self.tr("Inspect frame"))
        self.inspect.setToolTip(self.tr("Open the selected sample in the packet inspector"))
        self.inspect.clicked.connect(lambda: self.request(None))
        self.export = QPushButton(self.tr("Export comparison…"))
        self.export.setToolTip(self.tr("Save validation, field variation and byte regions as JSON"))
        self.export.clicked.connect(self.export_requested)
        actions = QHBoxLayout()
        actions.addWidget(self.sample)
        actions.addWidget(self.inspect)
        actions.addStretch()
        actions.addWidget(self.export)
        self.tabs = QTabWidget()
        self.samples = self.add_table(
            self.tr("Samples"),
            [self.tr("Number"), self.tr("Captured bytes"), self.tr("Validation")],
            self.sample_row,
            (88, 125),
            self.select_sample,
        )
        self.fields = self.add_table(
            self.tr("Field variation"),
            [
                self.tr("Field"),
                self.tr("Layer"),
                self.tr("Offsets"),
                self.tr("Sizes (B)"),
                self.tr("Variation"),
            ],
            self.field_row,
            (150, 126, 128, 120),
            lambda row: self.request(self.fields.rows[row].identifier),
        )
        self.regions = self.add_table(
            self.tr("Byte regions"),
            [self.tr("Start"), self.tr("End (exclusive)"), self.tr("Length"), self.tr("Status")],
            self.region_row,
            (100, 145, 90),
            lambda row: self.request(self.regions.rows[row].span),
        )
        layout = QVBoxLayout(self)
        layout.setContentsMargins(5, 5, 5, 5)
        layout.addWidget(self.summary)
        layout.addLayout(actions)
        layout.addWidget(self.tabs)
        self.set_comparison(None)

    def add_table(self, label, headers, render, widths, activate):
        model = ComparisonModel(headers, render)
        table = QTableView(self)
        table.setAccessibleName(label)
        table.setModel(model)
        table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        table.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        table.activated.connect(lambda index: activate(index.row()) if index.isValid() else None)
        compact_table(table, 24)
        for column, width in enumerate(widths):
            table.setColumnWidth(column, width)
        table.horizontalHeader().setStretchLastSection(True)
        self.tabs.addTab(table, label)
        return model

    def set_comparison(self, comparison: LayoutComparison | None) -> None:
        self.comparison = comparison
        self.sample.clear()
        self.samples.set_rows(comparison.samples if comparison else ())
        self.fields.set_rows(comparison.fields if comparison else ())
        self.regions.set_rows(comparison.regions if comparison else ())
        self.sample.setEnabled(comparison is not None)
        self.inspect.setEnabled(comparison is not None)
        self.export.setEnabled(comparison is not None)
        if comparison is None:
            self.summary.setText(
                self.tr("Select capture rows and run Test samples in Protocol Builder.")
            )
            return
        for sample in comparison.samples:
            text = self.tr("Frame %1").replace("%1", str(sample.number))
            if sample.error is not None:
                text += " · " + self.tr("Invalid layout")
            self.sample.addItem(text, sample.number)
        if comparison.reference_number is not None:
            self.sample.setCurrentIndex(self.sample.findData(comparison.reference_number))
        text = (
            self.tr("%1 of %2 layouts valid")
            .replace("%1", str(comparison.valid_samples))
            .replace("%2", str(len(comparison.samples)))
        )
        if comparison.reference_number is not None:
            text += " · " + self.tr("Reference frame %1").replace(
                "%1", str(comparison.reference_number)
            )
        if comparison.clipped:
            text += " · " + self.tr("Byte regions cover the first %1 bytes").replace(
                "%1", str(comparison.covered_bytes)
            )
        self.summary.setText(text)
        self.tabs.setCurrentIndex(0 if comparison.valid_samples < len(comparison.samples) else 1)

    def sample_row(self, row: SampleStatus):
        return (
            row.number,
            row.captured_length,
            row.error if row.error is not None else self.tr("Valid"),
        )

    def field_row(self, row: FieldVariation):
        comparison = self.comparison
        offsets = f"0x{row.first_offset:X}"
        if row.last_offset != row.first_offset:
            offsets += f"–0x{row.last_offset:X}"
        sizes = str(row.min_size)
        if row.max_size != row.min_size:
            sizes += f"–{row.max_size}"
        changes = []
        if row.first_offset != row.last_offset:
            changes.append(self.tr("Offset moves"))
        if row.min_size != row.max_size:
            changes.append(self.tr("Size changes"))
        if row.value_changed:
            changes.append(self.tr("Value changes"))
        elif row.bytes_changed:
            changes.append(self.tr("Raw bytes change"))
        status = (
            self.tr("Reference only")
            if comparison and comparison.valid_samples == 1
            else self.tr("Constant")
        )
        return row.identifier, row.layer, offsets, sizes, " · ".join(changes) or status

    def region_row(self, row: ByteRegion):
        status = {
            "same": self.tr("Constant bytes"),
            "different": self.tr("Different bytes"),
            "missing": self.tr("Missing bytes in some samples"),
            "reference": self.tr("Reference only"),
        }[row.status]
        return f"0x{row.span.start:X}", f"0x{row.span.end:X}", row.span.size, status

    def select_sample(self, row: int) -> None:
        self.sample.setCurrentIndex(self.sample.findData(self.samples.rows[row].number))
        self.request(None)

    def request(self, target: Span | str | None) -> None:
        number = self.sample.currentData()
        if number is not None:
            self.inspect_requested.emit(number, target)
