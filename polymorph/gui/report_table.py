"""Sortable report tables backed by existing analysis records."""

from html import escape

from PySide6.QtCore import QAbstractTableModel, QModelIndex, QSortFilterProxyModel, Qt, Signal
from PySide6.QtWidgets import QAbstractItemView, QTableView

from polymorph.gui.inspectors import compact_table


class ReportModel(QAbstractTableModel):
    def __init__(self, headers, render, parent):
        super().__init__(parent)
        self.headers = headers
        self.render = render
        self.rows = ()

    def set_rows(self, rows):
        self.beginResetModel()
        self.rows = rows
        self.endResetModel()

    def append_rows(self, rows, limit):
        evicted = max(0, len(self.rows) + len(rows) - limit)
        old_rows = min(evicted, len(self.rows))
        if old_rows:
            self.beginRemoveRows(QModelIndex(), 0, old_rows - 1)
            self.rows = self.rows[old_rows:]
            self.endRemoveRows()
        rows = rows[evicted - old_rows :]
        if not rows:
            return evicted
        start = len(self.rows)
        self.beginInsertRows(QModelIndex(), start, start + len(rows) - 1)
        self.rows = (*self.rows, *rows)
        self.endInsertRows()
        return evicted

    def rowCount(self, parent=QModelIndex()):
        return 0 if parent.isValid() else len(self.rows)

    def columnCount(self, parent=QModelIndex()):
        return 0 if parent.isValid() else len(self.headers)

    def headerData(self, section, orientation, role=Qt.ItemDataRole.DisplayRole):
        if role == Qt.ItemDataRole.DisplayRole and orientation == Qt.Orientation.Horizontal:
            return self.headers[section]
        return None

    def data(self, index, role=Qt.ItemDataRole.DisplayRole):
        if not index.isValid():
            return None
        if role in (
            Qt.ItemDataRole.DisplayRole,
            Qt.ItemDataRole.ToolTipRole,
            Qt.ItemDataRole.UserRole,
        ):
            value = self.render(self.rows[index.row()])[index.column()]
            if role == Qt.ItemDataRole.ToolTipRole and isinstance(value, str):
                return f"<qt>{escape(value)}</qt>"
            return value
        if role == Qt.ItemDataRole.TextAlignmentRole:
            value = self.render(self.rows[index.row()])[index.column()]
            if isinstance(value, (int, float)):
                return Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter
        return None


class ReportTable(QTableView):
    row_activated = Signal(object)
    row_selected = Signal(int)

    def __init__(self, title, headers, render, *, sortable=True):
        super().__init__()
        self.setAccessibleName(title)
        self.records = ReportModel(headers, render, self)
        self.proxy = QSortFilterProxyModel(self)
        self.proxy.setSourceModel(self.records)
        self.proxy.setSortRole(Qt.ItemDataRole.UserRole)
        self.setModel(self.proxy)
        self.setSortingEnabled(sortable)
        if sortable:
            self.sortByColumn(-1, Qt.SortOrder.AscendingOrder)
        self.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        self.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        compact_table(self, 22)
        for column, title in enumerate(headers):
            self.setColumnWidth(column, max(106, self.fontMetrics().horizontalAdvance(title) + 32))
        self.horizontalHeader().setStretchLastSection(True)
        self.activated.connect(lambda index: self.row_activated.emit(self.record(index)))
        self.selectionModel().currentRowChanged.connect(self.emit_selection)

    def emit_selection(self, current, previous):
        self.row_selected.emit(self.proxy.mapToSource(current).row())

    def record(self, index):
        index = self.proxy.mapToSource(index)
        return self.records.rows[index.row()] if index.isValid() else None

    def select_record(self, row):
        index = self.proxy.mapFromSource(self.records.index(row, 0))
        if index.isValid():
            self.setCurrentIndex(index)
            self.scrollTo(index)

    def set_rows(self, rows):
        self.records.set_rows(rows)
        if rows:
            self.setCurrentIndex(self.proxy.index(0, 0))
