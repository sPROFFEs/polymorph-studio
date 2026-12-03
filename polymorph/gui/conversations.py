"""Conversation statistics with shortcuts back to the original frames."""

from PySide6.QtCore import QAbstractTableModel, QModelIndex, QSortFilterProxyModel, Qt, Signal
from PySide6.QtWidgets import (
    QAbstractItemView,
    QHBoxLayout,
    QPushButton,
    QTableView,
    QVBoxLayout,
    QWidget,
)

from polymorph.core.analysis import Conversation, Endpoint
from polymorph.gui.inspectors import compact_table


def endpoint_label(endpoint: Endpoint) -> str:
    host, port = endpoint
    return f"[{host}]:{port}" if ":" in host else f"{host}:{port}"


class ConversationModel(QAbstractTableModel):
    def __init__(self) -> None:
        super().__init__()
        self.rows: tuple[Conversation, ...] = ()

    def set_rows(self, rows: tuple[Conversation, ...]) -> None:
        self.beginResetModel()
        self.rows = rows
        self.endResetModel()

    def rowCount(self, parent=QModelIndex()):
        return 0 if parent.isValid() else len(self.rows)

    def columnCount(self, parent=QModelIndex()):
        return 0 if parent.isValid() else 8

    def headerData(self, section, orientation, role=Qt.ItemDataRole.DisplayRole):
        if role == Qt.ItemDataRole.DisplayRole and orientation == Qt.Orientation.Horizontal:
            headers = (
                self.tr("Protocol"),
                self.tr("Endpoint A"),
                self.tr("Endpoint B"),
                self.tr("Frames A → B"),
                self.tr("Frames B → A"),
                self.tr("Bytes A → B"),
                self.tr("Bytes B → A"),
                self.tr("Duration (s)"),
            )
            return headers[section]
        return None

    def data(self, index, role=Qt.ItemDataRole.DisplayRole):
        if not index.isValid():
            return None
        row = self.rows[index.row()]
        duration = (
            (row.last - row.first) / 1e9 if row.first is not None and row.last is not None else -1
        )
        if role in (Qt.ItemDataRole.DisplayRole, Qt.ItemDataRole.UserRole):
            shown_duration = (
                ("—" if duration < 0 else f"{duration:.6f}")
                if role == Qt.ItemDataRole.DisplayRole
                else duration
            )
            values = (
                row.protocol,
                endpoint_label(row.a),
                endpoint_label(row.b),
                row.packets_ab,
                row.packets_ba,
                row.bytes_ab,
                row.bytes_ba,
                shown_duration,
            )
            return values[index.column()]
        if role == Qt.ItemDataRole.ToolTipRole and index.column() in (1, 2):
            return endpoint_label(row.a if index.column() == 1 else row.b)
        if role == Qt.ItemDataRole.TextAlignmentRole and index.column() >= 3:
            return Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter
        return None


class ConversationPanel(QWidget):
    show_frames = Signal(object)
    follow_direction = Signal(object, object)

    def __init__(self) -> None:
        super().__init__()
        self.model = ConversationModel()
        self.proxy = QSortFilterProxyModel(self)
        self.proxy.setSourceModel(self.model)
        self.proxy.setSortRole(Qt.ItemDataRole.UserRole)
        self.table = QTableView()
        self.table.setAccessibleName(self.tr("Conversation statistics"))
        self.table.setModel(self.proxy)
        self.table.setSortingEnabled(True)
        self.table.sortByColumn(-1, Qt.SortOrder.AscendingOrder)
        self.table.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        self.table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        compact_table(self.table, 24)
        self.table.selectionModel().currentRowChanged.connect(self.refresh_controls)
        self.table.doubleClicked.connect(lambda _index: self.show_selected())
        header = self.table.horizontalHeader()
        header.setSectionsMovable(True)
        for column, minimum in enumerate((76, 186, 186, 105, 105, 98, 98, 105)):
            label = self.model.headerData(column, Qt.Orientation.Horizontal)
            self.table.setColumnWidth(
                column, max(minimum, header.fontMetrics().horizontalAdvance(label) + 32)
            )
        self.show_button = QPushButton(self.tr("Show packets"))
        self.show_button.setToolTip(self.tr("Filter the packet table to this conversation"))
        self.show_button.clicked.connect(self.show_selected)
        self.forward = QPushButton(self.tr("Follow A → B"))
        self.backward = QPushButton(self.tr("Follow B → A"))
        for button, reverse in ((self.forward, False), (self.backward, True)):
            button.setToolTip(self.tr("Preview captured TCP payload in this direction"))
            button.clicked.connect(
                lambda _checked=False, reverse=reverse: self.follow_selected(reverse)
            )
        actions = QHBoxLayout()
        for button in (self.show_button, self.forward, self.backward):
            actions.addWidget(button)
        actions.addStretch()
        layout = QVBoxLayout(self)
        layout.setContentsMargins(5, 5, 5, 5)
        layout.addLayout(actions)
        layout.addWidget(self.table)
        self.refresh_controls()

    def set_rows(self, rows: tuple[Conversation, ...]) -> None:
        self.model.set_rows(rows)
        if rows:
            self.table.setCurrentIndex(self.proxy.index(0, 0))
        self.refresh_controls()

    def current(self) -> Conversation | None:
        index = self.proxy.mapToSource(self.table.currentIndex())
        return self.model.rows[index.row()] if index.isValid() else None

    def refresh_controls(self, *_):
        flow = self.current()
        self.show_button.setEnabled(flow is not None)
        for button in (self.forward, self.backward):
            button.setEnabled(flow is not None and flow.protocol == "TCP")

    def show_selected(self):
        flow = self.current()
        if flow is not None:
            self.show_frames.emit(flow.key)

    def follow_selected(self, reverse: bool):
        flow = self.current()
        if flow is not None and flow.protocol == "TCP":
            self.follow_direction.emit(flow.b if reverse else flow.a, flow.a if reverse else flow.b)
