"""Dense Qt models for frame summaries and selected packet bytes."""

from datetime import datetime, timedelta, timezone
from html import escape

from PySide6.QtCore import QAbstractTableModel, QModelIndex, Qt, Signal
from PySide6.QtGui import QBrush, QColor, QFont, QFontDatabase

from polymorph.core.editing import WorkingCopy
from polymorph.core.frames import Span
from polymorph.gui.workspace import Row

DISPLAY = Qt.ItemDataRole.DisplayRole
SORT = Qt.ItemDataRole.UserRole
HEADERS = ("Number", "Timestamp", "Source", "Destination", "Protocol", "Length", "Info")
FONT = Qt.ItemDataRole.FontRole


def timestamp(ns: int | None) -> str:
    if ns is None:
        return "—"
    seconds, nanos = divmod(ns, 1_000_000_000)
    instant = datetime(1970, 1, 1, tzinfo=timezone.utc) + timedelta(seconds=seconds)
    return f"{instant:%H:%M:%S}.{nanos:09d}"


class PacketModel(QAbstractTableModel):
    def __init__(self) -> None:
        super().__init__()
        self.rows: list[Row] = []

    def rowCount(self, parent=QModelIndex()):
        return 0 if parent.isValid() else len(self.rows)

    def columnCount(self, parent=QModelIndex()):
        return 0 if parent.isValid() else len(HEADERS)

    def headerData(self, section, orientation, role=DISPLAY):
        if role == DISPLAY and orientation == Qt.Orientation.Horizontal:
            columns = (
                self.tr("Number"),
                self.tr("Timestamp"),
                self.tr("Source"),
                self.tr("Destination"),
                self.tr("Protocol"),
                self.tr("Length"),
                self.tr("Info"),
            )
            return columns[section]
        return None

    def data(self, index, role=DISPLAY):
        if not index.isValid():
            return None
        row = self.rows[index.row()]
        entry, item = row.entry, row.summary
        frame = entry.frame
        column = index.column()
        if role == DISPLAY or role == SORT:
            values = (
                frame.number,
                timestamp(frame.timestamp_ns) if role == DISPLAY else frame.timestamp_ns or 0,
                item.source,
                item.destination,
                item.protocol,
                frame.wire_length,
                item.info,
            )
            if role == DISPLAY and column == 6:
                markers = [
                    label
                    for bit, label in (
                        (1, self.tr("Marked")),
                        (2, self.tr("Favorite")),
                        (4, self.tr("Ignored")),
                    )
                    if entry.flags & bit
                ]
                if frame.capture.comments:
                    markers.append(self.tr("Capture comment"))
                if entry.comment:
                    markers.append(entry.comment.replace("\n", " "))
                return " · ".join(filter(None, (item.info, *markers)))
            return values[column]
        if role == Qt.ItemDataRole.ToolTipRole:
            if frame.capture.comments or entry.comment:
                notes = ([entry.comment] if entry.comment else []) + list(frame.capture.comments)
                return "<pre>" + escape("\n".join(note[:500] for note in notes[:5])) + "</pre>"
            return item.info
        if role == FONT and entry.flags & 3:
            font = QFont()
            font.setBold(True)
            return font
        if role == Qt.ItemDataRole.TextAlignmentRole and column in (0, 5):
            return Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter
        return None

    def set_rows(self, rows):
        self.beginResetModel()
        self.rows = rows
        self.endResetModel()

    def append(self, rows):
        if rows:
            start = len(self.rows)
            self.beginInsertRows(QModelIndex(), start, start + len(rows) - 1)
            self.rows.extend(rows)
            self.endInsertRows()

    def row_changed(self, row):
        self.dataChanged.emit(self.index(row, 0), self.index(row, 6))


class HexModel(QAbstractTableModel):
    byte_edited = Signal()

    def __init__(self) -> None:
        super().__init__()
        self.working = WorkingCopy(b"")
        self.editable = True
        self.font = QFontDatabase.systemFont(QFontDatabase.SystemFont.FixedFont)

    def reset(self, working):
        self.beginResetModel()
        self.working = working
        self.endResetModel()

    def changed(self):
        if self.rowCount():
            self.dataChanged.emit(self.index(0, 0), self.index(self.rowCount() - 1, 17))

    def rowCount(self, parent=QModelIndex()):
        return 0 if parent.isValid() else (len(self.working.data) + 15) // 16

    def columnCount(self, parent=QModelIndex()):
        return 0 if parent.isValid() else 18

    def headerData(self, section, orientation, role=DISPLAY):
        if role == DISPLAY and orientation == Qt.Orientation.Horizontal:
            if section in (0, 17):
                return self.tr("Offset") if section == 0 else "ASCII"
            return f"{section - 1:X}"
        return None

    def flags(self, index):
        flags = super().flags(index)
        if self.editable and self.byte_position(index) is not None:
            flags |= Qt.ItemFlag.ItemIsEditable
        return flags

    def byte_position(self, index):
        if index.isValid() and 1 <= index.column() <= 16:
            position = index.row() * 16 + index.column() - 1
            if position < len(self.working.data):
                return position
        return None

    def setData(self, index, value, role=Qt.ItemDataRole.EditRole):
        if role != Qt.ItemDataRole.EditRole or not self.editable:
            return False
        position = self.byte_position(index)
        if position is None or not isinstance(value, bytes) or len(value) != 1:
            return False
        if self.working.data[position : position + 1] != value:
            self.working.replace(Span(position, 1), value)
            self.dataChanged.emit(index, index.siblingAtColumn(17))
            self.byte_edited.emit()
        return True

    def data(self, index, role=DISPLAY):
        if not index.isValid():
            return None
        row, column = index.row(), index.column()
        offset = row * 16
        data = self.working.data
        position = offset + column - 1
        if role == DISPLAY:
            if column == 0:
                return f"{offset:08X}"
            if column == 17:
                return "".join(
                    chr(byte) if 32 <= byte < 127 else "·" for byte in data[offset : offset + 16]
                )
            return f"{data[position]:02X}" if position < len(data) else ""
        if role == FONT:
            return self.font
        if role == Qt.ItemDataRole.EditRole and self.byte_position(index) is not None:
            return data[position]
        if role == Qt.ItemDataRole.TextAlignmentRole and 0 < column < 17:
            return Qt.AlignmentFlag.AlignCenter
        if role == Qt.ItemDataRole.BackgroundRole and 0 < column < 17 and position < len(data):
            if data[position : position + 1] != self.working.original[position : position + 1]:
                return QBrush(QColor(193, 128, 40, 100))
        return None
