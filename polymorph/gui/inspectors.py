"""Packet fields and editable bytes share a physical selection."""

import base64

from PySide6.QtCore import QItemSelection, QItemSelectionModel, QRegularExpression, Qt, Signal
from PySide6.QtGui import QRegularExpressionValidator, QStandardItem, QStandardItemModel
from PySide6.QtWidgets import (
    QAbstractItemView,
    QApplication,
    QCheckBox,
    QComboBox,
    QHBoxLayout,
    QHeaderView,
    QInputDialog,
    QLabel,
    QLineEdit,
    QMenu,
    QMessageBox,
    QPushButton,
    QSpinBox,
    QStackedWidget,
    QStyledItemDelegate,
    QTableView,
    QTreeView,
    QVBoxLayout,
    QWidget,
)

from polymorph.core.editing import WorkingCopy, encode_value, field_value
from polymorph.core.frames import Field, Span
from polymorph.gui.models import HexModel

ROLE = Qt.ItemDataRole.UserRole + 1


def compact_table(table: QTableView, row_height: int = 23) -> None:
    table.verticalHeader().hide()
    table.verticalHeader().setDefaultSectionSize(row_height)
    table.verticalHeader().setMinimumSectionSize(row_height)
    table.horizontalHeader().setMinimumSectionSize(22)
    table.setAlternatingRowColors(True)
    table.setShowGrid(False)
    table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)


class PacketTree(QTreeView):
    field_selected = Signal(object)
    frame_referenced = Signal(object)
    help_requested = Signal(str)

    def __init__(self) -> None:
        super().__init__()
        self.item_model = QStandardItemModel(self)
        self.setModel(self.item_model)
        self.setUniformRowHeights(True)
        self.setAlternatingRowColors(True)
        self.setIndentation(15)
        self.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)
        self.customContextMenuRequested.connect(self.context_menu)
        self.selectionModel().currentChanged.connect(self.current_changed)
        self.activated.connect(self.open_frame_reference)
        self.byte_indexes = []
        self.field_indexes = []
        self.working = WorkingCopy(b"")
        self.set_fields((), self.working)

    def set_fields(self, fields, working) -> None:
        previous = self.item_model.index(0, 0)
        provenance = previous.data(ROLE)
        expand_provenance = (
            self.working is working
            and isinstance(provenance, Field)
            and provenance.name == "capture.metadata"
            and self.isExpanded(previous)
        )
        self.working = working
        self.byte_indexes.clear()
        self.field_indexes.clear()
        self.item_model.clear()
        self.item_model.setHorizontalHeaderLabels(
            [self.tr("Protocol / Field"), self.tr("Value"), self.tr("Offset"), self.tr("Size")]
        )
        self.header().setStretchLastSection(False)
        self.header().resizeSection(0, 265)
        self.header().resizeSection(2, 64)
        self.header().resizeSection(3, 54)
        self.header().setSectionResizeMode(1, QHeaderView.ResizeMode.Stretch)
        self.add_fields(fields, self.item_model.invisibleRootItem(), 0)
        self.expandToDepth(0)
        if fields and fields[0].name == "capture.metadata":
            self.setExpanded(self.item_model.index(0, 0), expand_provenance)

    def add_fields(self, fields, parent, depth) -> None:
        for field in fields:
            item = QStandardItem(field.label)
            item.setData(field, ROLE)
            span = field.span
            value = QStandardItem(field.value)
            if span and not field.children and span.end <= len(self.working.data):
                self.update_value(field, value)
            offset = QStandardItem(f"0x{span.start:04X}" if span else "")
            size = QStandardItem(str(span.size) if span else "")
            parent.appendRow([item, value, offset, size])
            if span is not None:
                self.field_indexes.append((item.index(), field, value))
            if span and span.size and span.end <= len(self.working.data):
                self.byte_indexes.append((span, depth, item.index(), field, value))
            self.add_fields(field.children, item, depth + 1)

    def update_value(self, field, item) -> None:
        span = field.span
        if span is None:
            return
        original = self.working.original[span.start : span.end]
        raw = span.read(self.working.data)
        bits = field.mask.bit_count() if field.mask else span.size * 8
        mask = f" · Mask 0x{field.mask:X}" if field.mask else ""
        item.setToolTip(
            f"{span.start}–{span.end - 1} · {span.size} B / {bits} bits · "
            f"{field.kind}, {field.order}-endian{mask}\nOriginal: {original[:128].hex(' ')}"
        )
        if raw != original:
            try:
                sample = (
                    raw[:64]
                    if field.kind in ("bytes", "hex", "text") and field.mask is None
                    else raw
                )
                item.setText(field_value(sample, field.kind, field.order, field.mask))
            except ValueError:
                item.setText(raw[:128].hex(" "))
        else:
            item.setText(field.value or raw[:64].hex(" "))

    def refresh_values(self) -> None:
        for _span, _depth, _index, field, item in self.byte_indexes:
            if not field.children:
                self.update_value(field, item)

    def current_changed(self, current, previous) -> None:
        index = current.siblingAtColumn(0)
        self.field_selected.emit(index.data(ROLE))

    def reveal_index(self, index) -> None:
        ancestor = index.parent()
        while ancestor.isValid():
            self.expand(ancestor)
            ancestor = ancestor.parent()
        self.setCurrentIndex(index)
        self.scrollTo(index)

    def open_frame_reference(self, index):
        field = index.siblingAtColumn(0).data(ROLE)
        if isinstance(field, Field) and field.related_frame is not None:
            self.frame_referenced.emit(field.related_frame)

    def select_byte(self, offset: int) -> None:
        matches = [
            (span.size, -depth, index)
            for span, depth, index, _, _ in self.byte_indexes
            if span.start <= offset < span.end
        ]
        if matches:
            self.reveal_index(min(matches, key=lambda match: match[:2])[2])

    def select_protocol_field(self, identifier: str) -> bool:
        for index, field, _ in self.field_indexes:
            if field.name != identifier:
                continue
            root = index
            while root.parent().isValid():
                root = root.parent()
            group = root.data(ROLE)
            if isinstance(group, Field) and group.name == "template":
                self.reveal_index(index)
                return True
        return False

    def context_menu(self, point) -> None:
        index = self.indexAt(point).siblingAtColumn(0)
        field = index.data(ROLE)
        if not isinstance(field, Field):
            return
        menu = QMenu(self)
        if field.related_frame is not None:
            menu.addAction(
                self.tr("Go to referenced frame"), lambda: self.open_frame_reference(index)
            )
            menu.addSeparator()
        if field.span and field.span.end <= len(self.working.data):
            raw = field.span.read(self.working.data)
            if len(raw) > 65536:
                raw = raw[:65536]
            number = int.from_bytes(raw, field.order) if len(raw) <= 64 else None
            representations = {
                self.tr("Copy text"): field.value or raw.decode("utf-8", "replace"),
                self.tr("Copy hexadecimal"): raw.hex(" "),
                self.tr("Copy decimal"): str(number) if number is not None else "",
                self.tr("Copy binary"): "".join(f"{byte:08b}" for byte in raw),
                self.tr("Copy Python bytes"): repr(raw),
                self.tr("Copy byte array"): str(list(raw)),
                self.tr("Copy Base64"): base64.b64encode(raw).decode("ascii"),
            }
            for label, value in representations.items():
                action = menu.addAction(label)
                action.setEnabled(bool(value))
                action.triggered.connect(
                    lambda checked=False, value=value: QApplication.clipboard().setText(value)
                )
            menu.addSeparator()
        elif field.value:
            menu.addAction(
                self.tr("Copy text"), lambda: QApplication.clipboard().setText(field.value)
            )
            menu.addSeparator()
        menu.addAction(self.tr("Protocol help"), lambda: self.help_requested.emit(field.name))
        menu.exec(self.viewport().mapToGlobal(point))


class HexByteDelegate(QStyledItemDelegate):
    def __init__(self, mode: QComboBox, parent: QWidget) -> None:
        super().__init__(parent)
        self.mode = mode

    def createEditor(self, parent, _option, _index):
        editor = QLineEdit(parent)
        ascii_mode = self.mode.currentData() == "ascii"
        editor.setProperty("asciiByte", ascii_mode)
        editor.setFrame(False)
        editor.setMaxLength(1 if ascii_mode else 2)
        editor.setAlignment(Qt.AlignmentFlag.AlignCenter)
        pattern = r"[\x20-\x7e]" if ascii_mode else "[0-9A-Fa-f]{2}"
        editor.setValidator(QRegularExpressionValidator(QRegularExpression(pattern), editor))
        return editor

    def setEditorData(self, editor, index):
        value = index.data(Qt.ItemDataRole.EditRole)
        if editor.property("asciiByte"):
            editor.setText(chr(value) if 32 <= value < 127 else "")
        else:
            editor.setText(f"{value:02X}")
        editor.selectAll()

    def setModelData(self, editor, model, index):
        if editor.hasAcceptableInput():
            text = editor.text()
            value = text.encode("ascii") if editor.property("asciiByte") else bytes.fromhex(text)
            model.setData(index, value)


class BytesPanel(QWidget):
    byte_selected = Signal(int)
    range_changed = Signal(object)
    edited = Signal()

    def __init__(self) -> None:
        super().__init__()
        self.model = HexModel()
        self.model.byte_edited.connect(self.edited)
        self.editable = True
        self.table = QTableView()
        self.table.setModel(self.model)
        compact_table(self.table, 20)
        self.table.setSelectionMode(QAbstractItemView.SelectionMode.ExtendedSelection)
        self.table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectItems)
        self.table.selectionModel().currentChanged.connect(self.byte_changed)
        self.table.selectionModel().selectionChanged.connect(self.update_selection)
        self.table.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Fixed)
        self.table.setColumnWidth(0, 78)
        for column in range(1, 17):
            self.table.setColumnWidth(column, 27)
        self.table.setColumnWidth(17, 162)
        self.table.horizontalHeader().setStretchLastSection(True)
        self.table.setAccessibleName(self.tr("Packet bytes"))
        self.mode = QComboBox()
        self.mode.addItem(self.tr("Hexadecimal"), "hex")
        self.mode.addItem("ASCII", "ascii")
        self.mode.setToolTip(self.tr("Encoding used for byte cells and the selection editor"))
        self.table.setItemDelegate(HexByteDelegate(self.mode, self.table))
        self.table.setEditTriggers(
            QAbstractItemView.EditTrigger.DoubleClicked
            | QAbstractItemView.EditTrigger.EditKeyPressed
            | QAbstractItemView.EditTrigger.AnyKeyPressed
        )
        self.table.setToolTip(
            self.tr("Type in a byte cell or press F2 to edit. Enter commits and Esc cancels.")
        )
        self.edit = QPushButton(self.tr("Replace…"))
        self.edit.clicked.connect(self.edit_bytes)
        self.edit.setToolTip(self.tr("Replace the selected bytes"))
        self.search = QLineEdit()
        self.search.setPlaceholderText(self.tr("Find hex sequence"))
        self.search.setClearButtonEnabled(True)
        self.search.returnPressed.connect(self.find)
        find = QPushButton(self.tr("Find"))
        find.clicked.connect(self.find)
        self.selection = QLabel()
        self.selection.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        self.selection.setWordWrap(True)
        bar = QHBoxLayout()
        for widget in (self.mode, self.edit, self.search, find):
            bar.addWidget(widget)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(5, 5, 5, 5)
        layout.setSpacing(4)
        layout.addLayout(bar)
        layout.addWidget(self.table)
        layout.addWidget(self.selection)
        self.edit.setEnabled(False)

    def set_editable(self, enabled: bool) -> None:
        if self.editable != enabled:
            self.editable = enabled
            self.model.editable = enabled
            self.update_selection()

    def reset(self, working) -> None:
        self.model.reset(working)
        self.selection.clear()
        self.edit.setEnabled(False)
        self.range_changed.emit(None)

    def offset(self, index):
        if not index.isValid():
            return None
        row, column = index.row(), index.column()
        start = row * 16 + (column - 1 if 1 <= column <= 16 else 0)
        return start if start < len(self.model.working.data) else None

    def selected_span(self) -> Span | None:
        ranges = []
        size = len(self.model.working.data)
        for selection in self.table.selectionModel().selection():
            top, bottom = selection.top(), selection.bottom()
            left, right = selection.left(), selection.right()
            if left == 0 or right == 17 or (left == 1 and right == 16):
                ranges.append((top * 16, min((bottom + 1) * 16, size)))
            else:
                if bottom - top > 4096:
                    return None
                ranges.extend(
                    (row * 16 + left - 1, min(row * 16 + right, size))
                    for row in range(top, bottom + 1)
                )
        spans = sorted((start, end) for start, end in ranges if end > start)
        if not spans:
            return None
        start, end = spans[0]
        for next_start, next_end in spans[1:]:
            if next_start > end:
                return None
            end = max(end, next_end)
        return Span(start, end - start)

    def byte_changed(self, current, previous) -> None:
        offset = self.offset(current)
        if offset is not None:
            self.byte_selected.emit(offset)

    def show_span(self, span: Span) -> None:
        if not span.size:
            return
        if span.end > len(self.model.working.data):
            return
        selection = QItemSelection()
        first_row, first_column = divmod(span.start, 16)
        last_row, last_column = divmod(span.end - 1, 16)
        first = self.model.index(first_row, first_column + 1)
        if first_row == last_row:
            selection.select(first, self.model.index(last_row, last_column + 1))
        else:
            selection.select(first, self.model.index(first_row, 16))
            if last_row - first_row > 1:
                selection.select(
                    self.model.index(first_row + 1, 1), self.model.index(last_row - 1, 16)
                )
            selection.select(
                self.model.index(last_row, 1), self.model.index(last_row, last_column + 1)
            )
        self.table.selectionModel().select(
            selection, QItemSelectionModel.SelectionFlag.ClearAndSelect
        )
        index = self.model.index(span.start // 16, span.start % 16 + 1)
        self.table.scrollTo(index, QAbstractItemView.ScrollHint.EnsureVisible)

    def update_selection(self) -> None:
        span = self.selected_span()
        self.range_changed.emit(span)
        self.edit.setEnabled(self.editable and span is not None and span.size <= 65_536)
        if span is None:
            self.selection.clear()
            return
        value = self.model.working.data[span.start : min(span.end, span.start + 8)]
        binary = f" · {value[0]:08b}b" if len(value) == 1 else ""
        prefix = "…" if span.size > 8 else ""
        self.selection.setText(
            f"0x{span.start:X}–0x{span.end - 1:X} · {span.size} B · "
            f"BE{prefix} {int.from_bytes(value, 'big')} · LE{prefix} {int.from_bytes(value, 'little')}{binary}"
        )

    def find(self) -> None:
        try:
            needle = bytes.fromhex(self.search.text())
            if not needle:
                return
            data = self.model.working.data
            current = self.selected_span()
            start = current.start + 1 if current else 0
            found = data.find(needle, start)
            if found < 0:
                found = data.find(needle, 0)
            if found < 0:
                raise ValueError(self.tr("Sequence was not found."))
            self.byte_selected.emit(found)
            self.show_span(Span(found, len(needle)))
        except ValueError as error:
            QMessageBox.information(self, self.tr("Find bytes"), str(error))

    def edit_bytes(self) -> None:
        span = self.selected_span()
        if not self.editable or span is None or span.size > 65_536:
            return
        old = span.read(self.model.working.data)
        if self.mode.currentData() == "ascii":
            try:
                initial = old.decode("ascii")
            except UnicodeError:
                initial = ""
        else:
            initial = old.hex(" ")
        replacement, accepted = QInputDialog.getText(
            self, self.tr("Replace bytes"), self.tr("Replacement"), text=initial
        )
        if not accepted:
            return
        try:
            data = (
                replacement.encode("ascii")
                if self.mode.currentData() == "ascii"
                else bytes.fromhex(replacement)
            )
            self.model.working.replace(span, data)
            self.edited.emit()
        except ValueError as error:
            QMessageBox.warning(self, self.tr("Invalid replacement"), str(error))


class FieldEditor(QWidget):
    edited = Signal()

    def __init__(self) -> None:
        super().__init__()
        self.field: Field | None = None
        self.editable = True
        self.working = WorkingCopy(b"")
        self.name = QLabel(self.tr("Select a field with a physical byte range."))
        self.name.setWordWrap(True)
        self.name.setTextFormat(Qt.TextFormat.PlainText)
        self.original = QLabel()
        self.original.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        self.original.setWordWrap(True)
        self.original.setTextFormat(Qt.TextFormat.PlainText)
        self.value = QLineEdit()
        self.value.setAccessibleName(self.tr("Field value"))
        self.value.returnPressed.connect(self.apply)
        self.flag = QCheckBox(self.tr("Set flag"))
        self.number = QSpinBox()
        self.number.setAccessibleName(self.tr("Integer value"))
        self.enumeration = QComboBox()
        self.enumeration.setAccessibleName(self.tr("Enumerated value"))
        self.input = QStackedWidget()
        for widget in (self.value, self.flag, self.number, self.enumeration):
            self.input.addWidget(widget)
        self.apply_button = QPushButton(self.tr("Apply field edit"))
        self.apply_button.clicked.connect(self.apply)
        self.restore_button = QPushButton(self.tr("Restore field"))
        self.restore_button.clicked.connect(self.restore)
        self.note = QLabel()
        self.note.setWordWrap(True)
        self.note.setTextFormat(Qt.TextFormat.PlainText)
        bar = QHBoxLayout()
        bar.addWidget(self.apply_button)
        bar.addWidget(self.restore_button)
        layout = QVBoxLayout(self)
        for widget in (self.name, self.original, self.input, self.note):
            layout.addWidget(widget)
        layout.addLayout(bar)
        layout.addStretch()
        self.set_field(None, self.working)

    def set_editable(self, enabled: bool) -> None:
        if self.editable != enabled:
            self.editable = enabled
            self.set_field(self.field, self.working)

    def set_field(self, field, working) -> None:
        self.field, self.working = field, working
        enabled = (
            field is not None
            and field.span is not None
            and not field.children
            and 0 < field.span.size <= 4096
            and field.span.end <= len(working.data)
        )
        for widget in (self.input, self.apply_button, self.restore_button):
            widget.setEnabled(self.editable and enabled)
        self.note.clear()
        self.original.clear()
        self.value.clear()
        if not enabled:
            self.name.setText(self.tr("Select a field with an editable byte range."))
            return
        self.name.setText(
            f"{field.name} · {field.kind} · {field.span.size} B / {field.mask.bit_count() if field.mask else field.span.size * 8} bits"
        )
        self.input.setCurrentWidget(self.value)
        kind = "uint" if field.mask else field.kind

        def display(buffer):
            raw = field.span.read(buffer)
            try:
                return field_value(raw, kind, field.order, field.mask)
            except ValueError:
                return raw.hex(" ")

        original = display(working.original) if field.span.end <= len(working.original) else "—"
        current = display(working.data)
        self.original.setText(self.tr("Original: %1").replace("%1", original[:128]))
        if field.span.end > len(working.original):
            self.restore_button.setEnabled(False)
        self.value.setText(current)
        if kind == "uint":
            integer = int(current)
            maximum = (1 << (field.span.size * 8)) - 1
            if field.mask is not None:
                maximum = field.mask >> ((field.mask & -field.mask).bit_length() - 1)
            if field.choices:
                self.enumeration.clear()
                for key, label in field.choices:
                    if 0 <= key <= maximum:
                        self.enumeration.addItem(f"{key} — {label}", key)
                if self.enumeration.findData(integer) < 0:
                    self.enumeration.addItem(str(integer), integer)
                self.enumeration.setCurrentIndex(self.enumeration.findData(integer))
                self.input.setCurrentWidget(self.enumeration)
            elif maximum == 1:
                self.flag.setChecked(bool(integer))
                self.input.setCurrentWidget(self.flag)
            elif maximum <= 0x7FFFFFFF and not maximum & (maximum + 1):
                self.number.setRange(0, maximum)
                self.number.setValue(integer)
                self.input.setCurrentWidget(self.number)

    def apply(self) -> None:
        field = self.field
        if not self.editable or field is None or field.span is None:
            return
        try:
            old = field.span.read(self.working.data)
            widget = self.input.currentWidget()
            if widget is self.flag:
                value = str(int(self.flag.isChecked()))
            elif widget is self.number:
                self.number.interpretText()
                value = str(self.number.value())
            elif widget is self.enumeration:
                value = str(self.enumeration.currentData())
            else:
                value = self.value.text()
            data = encode_value(
                value,
                old,
                "uint" if field.mask else field.kind,
                field.order,
                field.mask,
            )
            self.working.replace(field.span, data, field.name)
            self.edited.emit()
        except ValueError as error:
            self.note.setText(str(error))

    def restore(self) -> None:
        if (
            self.editable
            and self.field
            and self.field.span
            and self.field.span.end <= len(self.working.original)
        ):
            self.working.restore(self.field.span, self.field.mask, self.field.order)
            self.edited.emit()
