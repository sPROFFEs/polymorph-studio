"""Dockable editors and analysis panels."""

import json
import keyword
import re
from pathlib import Path

from PySide6.QtCore import QRect, QSize, Qt, Signal
from PySide6.QtGui import (
    QColor,
    QFontDatabase,
    QKeySequence,
    QPainter,
    QShortcut,
    QSyntaxHighlighter,
    QTextCharFormat,
    QTextCursor,
)
from PySide6.QtWidgets import (
    QCheckBox,
    QComboBox,
    QDialog,
    QDialogButtonBox,
    QFileDialog,
    QFormLayout,
    QHBoxLayout,
    QInputDialog,
    QLabel,
    QLineEdit,
    QMenu,
    QMessageBox,
    QPlainTextEdit,
    QPushButton,
    QSpinBox,
    QSplitter,
    QToolButton,
    QTreeWidget,
    QTreeWidgetItem,
    QVBoxLayout,
    QWidget,
)

from polymorph.core.functions import validate_source
from polymorph.core.rules import compile_rules
from polymorph.core.templates import ProtocolTemplate, import_classic, update_field_references
from polymorph.gui.protocol_editor import ProtocolFieldDialog
from polymorph.gui.rule_editor import ConditionDialog

ROLE = Qt.ItemDataRole.UserRole
MAX_TEXT = 1024 * 1024


def mono(widget):
    widget.setFont(QFontDatabase.systemFont(QFontDatabase.SystemFont.FixedFont))


def load_text(path: str, limit: int = MAX_TEXT) -> str:
    with Path(path).open(encoding="utf-8-sig") as file:
        source = file.read(limit + 1)
    if len(source) > limit:
        raise ValueError(f"{path}: text exceeds the import limit")
    return source


class TextViews(QWidget):
    def __init__(self) -> None:
        super().__init__()
        self.options = QComboBox()
        self.options.setAccessibleName(self.tr("Representation"))
        self.content = QPlainTextEdit()
        self.content.setReadOnly(True)
        self.content.setLineWrapMode(QPlainTextEdit.LineWrapMode.NoWrap)
        mono(self.content)
        self.views = {}
        self.options.currentTextChanged.connect(
            lambda text: self.content.setPlainText(self.views.get(text, ""))
        )
        layout = QVBoxLayout(self)
        layout.setContentsMargins(5, 5, 5, 5)
        layout.addWidget(self.options)
        layout.addWidget(self.content)

    def set_views(self, values) -> None:
        current = self.options.currentText()
        self.views = values
        self.options.clear()
        self.options.addItems(list(values))
        self.options.setCurrentText(current)
        self.content.setPlainText(values.get(self.options.currentText(), ""))


class DefinitionPanel(QWidget):
    run_requested = Signal(str)
    changed = Signal()

    def __init__(self, mode: str) -> None:
        super().__init__()
        self.mode = mode
        self.tree = QTreeWidget()
        self.tree.setHeaderLabels([self.tr("Name"), self.tr("Definition")])
        self.tree.setColumnWidth(0, 170)
        self.tree.setAlternatingRowColors(True)
        self.source = QPlainTextEdit()
        mono(self.source)
        self.source.setAccessibleName(self.tr("Declarative JSON source"))
        self.source.setLineWrapMode(QPlainTextEdit.LineWrapMode.NoWrap)
        self.result = QLabel()
        self.result.setWordWrap(True)
        self.result.setTextFormat(Qt.TextFormat.PlainText)
        self.result.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        self.validator = ProtocolTemplate.from_json if mode == "protocol" else compile_rules
        self.initial = (
            dict(version=1, name="Custom protocol", layers=[])
            if mode == "protocol"
            else dict(version=1, rules=[])
        )
        layout = QVBoxLayout(self)
        layout.setContentsMargins(5, 5, 5, 5)
        actions = QHBoxLayout()
        if mode == "protocol":
            self.button(actions, self.tr("Layer…"), self.add_layer)
            self.button(actions, self.tr("Field…"), self.add_field)
            self.protocol_controls(actions)
        else:
            self.button(actions, self.tr("Rule…"), self.add_rule)
            self.button(actions, self.tr("Group"), self.add_group)
            self.button(actions, self.tr("Condition…"), self.add_condition)
            layout_menu = QToolButton()
            layout_menu.setText(self.tr("Rule actions"))
            layout_menu.setToolTip(self.tr("Edit, duplicate or toggle the selected rule"))
            layout_menu.setPopupMode(QToolButton.ToolButtonPopupMode.InstantPopup)
            menu = QMenu(layout_menu)
            menu.addAction(self.tr("Edit selected item…"), self.edit_rule_item)
            menu.addAction(self.tr("Duplicate"), self.duplicate)
            menu.addAction(self.tr("Enable / disable"), self.toggle)
            layout_menu.setMenu(menu)
            actions.addWidget(layout_menu)
            self.tree.itemDoubleClicked.connect(lambda _item, _column: self.edit_rule_item())
        self.button(actions, self.tr("Remove"), self.remove)
        layout.addLayout(actions)
        splitter = QSplitter(Qt.Orientation.Vertical)
        splitter.addWidget(self.tree)
        splitter.addWidget(self.source)
        splitter.setSizes([150, 140])
        layout.addWidget(splitter)
        actions = QHBoxLayout()
        self.button(actions, self.tr("Import…"), self.import_text)
        self.button(actions, self.tr("Export…"), self.export_text)
        self.button(actions, self.tr("Validate"), self.refresh)
        label = self.tr("Test samples") if mode == "protocol" else self.tr("Simulate capture")
        self.run_button = self.button(
            actions, label, lambda: self.run_requested.emit(self.source.toPlainText())
        )
        layout.addLayout(actions)
        layout.addWidget(self.result)
        self.source.setPlainText(json.dumps(self.initial, indent=2))
        self.refresh()
        self.source.textChanged.connect(self.changed)

    def button(self, layout, label, slot) -> QPushButton:
        button = QPushButton(label)
        button.setToolTip(label)
        button.clicked.connect(slot)
        layout.addWidget(button)
        return button

    def set_document(self, document, path=None) -> None:
        self.source.setPlainText(json.dumps(document, indent=2, ensure_ascii=False))
        self.refresh(path)

    def document(self):
        source = self.source.toPlainText()
        self.validator(source)
        return json.loads(source)

    def node(self, parent, path, title, detail):
        item = QTreeWidgetItem([title, detail])
        item.setData(0, ROLE, path)
        parent.addChild(item)
        return item

    def refresh(self, path=None):
        if not isinstance(path, list):
            path = self.selected_path()
        try:
            document = self.document()
        except (ValueError, RecursionError) as error:
            self.result.setText(str(error))
            return
        self.tree.clear()
        root = self.tree.invisibleRootItem()
        if self.mode == "protocol":
            for i, layer in enumerate(document["layers"]):
                path = ["layers", i]
                item = self.node(root, path, layer["name"], self.tr("Layer"))
                for j, field in enumerate(layer["fields"]):
                    self.node(
                        item,
                        [*path, "fields", j],
                        field["name"],
                        f"{field.get('type', 'bytes')} · @{field['offset']} · {field['size']} B",
                    )
        else:
            for i, rule in enumerate(document["rules"]):
                path = ["rules", i]
                status = self.tr("Enabled") if rule.get("enabled", True) else self.tr("Disabled")
                item = self.node(root, path, rule["name"], f"{status} · {rule.get('priority', 0)}")
                self.add_condition_nodes(item, [*path, "match"], rule["match"])
        self.tree.expandAll()
        self.set_selected_path(path)
        self.result.setText(self.tr("Definition is valid."))
        if self.mode == "protocol":
            self.refresh_protocol_controls()

    def add_condition_nodes(self, item, path, condition):
        key = next((key for key in ("all", "any") if key in condition), None)
        if key:
            group = self.node(
                item, path, "AND" if key == "all" else "OR", self.tr("Condition group")
            )
            for i, child in enumerate(condition[key]):
                self.add_condition_nodes(group, [*path, key, i], child)
        else:
            self.node(
                item, path, condition["field"], f"{condition['op']} {condition.get('value', '')}"
            )

    def selected_path(self):
        item = self.tree.currentItem()
        return item.data(0, ROLE) if item else []

    def at(self, document, path):
        for part in path:
            document = document[part]
        return document

    def set_selected_path(self, path) -> None:
        for index in range(self.tree.topLevelItemCount()):
            if self.select_tree_path(self.tree.topLevelItem(index), path):
                break

    def select_tree_path(self, item, path) -> bool:
        if item.data(0, ROLE) == path:
            self.tree.setCurrentItem(item)
            return True
        return any(
            self.select_tree_path(item.child(index), path) for index in range(item.childCount())
        )

    def protocol_controls(self, layout):
        button = QToolButton()
        button.setText(self.tr("Layout"))
        button.setToolTip(self.tr("Edit or reorder items in the protocol layout"))
        button.setPopupMode(QToolButton.ToolButtonPopupMode.InstantPopup)
        menu = QMenu(button)
        menu.addAction(self.tr("Rename protocol…"), self.rename_protocol)
        self.edit_protocol_action = menu.addAction(
            self.tr("Edit selected item…"), self.edit_protocol_item
        )
        self.copy_protocol_action = menu.addAction(
            self.tr("Duplicate field…"), self.duplicate_field
        )
        self.move_up_action = menu.addAction(
            self.tr("Move up"), lambda: self.move_protocol_item(-1)
        )
        self.move_down_action = menu.addAction(
            self.tr("Move down"), lambda: self.move_protocol_item(1)
        )
        button.setMenu(menu)
        layout.addWidget(button)
        self.tree.itemDoubleClicked.connect(lambda _item, _column: self.edit_protocol_item())
        self.tree.itemSelectionChanged.connect(self.refresh_protocol_controls)

    def refresh_protocol_controls(self):
        path = self.selected_path()
        item = self.tree.currentItem()
        self.edit_protocol_action.setEnabled(bool(path))
        self.copy_protocol_action.setEnabled(len(path) == 4)
        self.move_up_action.setEnabled(bool(path) and path[-1] > 0)
        if path:
            parent = item.parent() or self.tree.invisibleRootItem()
            self.move_down_action.setEnabled(path[-1] + 1 < parent.childCount())
        else:
            self.move_down_action.setEnabled(False)

    def rename_protocol(self):
        try:
            old = self.document()["name"]
        except ValueError as error:
            self.result.setText(str(error))
            return
        name, ok = QInputDialog.getText(
            self, self.tr("Rename protocol"), self.tr("Protocol name"), text=old
        )
        if ok:
            self.mutate(lambda document: document.update(name=name.strip()))

    def add_layer(self):
        name, ok = QInputDialog.getText(self, self.tr("Add layer"), self.tr("Layer name"))
        if ok and name.strip():
            self.mutate(
                lambda document: document["layers"].append({"name": name.strip(), "fields": []})
            )

    def add_field(self):
        path = self.selected_path()
        if len(path) < 2:
            self.result.setText(self.tr("Select a layer in the definition."))
            return
        self.open_field_editor(path[:2])

    def edit_protocol_item(self):
        path = self.selected_path()
        if len(path) == 4:
            self.open_field_editor(path)
        elif len(path) == 2:
            try:
                old = self.at(self.document(), path)["name"]
            except ValueError as error:
                self.result.setText(str(error))
                return
            name, ok = QInputDialog.getText(
                self, self.tr("Rename layer"), self.tr("Layer name"), text=old
            )
            if ok:
                self.mutate(lambda document: self.at(document, path).update(name=name.strip()))

    def duplicate_field(self):
        path = self.selected_path()
        if len(path) == 4:
            self.open_field_editor(path, duplicate=True)

    def open_field_editor(self, path, *, duplicate=False):
        try:
            document = self.document()
        except ValueError as error:
            self.result.setText(str(error))
            return
        editing = len(path) == 4 and not duplicate
        layer = self.at(document, path[:2])
        field_position = path[-1] if editing else len(layer["fields"])
        spec = self.at(document, path).copy() if len(path) == 4 else {}
        if duplicate:
            used = {field["name"] for group in document["layers"] for field in group["fields"]}
            stem = spec["name"][:112]
            name = stem + "_copy"
            counter = 2
            while name in used:
                name = f"{stem}_copy{counter}"
                counter += 1
            spec["name"] = name
        earlier = [
            field for group in document["layers"][: path[1]] for field in group["fields"]
        ] + layer["fields"][:field_position]
        dependencies = tuple(field["name"] for field in earlier if field.get("type") == "uint")
        destination = [*path[:2], "fields", field_position]

        def apply_field(updated):
            def update(current):
                items = self.at(current, destination[:-1])
                if editing:
                    previous = items[field_position]["name"]
                    items[field_position] = updated
                    update_field_references(current, previous, updated["name"])
                else:
                    items.insert(field_position, updated)

            return self.mutate(update, destination)

        dialog = ProtocolFieldDialog(self, spec, dependencies, apply_field, editing=editing)
        if dialog.exec() == QDialog.DialogCode.Accepted:
            self.set_selected_path(destination)

    def move_protocol_item(self, direction):
        path = self.selected_path()
        if not path:
            return
        target = path[-1] + direction

        def move(document):
            entries = self.at(document, path[:-1])
            if not 0 <= target < len(entries):
                raise ValueError(self.tr("The selected item is already at the edge of its list."))
            entries.insert(target, entries.pop(path[-1]))

        self.mutate(move, [*path[:-1], target])

    def rule_form(self, existing=None):
        dialog = QDialog(self)
        dialog.setWindowTitle(self.tr("Add rule") if existing is None else self.tr("Edit rule"))
        seed = existing or {}
        form = QFormLayout(dialog)
        name = QLineEdit(seed.get("name", ""))
        name.setMaxLength(128)
        priority = QSpinBox()
        priority.setRange(-(1 << 31), (1 << 31) - 1)
        priority.setValue(seed.get("priority", 0))
        enabled = QCheckBox()
        enabled.setChecked(seed.get("enabled", True))
        form.addRow(self.tr("Name"), name)
        form.addRow(self.tr("Priority"), priority)
        form.addRow(self.tr("Enabled"), enabled)
        self.dialog_buttons(dialog, form)
        if dialog.exec() == QDialog.DialogCode.Accepted:
            if not name.text().strip():
                self.result.setText(self.tr("Enter a rule name."))
                return None
            return dict(
                name=name.text().strip(), priority=priority.value(), enabled=enabled.isChecked()
            )
        return None

    def add_rule(self):
        attributes = self.rule_form()
        if attributes is None:
            return
        condition = self.condition_form()
        if condition is not None:
            rule = dict(attributes, match={"all": [condition]})
            self.mutate(lambda document: document["rules"].append(rule))

    def edit_rule_item(self):
        path = self.selected_path()
        if not path:
            return
        try:
            item = self.at(self.document(), path)
        except (ValueError, KeyError, TypeError) as error:
            self.result.setText(str(error))
            return
        if len(path) == 2:
            attributes = self.rule_form(item)
            if attributes is not None:
                self.mutate(lambda document: self.at(document, path).update(attributes))
            return
        group = next((key for key in ("all", "any") if key in item), None)
        if group is not None:
            new_group = self.choose_group(group)
            if new_group is not None and new_group != group:
                self.replace_condition(path, {new_group: item[group]})
            return
        condition = self.condition_form(item)
        if condition is not None:
            self.replace_condition(path, condition)

    def replace_condition(self, path, condition):
        def replace(document):
            self.at(document, path[:-1])[path[-1]] = condition

        self.mutate(replace, path)

    def dialog_buttons(self, dialog, form):
        buttons = QDialogButtonBox(
            QDialogButtonBox.StandardButton.Ok | QDialogButtonBox.StandardButton.Cancel
        )
        buttons.accepted.connect(dialog.accept)
        buttons.rejected.connect(dialog.reject)
        form.addRow(buttons)

    def condition_target(self):
        path = self.selected_path()
        return path + ["match"] if len(path) == 2 else path

    def append_condition(self, condition):
        path = self.condition_target()
        if not path:
            self.result.setText(self.tr("Select a rule or condition group."))
            return

        def add(document):
            target = self.at(document, path)
            key = next((key for key in ("all", "any") if key in target), None)
            if key:
                target[key].append(condition)
            else:
                parent = self.at(document, path[:-1])
                parent[path[-1]] = condition

        self.mutate(add)

    def choose_group(self, current="all"):
        choices = [self.tr("All conditions (AND)"), self.tr("Any condition (OR)")]
        value, ok = QInputDialog.getItem(
            self,
            self.tr("Condition group"),
            self.tr("Match"),
            choices,
            int(current == "any"),
            False,
        )
        return ("all", "any")[choices.index(value)] if ok else None

    def add_group(self):
        if not self.selected_path():
            self.result.setText(self.tr("Select a rule or condition group."))
            return
        group = self.choose_group()
        if group is None:
            return
        condition = self.condition_form()
        if condition is not None:
            self.append_condition({group: [condition]})

    def condition_form(self, existing=None):
        dialog = ConditionDialog(self, existing)
        return dialog.condition if dialog.exec() == QDialog.DialogCode.Accepted else None

    def add_condition(self):
        if not self.selected_path():
            self.result.setText(self.tr("Select a rule or condition group."))
            return
        condition = self.condition_form()
        if condition is not None:
            self.append_condition(condition)

    def duplicate(self):
        path = self.selected_path()
        if path:

            def copy(document):
                rule = dict(self.at(document, path[:2]))
                names = {entry["name"] for entry in document["rules"]}
                name = rule["name"] + " copy"
                while name in names:
                    name += " copy"
                rule["name"] = name
                document["rules"].append(rule)

            self.mutate(copy)

    def toggle(self):
        path = self.selected_path()
        if path:

            def toggle_rule(document):
                rule = self.at(document, path[:2])
                rule["enabled"] = not rule.get("enabled", True)

            self.mutate(toggle_rule)

    def remove(self):
        path = self.selected_path()
        if path:
            self.mutate(lambda document: self.at(document, path[:-1]).__delitem__(path[-1]))

    def mutate(self, operation, path=None):
        try:
            document = self.document()
            operation(document)
            self.validator(json.dumps(document, ensure_ascii=False))
            self.set_document(document, path)
        except (ValueError, KeyError, TypeError) as error:
            self.result.setText(str(error))
            return str(error)
        return None

    def import_text(self):
        path, _ = QFileDialog.getOpenFileName(
            self, self.tr("Import definition"), filter="JSON (*.json)"
        )
        if path:
            try:
                text = load_text(path)
                parsed = json.loads(text)
                classic = self.mode == "protocol" and isinstance(parsed, dict) and "Name" in parsed
                if classic:
                    text = import_classic(text)
                self.validator(text)
                self.source.setPlainText(text)
                self.refresh()
                if classic:
                    self.result.setText(
                        self.tr("Classic layout imported. Python function records were skipped.")
                    )
            except (OSError, ValueError, RecursionError) as error:
                self.result.setText(str(error))

    def export_text(self):
        path, _ = QFileDialog.getSaveFileName(
            self, self.tr("Export definition"), filter="JSON (*.json)"
        )
        if path:
            try:
                self.document()
                Path(path).write_text(self.source.toPlainText(), encoding="utf-8")
            except (OSError, ValueError) as error:
                self.result.setText(str(error))


class PythonHighlighter(QSyntaxHighlighter):
    def __init__(self, document):
        super().__init__(document)
        self.rules = []
        for pattern, color in (
            (r"\b(" + "|".join(keyword.kwlist) + r")\b", "#9d63a4"),
            (r"\b\d+\b", "#777da9"),
            (r"""'(?:\\.|[^'\\])*'|"(?:\\.|[^"\\])*" """.strip(), "#52876b"),
            (r"#[^\n]*", "#7d8590"),
        ):
            style = QTextCharFormat()
            style.setForeground(QColor(color))
            self.rules.append((re.compile(pattern), style))

    def highlightBlock(self, text):
        for pattern, style in self.rules:
            for match in pattern.finditer(text):
                self.setFormat(match.start(), len(match.group()), style)


class LineNumbers(QWidget):
    def __init__(self, editor):
        super().__init__(editor)
        self.editor = editor

    def sizeHint(self):
        return QSize(self.editor.gutter_width(), 0)

    def paintEvent(self, event):
        editor = self.editor
        painter = QPainter(self)
        painter.fillRect(event.rect(), editor.palette().alternateBase())
        painter.setPen(editor.palette().text().color())
        block = editor.firstVisibleBlock()
        while block.isValid():
            rect = editor.blockBoundingGeometry(block).translated(editor.contentOffset())
            if rect.top() > event.rect().bottom():
                break
            if block.isVisible() and rect.bottom() >= event.rect().top():
                painter.drawText(
                    0,
                    int(rect.top()),
                    self.width() - 6,
                    editor.fontMetrics().height(),
                    Qt.AlignmentFlag.AlignRight,
                    str(block.blockNumber() + 1),
                )
            block = block.next()


class SourceEditor(QPlainTextEdit):
    def __init__(self):
        super().__init__()
        mono(self)
        self.setLineWrapMode(QPlainTextEdit.LineWrapMode.NoWrap)
        self.numbers = LineNumbers(self)
        self.blockCountChanged.connect(lambda count: self.update_margins())
        self.updateRequest.connect(self.update_numbers)
        self.update_margins()
        self.highlighter = PythonHighlighter(self.document())
        complete = QShortcut(QKeySequence("Ctrl+Space"), self)
        complete.activated.connect(self.complete)

    def gutter_width(self):
        return 12 + self.fontMetrics().horizontalAdvance("9") * max(2, len(str(self.blockCount())))

    def update_margins(self):
        self.setViewportMargins(self.gutter_width(), 0, 0, 0)
        self.numbers.setGeometry(
            QRect(
                self.contentsRect().topLeft(),
                QSize(self.gutter_width(), self.contentsRect().height()),
            )
        )

    def resizeEvent(self, event):
        super().resizeEvent(event)
        self.update_margins()

    def update_numbers(self, rect, dy):
        if dy:
            self.numbers.scroll(0, dy)
        self.numbers.update()

    def keyPressEvent(self, event):
        if event.key() in (Qt.Key.Key_Return, Qt.Key.Key_Enter):
            line = self.textCursor().block().text()
            indentation = line[: len(line) - len(line.lstrip())]
            extra = "    " if line.rstrip().endswith(":") else ""
            self.insertPlainText("\n" + indentation + extra)
        elif event.key() == Qt.Key.Key_Tab and not event.modifiers():
            self.insertPlainText("    ")
        else:
            super().keyPressEvent(event)

    def complete(self):
        cursor = self.textCursor()
        cursor.select(QTextCursor.SelectionType.WordUnderCursor)
        prefix = cursor.selectedText()
        options = sorted(
            word
            for word in (*keyword.kwlist, "analyze", "packet", "bytes", "hex", "len", "print")
            if word.startswith(prefix) and word != prefix
        )
        if options:
            value, ok = QInputDialog.getItem(
                self, self.tr("Complete"), self.tr("Completion"), options, 0, False
            )
            if ok:
                cursor.insertText(value)


class PythonPanel(QWidget):
    requested = Signal(str)
    changed = Signal()

    def __init__(self):
        super().__init__()
        self.functions = {}
        self.names = QComboBox()
        self.source = SourceEditor()
        self.source.setAccessibleName(self.tr("Python source"))
        self.console = QPlainTextEdit()
        mono(self.console)
        self.console.setReadOnly(True)
        self.console.setAccessibleName(self.tr("Python output"))
        self.console.document().setMaximumBlockCount(4000)
        self.last_name = ""
        self.names.currentTextChanged.connect(self.select)
        self.source.textChanged.connect(self.source_changed)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(5, 5, 5, 5)
        bar = QHBoxLayout()
        bar.addWidget(self.names, 1)
        for label, slot in (
            (self.tr("New…"), self.new),
            (self.tr("Import…"), self.import_source),
            (self.tr("Export…"), self.export_source),
            (self.tr("Validate"), self.validate),
            (self.tr("Run sample…"), self.run),
            (self.tr("Find / replace…"), self.find_replace),
        ):
            button = QPushButton(label)
            button.setToolTip(label)
            button.clicked.connect(slot)
            bar.addWidget(button)
        manage = QPushButton(self.tr("Manage sources"))
        menu = QMenu(manage)
        menu.addAction(self.tr("Move earlier"), lambda: self.reorder(-1))
        menu.addAction(self.tr("Move later"), lambda: self.reorder(1))
        menu.addAction(self.tr("Remove source…"), self.remove_source)
        manage.setMenu(menu)
        bar.addWidget(manage)
        layout.addLayout(bar)
        split = QSplitter(Qt.Orientation.Vertical)
        split.addWidget(self.source)
        split.addWidget(self.console)
        split.setSizes([210, 100])
        layout.addWidget(split)
        self.set_sources({})
        self.console.setPlainText(
            self.tr(
                "API: analyze(packet) receives immutable bytes. Return a result or use print()."
            )
        )

    def set_sources(self, sources):
        self.names.blockSignals(True)
        self.names.clear()
        self.functions = sources.copy()
        self.last_name = ""
        self.names.addItems(list(self.functions))
        self.names.blockSignals(False)
        self.select(self.names.currentText())

    def select(self, name):
        self.last_name = name
        self.source.blockSignals(True)
        self.source.setPlainText(self.functions.get(name, ""))
        self.source.setEnabled(bool(name))
        self.source.blockSignals(False)

    def source_changed(self):
        if self.last_name:
            self.functions[self.last_name] = self.source.toPlainText()
            self.changed.emit()

    def store(self, name, source):
        if not name.isidentifier():
            self.console.setPlainText(self.tr("The source name must be a Python identifier."))
            return
        if name in self.functions:
            self.console.setPlainText(self.tr("That source name is already in use."))
            return
        self.functions[name] = source
        self.names.addItem(name)
        self.names.setCurrentText(name)
        self.changed.emit()

    def reorder(self, direction):
        keys = list(self.functions)
        index = self.names.currentIndex()
        target = index + direction
        if not 0 <= index < len(keys) or not 0 <= target < len(keys):
            return
        keys[index], keys[target] = keys[target], keys[index]
        self.set_sources({key: self.functions[key] for key in keys})
        self.names.setCurrentIndex(target)
        self.changed.emit()

    def remove_source(self):
        name = self.last_name
        if (
            not name
            or QMessageBox.question(
                self, self.tr("Remove source"), self.tr("Remove the selected Python source?")
            )
            != QMessageBox.StandardButton.Yes
        ):
            return
        del self.functions[name]
        self.set_sources(self.functions)
        self.changed.emit()

    def new(self):
        name, ok = QInputDialog.getText(self, self.tr("New Python source"), self.tr("Name"))
        if ok:
            self.store(name, "def analyze(packet: bytes):\n    return len(packet)\n")

    def import_source(self):
        path, _ = QFileDialog.getOpenFileName(
            self, self.tr("Import Python"), filter="Python (*.py)"
        )
        if path:
            try:
                self.store(Path(path).stem, load_text(path, 256000))
            except (OSError, ValueError) as error:
                self.console.setPlainText(str(error))

    def export_source(self):
        if not self.last_name:
            return
        path, _ = QFileDialog.getSaveFileName(
            self, self.tr("Export Python"), self.last_name + ".py", "Python (*.py)"
        )
        if path:
            try:
                Path(path).write_text(self.source.toPlainText(), encoding="utf-8")
            except OSError as error:
                self.console.setPlainText(str(error))

    def validate(self):
        try:
            validate_source(self.source.toPlainText())
            self.console.setPlainText(self.tr("Source syntax and entry point are valid."))
        except (ValueError, SyntaxError) as error:
            self.console.setPlainText(str(error))

    def run(self):
        self.requested.emit(self.source.toPlainText())

    def find_replace(self):
        needle, ok = QInputDialog.getText(self, self.tr("Find / replace"), self.tr("Find text"))
        if not ok or not needle:
            return
        replacement, replace = QInputDialog.getText(
            self, self.tr("Replace all"), self.tr("Replacement (Cancel to find next)")
        )
        if replace:
            cursor = self.source.textCursor()
            cursor.beginEditBlock()
            cursor.select(QTextCursor.SelectionType.Document)
            cursor.insertText(self.source.toPlainText().replace(needle, replacement))
            cursor.endEditBlock()
        else:
            if not self.source.find(needle):
                self.source.moveCursor(QTextCursor.MoveOperation.Start)
                self.source.find(needle)
