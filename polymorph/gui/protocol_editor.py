"""Typed form for fields in declarative protocol definitions."""

import json
from collections.abc import Callable

from PySide6.QtCore import Qt
from PySide6.QtWidgets import QComboBox, QDialog, QDialogButtonBox, QFormLayout, QLabel, QLineEdit

from polymorph.core.templates import KINDS


class ProtocolFieldDialog(QDialog):
    def __init__(
        self,
        parent,
        spec: dict,
        dependencies: tuple[str, ...],
        apply_field: Callable[[dict], str | None],
        *,
        editing: bool,
    ) -> None:
        super().__init__(parent)
        self.setWindowTitle(
            self.tr("Edit protocol field") if editing else self.tr("Add protocol field")
        )
        self.spec = spec
        self.apply_field = apply_field
        form = QFormLayout(self)
        self.name = QLineEdit(spec.get("name", ""))
        self.name.setMaxLength(128)
        self.offset = QLineEdit(str(spec.get("offset", 0)))
        self.size = QLineEdit(str(spec.get("size", 1)))
        for expression in (self.offset, self.size):
            expression.setMaxLength(512)
        mask = spec.get("mask")
        self.mask = QLineEdit("" if mask is None else str(mask))
        self.mask.setPlaceholderText("0xFF")
        self.order = QComboBox()
        self.order.addItem(self.tr("Big-endian"), "big")
        self.order.addItem(self.tr("Little-endian"), "little")
        self.order.setCurrentIndex(self.order.findData(spec.get("endian", "big")))
        self.kind = QComboBox()
        self.kind.addItems(list(KINDS))
        self.kind.setCurrentText(spec.get("type", "bytes"))
        self.enumeration = QLineEdit(
            json.dumps(spec["enum"], ensure_ascii=False) if spec.get("enum") else ""
        )
        self.enumeration.setPlaceholderText('{"0": "idle", "1": "running"}')
        for label, widget in (
            (self.tr("Identifier"), self.name),
            (self.tr("Offset or expression"), self.offset),
            (self.tr("Size or expression"), self.size),
            (self.tr("Type"), self.kind),
            (self.tr("Endianness"), self.order),
            (self.tr("Mask"), self.mask),
            (self.tr("Enumeration (JSON object)"), self.enumeration),
        ):
            form.addRow(label, widget)
        available = QLabel(", ".join(dependencies) or self.tr("None"))
        available.setTextFormat(Qt.TextFormat.PlainText)
        available.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        available.setWordWrap(True)
        form.addRow(self.tr("Earlier integer fields"), available)
        self.feedback = QLabel()
        self.feedback.setWordWrap(True)
        self.feedback.setTextFormat(Qt.TextFormat.PlainText)
        self.feedback.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        form.addRow(self.feedback)
        buttons = QDialogButtonBox(
            QDialogButtonBox.StandardButton.Ok | QDialogButtonBox.StandardButton.Cancel
        )
        buttons.accepted.connect(self.accept)
        buttons.rejected.connect(self.reject)
        form.addRow(buttons)
        self.kind.currentTextChanged.connect(self.update_controls)
        self.update_controls()
        self.resize(550, self.sizeHint().height())

    def update_controls(self) -> None:
        numeric = self.kind.currentText() == "uint"
        self.order.setEnabled(numeric)
        self.mask.setEnabled(numeric)
        self.enumeration.setEnabled(numeric)

    def accept(self) -> None:
        spec = dict(self.spec)
        spec.update(
            name=self.name.text().strip(),
            type=self.kind.currentText(),
            endian=self.order.currentData(),
        )
        for key, widget in (("offset", self.offset), ("size", self.size)):
            text = widget.text().strip()
            if key not in spec or text != str(spec[key]):
                spec[key] = int(text) if text.isascii() and text.isdecimal() else text
        for key in ("mask", "enum"):
            spec.pop(key, None)
        if spec["type"] == "uint":
            if mask := self.mask.text().strip():
                spec["mask"] = mask
            if enumeration := self.enumeration.text().strip():
                try:
                    spec["enum"] = json.loads(enumeration)
                except (ValueError, RecursionError) as error:
                    self.feedback.setText(str(error))
                    return
        error = self.apply_field(spec)
        if error is not None:
            self.feedback.setText(error)
            return
        super().accept()
