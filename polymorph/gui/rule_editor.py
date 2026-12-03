"""Type-aware editor for an offline rule predicate."""

from PySide6.QtCore import Qt
from PySide6.QtWidgets import QComboBox, QDialog, QDialogButtonBox, QFormLayout, QLabel, QLineEdit

FIELDS = (
    "ip",
    "ip.src",
    "ip.dst",
    "ipv6",
    "ipv6.src",
    "ipv6.dst",
    "tcp",
    "tcp.srcport",
    "tcp.dstport",
    "udp",
    "udp.srcport",
    "udp.dstport",
    "data",
)

INTEGER_FIELDS = {"tcp.srcport", "tcp.dstport", "udp.srcport", "udp.dstport"}

OPERATORS = {
    "text": ("exists", "eq", "ne", "contains"),
    "integer": ("exists", "eq", "ne", "gt", "ge", "lt", "le"),
}


class ConditionDialog(QDialog):
    def __init__(self, parent, condition: dict | None = None) -> None:
        super().__init__(parent)
        self.setWindowTitle(
            self.tr("Edit condition") if condition is not None else self.tr("Add condition")
        )
        self.condition = None
        seed = condition or {}
        form = QFormLayout(self)
        self.field = QComboBox()
        self.field.setEditable(True)
        self.field.addItems(FIELDS)
        self.field.setEditText(seed.get("field", FIELDS[0]))
        self.kind = QComboBox()
        self.kind.addItem(self.tr("Text"), "text")
        self.kind.addItem(self.tr("Integer"), "integer")
        self.kind.setCurrentIndex(int(type(seed.get("value")) is int))
        self.operation = QComboBox()
        self.value = QLineEdit(str(seed.get("value", "")))
        for label, widget in (
            (self.tr("Field"), self.field),
            (self.tr("Value type"), self.kind),
            (self.tr("Operator"), self.operation),
            (self.tr("Value"), self.value),
        ):
            form.addRow(label, widget)
        self.feedback = QLabel()
        self.feedback.setWordWrap(True)
        self.feedback.setTextFormat(Qt.TextFormat.PlainText)
        form.addRow(self.feedback)
        buttons = QDialogButtonBox(
            QDialogButtonBox.StandardButton.Ok | QDialogButtonBox.StandardButton.Cancel
        )
        buttons.accepted.connect(self.accept)
        buttons.rejected.connect(self.reject)
        form.addRow(buttons)
        self.kind.currentIndexChanged.connect(self.update_operators)
        self.field.editTextChanged.connect(self.suggest_type)
        self.operation.currentTextChanged.connect(
            lambda text: self.value.setEnabled(text != "exists")
        )
        self.update_operators()
        self.operation.setCurrentText(seed.get("op", "exists"))

    def suggest_type(self, field: str) -> None:
        if field in FIELDS:
            self.kind.setCurrentIndex(int(field in INTEGER_FIELDS))

    def update_operators(self) -> None:
        old = self.operation.currentText()
        self.operation.clear()
        self.operation.addItems(OPERATORS[self.kind.currentData()])
        if old in OPERATORS[self.kind.currentData()]:
            self.operation.setCurrentText(old)

    def accept(self) -> None:
        field = self.field.currentText().strip()
        if not field or len(field) > 256:
            self.feedback.setText(self.tr("Enter a field identifier of at most 256 characters."))
            return
        operation = self.operation.currentText()
        condition: dict[str, str | int] = {"field": field, "op": operation}
        if operation != "exists":
            value = self.value.text()
            if self.kind.currentData() == "integer":
                try:
                    value = value.strip()
                    condition["value"] = int(
                        value,
                        10
                        if value.lstrip("+-").isascii() and value.lstrip("+-").isdecimal()
                        else 0,
                    )
                except ValueError:
                    self.feedback.setText(self.tr("Enter a valid integer."))
                    return
            else:
                condition["value"] = value
        self.condition = condition
        super().accept()
