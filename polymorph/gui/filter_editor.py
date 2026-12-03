"""Complete the Wireshark field under the cursor inside a display expression."""

import re

from PySide6.QtCore import Qt
from PySide6.QtWidgets import QCompleter, QLineEdit

TOKEN = re.compile(r"[A-Za-z_][A-Za-z0-9_.-]*")


def completion_parts(text: str, position: int) -> tuple[str, str, str]:
    position = min(max(position, 0), len(text))
    quoted = False
    escaped = False
    for char in text[:position]:
        if escaped:
            escaped = False
        elif quoted and char == "\\":
            escaped = True
        elif char == '"':
            quoted = not quoted
    if not quoted:
        for match in TOKEN.finditer(text):
            start, end = match.span()
            if start < position <= end:
                return text[:start], text[start:position], text[end:]
            if start >= position:
                break
    return text[:position], "", text[position:]


class DisplayFilterCompleter(QCompleter):
    def __init__(self, names: tuple[str, ...], edit: QLineEdit) -> None:
        super().__init__(names, edit)
        self.edit = edit
        self.setCaseSensitivity(Qt.CaseSensitivity.CaseInsensitive)
        self.setModelSorting(QCompleter.ModelSorting.CaseInsensitivelySortedModel)
        self.setMaxVisibleItems(12)

    def splitPath(self, path: str) -> list[str]:
        position = self.edit.cursorPosition() if self.edit.text() == path else len(path)
        _, token, _ = completion_parts(path, position)
        return [token or "\0"]

    def pathFromIndex(self, index):
        start, _, end = completion_parts(self.edit.text(), self.edit.cursorPosition())
        return start + super().pathFromIndex(index) + end
