"""Typed field edits and reversible patches on an immutable original."""

from dataclasses import dataclass
from ipaddress import IPv4Address, IPv6Address

from polymorph.core.frames import ByteOrder, Span


def field_value(raw: bytes, kind: str, order: ByteOrder = "big", mask: int | None = None) -> str:
    if kind == "text":
        return raw.decode("utf-8", "strict")
    if kind == "mac":
        return raw.hex(":")
    if kind == "ipv4":
        return str(IPv4Address(raw))
    if kind == "ipv6":
        return str(IPv6Address(raw))
    if kind == "uint":
        number = int.from_bytes(raw, order)
        if mask is not None:
            number = (number & mask) >> mask_shift(mask, len(raw))
        return str(number)
    return raw.hex(" ") if kind == "bytes" else "0x" + raw.hex()


def mask_shift(mask: int, size: int) -> int:
    if not 0 < mask < 1 << (size * 8):
        raise ValueError("Mask is outside the field")
    return (mask & -mask).bit_length() - 1


def encode_value(
    value: str, original: bytes, kind: str, order: ByteOrder = "big", mask: int | None = None
) -> bytes:
    if kind == "uint":
        number = int(value, 16 if value.lower().startswith("0x") else 10)
        if mask is not None:
            number <<= mask_shift(mask, len(original))
            if number < 0 or number & ~mask:
                raise ValueError("Value does not fit the field mask")
            number |= int.from_bytes(original, order) & ~mask
        try:
            return number.to_bytes(len(original), order)
        except OverflowError as error:
            raise ValueError("Integer does not fit the field") from error
    if kind == "text":
        raw = value.encode("utf-8")
    elif kind == "ipv4":
        raw = IPv4Address(value).packed
    elif kind == "ipv6":
        address = IPv6Address(value)
        if address.scope_id is not None:
            raise ValueError("An IPv6 zone identifier cannot be stored in a packet")
        raw = address.packed
    else:
        raw = bytes.fromhex(value.removeprefix("0x").removeprefix("0X").replace(":", " "))
    if len(raw) != len(original):
        raise ValueError(f"Expected {len(original)} bytes, got {len(raw)}")
    if mask is not None:
        return encode_value(str(int.from_bytes(raw, order)), original, "uint", order, mask)
    return raw


@dataclass(frozen=True, slots=True)
class Patch:
    span: Span
    before: bytes
    after: bytes
    label: str


class WorkingCopy:
    def __init__(self, original: bytes, current: bytes | None = None) -> None:
        self.original = original
        self.data = original if current is None else current
        if len(self.data) != len(original):
            raise ValueError("Working copy length differs from the original")
        self.undo_stack: list[Patch] = []
        self.redo_stack: list[Patch] = []

    def replace(self, span: Span, value: bytes, label: str = "Edit bytes") -> None:
        before = span.read(self.data)
        if len(value) != span.size:
            raise ValueError("Edits must preserve captured length")
        if value == before:
            return
        self.undo_stack.append(Patch(span, before, value, label))
        del self.undo_stack[:-64]
        total = sum(len(patch.after) for patch in self.undo_stack)
        while total > 2 * 1024 * 1024:
            total -= len(self.undo_stack.pop(0).after)
        self.redo_stack.clear()
        self._write(span, value)

    def restore(self, span: Span, mask: int | None = None, order: ByteOrder = "big") -> None:
        original = span.read(self.original)
        if mask is not None:
            value = field_value(original, "uint", order, mask)
            original = encode_value(value, span.read(self.data), "uint", order, mask)
        self.replace(span, original, "Restore original")

    def undo(self) -> None:
        if self.undo_stack:
            patch = self.undo_stack.pop()
            self._write(patch.span, patch.before)
            self.redo_stack.append(patch)

    def redo(self) -> None:
        if self.redo_stack:
            patch = self.redo_stack.pop()
            self._write(patch.span, patch.after)
            self.undo_stack.append(patch)

    def _write(self, span: Span, value: bytes) -> None:
        self.data = self.data[: span.start] + value + self.data[span.end :]
