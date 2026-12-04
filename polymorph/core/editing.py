"""Typed field edits and reversible patches on an immutable original."""

from dataclasses import dataclass
from ipaddress import IPv4Address, IPv6Address

from polymorph.core.capture_metadata import CaptureMetadata
from polymorph.core.decode import decode
from polymorph.core.frames import MAX_FRAME, ByteOrder, Frame, Span
from polymorph.core.validation import validate, with_data

MAX_UDP_PAYLOAD = 65527


def udp_payload_for_resize(frame: Frame) -> tuple[Span, Span, Span]:
    """Return the physical IP, UDP and payload spans for a supported complete frame."""
    if len(frame.data) != frame.wire_length or frame.capture.fcs_bits:
        raise ValueError("UDP resizing requires a complete frame without a recorded FCS")
    info = decode(frame)
    layers = {field.name: field.span for field in info.fields}
    ip = layers.get("ip") or layers.get("ipv6")
    udp = layers.get("udp")
    payload = info.payload
    header_size = 20 if "ip" in layers else 40
    if (
        "error" in layers
        or ip is None
        or udp is None
        or payload is None
        or ip.size != header_size
        or udp.start != ip.end
    ):
        raise ValueError(
            "UDP resizing supports unfragmented IPv4 or IPv6 without options or extensions"
        )
    ip_offset = ip.start + (2 if header_size == 20 else 4)
    udp_length = int.from_bytes(frame.data[udp.start + 4 : udp.start + 6], "big")
    ip_length = int.from_bytes(frame.data[ip_offset : ip_offset + 2], "big")
    if ip_length != udp_length + (20 if header_size == 20 else 0) or udp_length != 8 + payload.size:
        raise ValueError("The IP and UDP lengths disagree with the captured payload")
    padding = frame.data[payload.end :]
    if padding and (frame.link_type != 1 or len(frame.data) != 60 or any(padding)):
        raise ValueError("The UDP datagram has unsupported link padding or a trailer")
    return ip, udp, payload


def resize_udp_payload(frame: Frame, replacement: bytes) -> Frame:
    """Create a derived frame with new IP/UDP lengths and verified checksums."""
    ip, udp, payload = udp_payload_for_resize(frame)
    ipv4 = ip.size == 20
    if len(replacement) > MAX_UDP_PAYLOAD - (20 if ipv4 else 0):
        raise ValueError("The UDP payload exceeds the IP length limit")
    udp_length = 8 + len(replacement)
    ip_length = udp_length + (20 if ipv4 else 0)
    data = bytearray(frame.data[: payload.start])
    ip_offset = ip.start + (2 if ipv4 else 4)
    data[ip_offset : ip_offset + 2] = ip_length.to_bytes(2, "big")
    data[udp.start + 4 : udp.start + 6] = udp_length.to_bytes(2, "big")
    data.extend(replacement)
    if frame.link_type == 1 and len(data) < 60:
        data.extend(bytes(60 - len(data)))
    derived = derived_frame(frame, bytes(data))
    fixed, _ = validate(derived, fix=True)
    derived = with_data(derived, fixed)
    checks = {item.name: item.valid for item in validate(derived)[1]}
    if (
        checks.get("Structure") is not True
        or checks.get("UDP") is not True
        or (ipv4 and checks.get("IPv4 header") is not True)
    ):
        raise ValueError("The derived frame did not pass IP and UDP validation")
    return derived


def derived_frame(frame: Frame, data: bytes) -> Frame:
    comments = (
        (f"Derived from frame {frame.number} with modified bytes.",)
        if frame.timestamp_ns is not None
        else ()
    )
    return Frame(
        frame.number,
        frame.timestamp_ns,
        frame.link_type,
        len(data),
        data,
        capture=CaptureMetadata(comments=comments),
    )


def working_frame(frame: Frame, data: bytes) -> Frame:
    """Keep capture context for fixed-size edits and supply explicit lengths for resized bytes."""
    return with_data(frame, data) if len(frame.data) == len(data) else derived_frame(frame, data)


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
    structure: bool = False


class WorkingCopy:
    def __init__(self, original: bytes, current: bytes | None = None) -> None:
        self.original = original
        self.data = original if current is None else current
        if len(self.data) > MAX_FRAME or (not self.data and original):
            raise ValueError("Invalid working copy length")
        self.undo_stack: list[Patch] = []
        self.redo_stack: list[Patch] = []

    def replace(self, span: Span, value: bytes, label: str = "Edit bytes") -> None:
        before = span.read(self.data)
        if len(value) != span.size:
            raise ValueError("Edits must preserve captured length")
        self._commit(Patch(span, before, value, label))

    def replace_packet(self, value: bytes, label: str) -> None:
        if len(value) > MAX_FRAME or (not value and self.original):
            raise ValueError("Invalid working copy length")
        self._commit(Patch(Span(0, len(self.data)), self.data, value, label, structure=True))

    def _commit(self, patch: Patch) -> None:
        if patch.before == patch.after:
            return
        self.undo_stack.append(patch)
        del self.undo_stack[:-64]
        total = sum(len(item.before) + len(item.after) for item in self.undo_stack)
        while total > 4 * MAX_FRAME:
            removed = self.undo_stack.pop(0)
            total -= len(removed.before) + len(removed.after)
        self.redo_stack.clear()
        self._write(patch.span, patch.after)

    def restore(self, span: Span, mask: int | None = None, order: ByteOrder = "big") -> None:
        original = span.read(self.original)
        if mask is not None:
            value = field_value(original, "uint", order, mask)
            original = encode_value(value, span.read(self.data), "uint", order, mask)
        self.replace(span, original, "Restore original")

    def undo(self) -> Patch | None:
        if self.undo_stack:
            patch = self.undo_stack.pop()
            self._write(Span(patch.span.start, len(patch.after)), patch.before)
            self.redo_stack.append(patch)
            return patch
        return None

    def redo(self) -> Patch | None:
        if self.redo_stack:
            patch = self.redo_stack.pop()
            self._write(patch.span, patch.after)
            self.undo_stack.append(patch)
            return patch
        return None

    def _write(self, span: Span, value: bytes) -> None:
        self.data = self.data[: span.start] + value + self.data[span.end :]
