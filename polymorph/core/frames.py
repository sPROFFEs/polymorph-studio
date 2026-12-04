"""Shared immutable frame and decoded field types."""

from dataclasses import dataclass
from typing import Literal

from polymorph.core.capture_metadata import CaptureMetadata

ByteOrder = Literal["big", "little"]
MAX_FRAME = 1 << 20


@dataclass(frozen=True, slots=True)
class Frame:
    number: int
    timestamp_ns: int | None
    link_type: int
    wire_length: int
    data: bytes
    interface: str = ""
    capture: CaptureMetadata = CaptureMetadata()

    def __post_init__(self) -> None:
        if self.number < 1 or not 0 <= self.link_type <= 0xFFFF:
            raise ValueError("Invalid frame number or link type")
        if not isinstance(self.data, bytes) or not len(self.data) <= min(
            MAX_FRAME, self.wire_length
        ):
            raise ValueError("Invalid captured frame size")
        interface = self.capture.interface
        if interface and interface.snap_length and len(self.data) > interface.snap_length:
            raise ValueError("Captured frame exceeds its interface snapshot length")
        if self.wire_length > 0xFFFFFFFF:
            raise ValueError("Invalid wire length")
        if self.timestamp_ns is not None and not -(1 << 63) <= self.timestamp_ns < (1 << 63):
            raise ValueError("Timestamp is outside the supported range")

    @property
    def fcs_span(self) -> "Span | None":
        bits = self.capture.fcs_bits
        if bits is None or bits == 0 or bits % 8 or len(self.data) != self.wire_length:
            return None
        size = bits // 8
        if size >= len(self.data):
            return None
        return Span(len(self.data) - size, size)


@dataclass(frozen=True, slots=True)
class Span:
    start: int
    size: int

    def __post_init__(self) -> None:
        if self.start < 0 or self.size < 0:
            raise ValueError("Negative offset or length")

    @property
    def end(self) -> int:
        return self.start + self.size

    def read(self, data: bytes) -> bytes:
        if self.end > len(data):
            raise ValueError("Byte range exceeds the captured buffer")
        return data[self.start : self.end]


@dataclass(frozen=True, slots=True)
class Field:
    name: str
    label: str
    value: str = ""
    span: Span | None = None
    kind: str = "bytes"
    order: ByteOrder = "big"
    mask: int | None = None
    children: tuple["Field", ...] = ()
    choices: tuple[tuple[int, str], ...] = ()
    related_frame: int | None = None


@dataclass(frozen=True, slots=True)
class PacketInfo:
    source: str = ""
    destination: str = ""
    protocol: str = ""
    info: str = ""
    fields: tuple[Field, ...] = ()
    payload: Span | None = None
    source_port: int | None = None
    destination_port: int | None = None
