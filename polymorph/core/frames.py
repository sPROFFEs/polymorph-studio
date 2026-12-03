"""Shared immutable frame and decoded field types."""

from dataclasses import dataclass
from typing import Literal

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

    def __post_init__(self) -> None:
        if self.number < 1 or not 0 <= self.link_type <= 0xFFFF:
            raise ValueError("Invalid frame number or link type")
        if not isinstance(self.data, bytes) or not len(self.data) <= min(
            MAX_FRAME, self.wire_length
        ):
            raise ValueError("Invalid captured frame size")
        if self.wire_length > 0xFFFFFFFF:
            raise ValueError("Invalid wire length")
        if self.timestamp_ns is not None and not -(1 << 63) <= self.timestamp_ns < (1 << 63):
            raise ValueError("Timestamp is outside the supported range")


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
