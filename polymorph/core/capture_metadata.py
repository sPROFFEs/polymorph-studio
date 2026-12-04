"""Provenance from capture files, independent of packet bytes and project notes."""

from dataclasses import dataclass

MAX_OPTION_BYTES = 65535
MAX_COMMENT_BYTES = 64 * 1024
MAX_COMMENTS = 128
MAX_CAPTURE_METADATA_BYTES = 16 * 1024 * 1024


def _unsigned(value: int, maximum: int, label: str) -> None:
    if type(value) is not int or not 0 <= value <= maximum:
        raise ValueError(f"Invalid {label}")


def option_text(value: str) -> bytes:
    if not isinstance(value, str):
        raise ValueError("Invalid capture text")
    data = value.encode("utf-8")
    if len(data) > MAX_OPTION_BYTES:
        raise ValueError("Capture text exceeds the option limit")
    return data


def _comments_size(comments: tuple[str, ...]) -> int:
    if not isinstance(comments, tuple) or len(comments) > MAX_COMMENTS:
        raise ValueError("Too many capture comments")
    size = sum(len(option_text(comment)) + 4 for comment in comments)
    if size > MAX_COMMENT_BYTES:
        raise ValueError("Capture comments exceed the limit for one block")
    return size


@dataclass(frozen=True, slots=True)
class CaptureSection:
    index: int
    comments: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        _unsigned(self.index, 0xFFFFFFFF, "capture section index")
        _comments_size(self.comments)


@dataclass(frozen=True, slots=True)
class CaptureInterface:
    snap_length: int
    section: CaptureSection | None = None
    index: int | None = None
    description: str = ""
    comments: tuple[str, ...] = ()
    fcs_bits: int | None = None

    def __post_init__(self) -> None:
        _unsigned(self.snap_length, 0xFFFFFFFF, "snapshot length")
        if self.section is not None and not isinstance(self.section, CaptureSection):
            raise ValueError("Invalid capture section")
        if (self.section is None) != (self.index is None):
            raise ValueError("Capture section and interface index must be provided together")
        if self.index is not None:
            _unsigned(self.index, 0xFFFFFFFF, "capture interface index")
        if self.fcs_bits is not None:
            _unsigned(self.fcs_bits, 255, "FCS bit length")
        option_text(self.description)
        _comments_size(self.comments)


@dataclass(frozen=True, slots=True)
class CaptureMetadata:
    interface: CaptureInterface | None = None
    comments: tuple[str, ...] = ()
    flags: int | None = None
    dropped: int | None = None

    def __post_init__(self) -> None:
        if self.interface is not None and not isinstance(self.interface, CaptureInterface):
            raise ValueError("Invalid capture interface")
        if self.flags is not None:
            _unsigned(self.flags, 0xFFFFFFFF, "capture flags")
        if self.dropped is not None:
            _unsigned(self.dropped, 0xFFFFFFFFFFFFFFFF, "capture drop count")
        _comments_size(self.comments)

    @property
    def fcs_bits(self) -> int | None:
        packet_fcs = (self.flags >> 5) & 0xF if self.flags is not None else 0
        if packet_fcs:
            return packet_fcs * 8
        return self.interface.fcs_bits if self.interface else None


class CaptureMetadataBudget:
    """Bound retained options while charging shared interface and section text once."""

    def __init__(self) -> None:
        self._sections: set[CaptureSection] = set()
        self._interfaces: set[tuple[str, CaptureInterface | None]] = set()
        self._size = 0

    def add(self, name: str, metadata: CaptureMetadata) -> None:
        size = _comments_size(metadata.comments)
        interface = metadata.interface
        key = (name, interface)
        section = interface.section if interface else None
        new_section = section is not None and section not in self._sections
        new_interface = key not in self._interfaces
        if new_section and section is not None:
            size += _comments_size(section.comments) + 32
        if new_interface:
            size += len(option_text(name)) + 32
            if interface:
                size += len(option_text(interface.description)) + _comments_size(interface.comments)
        if self._size + size > MAX_CAPTURE_METADATA_BYTES:
            raise ValueError("Capture metadata exceeds 16 MiB")
        self._size += size
        if new_section and section is not None:
            self._sections.add(section)
        if new_interface:
            self._interfaces.add(key)
