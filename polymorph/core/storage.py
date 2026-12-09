"""A bounded spool for immutable original frame payloads."""

from dataclasses import dataclass
from tempfile import SpooledTemporaryFile
from threading import Lock
from weakref import finalize

from polymorph.core.capture_metadata import CaptureMetadata, CaptureMetadataBudget
from polymorph.core.frames import Frame

MIB = 1024 * 1024
MAX_FRAMES = 100_000
DEFAULT_WORKSPACE_BYTES = 192 * MIB
MAX_WORKSPACE_BYTES = 2048 * MIB
MAX_SPOOL_MEMORY_BYTES = 128 * MIB
MAX_WORKING_BYTES = 128 * MIB


class WorkspaceLimitError(ValueError):
    """The configured workspace has reached a resource limit."""


@dataclass(frozen=True, slots=True)
class WorkspaceLimits:
    frames: int = MAX_FRAMES
    total_bytes: int = DEFAULT_WORKSPACE_BYTES
    working_bytes: int = 96 * MIB
    spool_memory_bytes: int = 16 * MIB

    def __post_init__(self) -> None:
        if not (
            1 <= self.frames <= MAX_FRAMES
            and 1 <= self.total_bytes <= MAX_WORKSPACE_BYTES
            and 0 <= self.working_bytes <= MAX_WORKING_BYTES
            and 0 <= self.spool_memory_bytes <= MAX_SPOOL_MEMORY_BYTES
        ):
            raise ValueError("Invalid workspace limits")

    def check(self, frames: int, captured: int, working: int = 0) -> None:
        if frames > self.frames:
            raise WorkspaceLimitError(f"Workspace frame limit reached ({self.frames:,} frames).")
        if captured + working > self.total_bytes:
            raise WorkspaceLimitError(
                f"Workspace storage limit reached ({self.total_bytes / MIB:g} MiB)."
            )
        if working > self.working_bytes:
            raise WorkspaceLimitError(
                f"Working copy memory limit reached ({self.working_bytes / MIB:g} MiB)."
            )


class FrameStore:
    """Keep offsets stable across reads and concurrent append operations."""

    def __init__(self, limits: WorkspaceLimits) -> None:
        self.limits = limits
        self._file = SpooledTemporaryFile(max_size=limits.spool_memory_bytes, mode="w+b")
        if not limits.spool_memory_bytes:
            self._file.rollover()
        self._cleanup = finalize(self, self._file.close)
        self._lock = Lock()
        self._size = 0
        self._count = 0
        self._metadata = CaptureMetadataBudget()

    def close(self) -> None:
        """Release the spool when its owning operation abandons all frame references."""
        with self._lock:
            self._cleanup()

    def add(self, frame: Frame, working_bytes: int = 0) -> "StoredFrame":
        with self._lock:
            offset = self._size
            size = len(frame.data)
            self.limits.check(self._count + 1, offset + size, working_bytes)
            self._metadata.add(frame.interface, frame.capture)
            self._file.seek(offset)
            written = self._file.write(frame.data)
            if written != size:
                raise OSError("Temporary frame store accepted an incomplete write")
            self._size += size
            self._count += 1
        return StoredFrame(
            frame.number,
            frame.timestamp_ns,
            frame.link_type,
            frame.wire_length,
            frame.interface,
            size,
            offset,
            self,
            frame.capture,
        )

    def read(self, offset: int, size: int) -> bytes:
        with self._lock:
            self._file.seek(offset)
            data = self._file.read(size)
        if len(data) != size:
            raise OSError("Temporary frame store returned incomplete data")
        return data


@dataclass(frozen=True, slots=True)
class StoredFrame:
    number: int
    timestamp_ns: int | None
    link_type: int
    wire_length: int
    interface: str
    captured_length: int
    _offset: int
    _store: FrameStore
    capture: CaptureMetadata = CaptureMetadata()

    @property
    def data(self) -> bytes:
        return self._store.read(self._offset, self.captured_length)

    def load(self) -> Frame:
        return Frame(
            self.number,
            self.timestamp_ns,
            self.link_type,
            self.wire_length,
            self.data,
            self.interface,
            self.capture,
        )
