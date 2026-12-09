"""Capture workspace records shared by UI models and background jobs."""

from collections.abc import Callable, Iterable, Iterator
from contextlib import closing
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import TypeVar

from polymorph.backends.capture import read_capture
from polymorph.core.analysis import FlowKey, flow_key
from polymorph.core.decode import decode
from polymorph.core.editing import working_frame
from polymorph.core.frames import Frame, PacketInfo
from polymorph.core.sessions import Entry, open_session_entries
from polymorph.core.storage import FrameStore, StoredFrame, WorkspaceLimits

_Item = TypeVar("_Item")


class ImportCancelled(Exception):
    """The caller cancelled a workspace import."""


@dataclass(frozen=True, slots=True)
class WorkspaceEntry:
    frame: StoredFrame
    working: bytes | None = None
    comment: str = ""
    flags: int = 0
    history: tuple[str, ...] = ()

    def load(self) -> Entry:
        return Entry(self.frame.load(), self.working, self.comment, self.flags, self.history)


@dataclass(slots=True)
class Row:
    entry: WorkspaceEntry
    summary: PacketInfo
    flow: FlowKey | None = field(init=False)

    def __post_init__(self) -> None:
        self.flow = flow_key(self.summary)


@dataclass(slots=True)
class Workspace:
    rows: list[Row]
    metadata: dict[str, object]
    path: Path | None
    limits: WorkspaceLimits
    source: Path | None = None


def capture_row(store: FrameStore, frame: Frame) -> Row:
    return Row(WorkspaceEntry(store.add(frame)), decode(frame, include_fields=False))


def read_workspace(
    path: Path,
    session: bool,
    limits: WorkspaceLimits,
    *,
    cancelled: Callable[[], bool] | None = None,
    progress: Callable[[int], None] | None = None,
) -> Workspace:
    def check_cancelled() -> None:
        if cancelled is not None and cancelled():
            raise ImportCancelled

    def collect(items: Iterable[_Item], make_row: Callable[[_Item], Row]) -> list[Row]:
        rows = []
        iterator = iter(items)
        while True:
            check_cancelled()
            try:
                item = next(iterator)
            except StopIteration:
                return rows
            rows.append(make_row(item))
            if progress is not None and (len(rows) == 1 or len(rows) % 512 == 0):
                progress(len(rows))

    check_cancelled()
    store = FrameStore(limits)
    try:
        if not session:
            with closing(read_capture(path)) as frames:
                rows = collect(frames, lambda frame: capture_row(store, frame))
            return Workspace(rows, {}, None, limits, path)

        def convert(item: Entry) -> Row:
            reference = store.add(item.frame)
            entry = WorkspaceEntry(reference, item.working, item.comment, item.flags, item.history)
            return Row(entry, decode(item.frame, include_fields=False))

        with open_session_entries(path, limits) as (metadata, items):
            return Workspace(collect(items, convert), metadata, path, limits, path)
    except BaseException:
        store.close()
        raise


def capture_export_frames(
    entries: Iterable[WorkspaceEntry],
    *,
    working: bool,
    include_notes: bool = False,
) -> Iterator[Frame]:
    """Materialize an export snapshot with optional workspace annotations."""
    for entry in entries:
        frame = entry.frame.load()
        metadata = frame.capture
        if working and entry.working is not None and entry.working != frame.data:
            frame = working_frame(frame, entry.working)
            metadata = frame.capture
            if metadata.flags is not None:
                # The original link-error bits do not describe the edited contents.
                metadata = replace(metadata, flags=metadata.flags & 0xFFFF)
        if include_notes and entry.comment and frame.timestamp_ns is not None:
            metadata = replace(metadata, comments=(*metadata.comments, entry.comment))
        yield replace(frame, capture=metadata) if metadata is not frame.capture else frame
