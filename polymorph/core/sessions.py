"""Versioned SQLite projects. Imported functions and preferences are passive data."""

import json
import sqlite3
from collections.abc import Iterable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field
from pathlib import Path
from typing import cast

from polymorph.core.capture_metadata import (
    CaptureInterface,
    CaptureMetadata,
    CaptureMetadataBudget,
    CaptureSection,
)
from polymorph.core.files import atomic_path
from polymorph.core.frames import MAX_FRAME, Frame
from polymorph.core.rules import compile_rules
from polymorph.core.storage import WorkspaceLimits
from polymorph.core.templates import ProtocolTemplate, object_map

VERSION = 4
MAX_META = 8 * 1024 * 1024
MAX_ANNOTATIONS = 16 * 1024 * 1024
SCHEMA = """
CREATE TABLE capture_sections (
    id INTEGER PRIMARY KEY,
    source_index INTEGER NOT NULL,
    comments TEXT NOT NULL
);
CREATE TABLE capture_interfaces (
    id INTEGER PRIMARY KEY,
    section_id INTEGER REFERENCES capture_sections(id),
    source_index INTEGER,
    snap_length INTEGER NOT NULL,
    description TEXT NOT NULL,
    comments TEXT NOT NULL,
    fcs_bits INTEGER
);
CREATE TABLE frames (
    number INTEGER PRIMARY KEY,
    timestamp_ns INTEGER,
    link_type INTEGER NOT NULL,
    wire_length INTEGER NOT NULL,
    data BLOB NOT NULL,
    interface TEXT NOT NULL,
    working BLOB,
    comment TEXT NOT NULL,
    flags INTEGER NOT NULL,
    history TEXT NOT NULL,
    capture_interface INTEGER REFERENCES capture_interfaces(id),
    capture_options TEXT
);
CREATE TABLE settings (id INTEGER PRIMARY KEY CHECK(id=1), body TEXT NOT NULL);
"""


@dataclass(frozen=True, slots=True)
class Entry:
    frame: Frame
    working: bytes | None = None
    comment: str = ""
    flags: int = 0
    history: tuple[str, ...] = ()


@dataclass
class Session:
    entries: list[Entry] = field(default_factory=list)
    metadata: dict[str, object] = field(default_factory=dict)


def save_session(
    path: Path,
    entries: Iterable[Entry],
    metadata: dict[str, object],
    limits: WorkspaceLimits = WorkspaceLimits(),
) -> None:
    _validate_metadata(metadata)
    body = json.dumps(metadata, ensure_ascii=False, allow_nan=False)
    if len(body.encode("utf-8")) > MAX_META:
        raise ValueError("Session metadata exceeds 8 MiB")
    with atomic_path(path) as temporary:
        connection = sqlite3.connect(temporary)
        try:
            connection.execute("PRAGMA foreign_keys=ON")
            with connection:
                connection.executescript(SCHEMA)
                connection.execute(f"PRAGMA user_version={VERSION}")
                connection.execute("INSERT INTO settings VALUES (1, ?)", (body,))
                connection.executemany(
                    "INSERT INTO frames VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
                    _records(connection, entries, limits),
                )
        finally:
            connection.close()


class _CaptureWriter:
    def __init__(self, connection: sqlite3.Connection) -> None:
        self.connection = connection
        self.sections: dict[CaptureSection, int] = {}
        self.interfaces: dict[CaptureInterface, int] = {}
        self.budget = CaptureMetadataBudget()

    def interface_id(self, interface: CaptureInterface | None) -> int | None:
        if interface is None:
            return None
        if interface in self.interfaces:
            return self.interfaces[interface]
        section = interface.section
        section_id = None
        if section is not None:
            section_id = self.sections.get(section)
            if section_id is None:
                section_id = len(self.sections) + 1
                self.connection.execute(
                    "INSERT INTO capture_sections VALUES (?,?,?)",
                    (section_id, section.index, json.dumps(section.comments, ensure_ascii=False)),
                )
                self.sections[section] = section_id
        interface_id = len(self.interfaces) + 1
        self.connection.execute(
            "INSERT INTO capture_interfaces VALUES (?,?,?,?,?,?,?)",
            (
                interface_id,
                section_id,
                interface.index,
                interface.snap_length,
                interface.description,
                json.dumps(interface.comments, ensure_ascii=False),
                interface.fcs_bits,
            ),
        )
        self.interfaces[interface] = interface_id
        return interface_id

    def record(self, frame: Frame) -> tuple[int | None, str | None]:
        meta = frame.capture
        self.budget.add(frame.interface, meta)
        options = None
        if meta.comments or meta.dropped is not None or meta.flags is not None:
            options = json.dumps(
                {"comments": meta.comments, "flags": meta.flags, "dropped": meta.dropped},
                ensure_ascii=False,
            )
        return self.interface_id(meta.interface), options


def _records(
    connection: sqlite3.Connection,
    entries: Iterable[Entry],
    limits: WorkspaceLimits,
) -> Iterable[tuple[object, ...]]:
    provenance = _CaptureWriter(connection)
    captured = working = annotations = 0
    for index, entry in enumerate(entries, 1):
        frame = entry.frame
        annotations += _validate_entry(entry)
        if annotations > MAX_ANNOTATIONS:
            raise ValueError("Session annotations exceed 16 MiB")
        captured += len(frame.data)
        working += len(entry.working or b"")
        limits.check(index, captured, working)
        yield (
            frame.number,
            frame.timestamp_ns,
            frame.link_type,
            frame.wire_length,
            frame.data,
            frame.interface,
            entry.working,
            entry.comment,
            entry.flags,
            json.dumps(entry.history, ensure_ascii=False),
            *provenance.record(frame),
        )


def _validate_entry(entry: Entry, *, resizable: bool = True) -> int:
    if entry.working is not None:
        if len(entry.working) > MAX_FRAME or (not entry.working and entry.frame.data):
            raise ValueError("Invalid working copy length")
        if not resizable and len(entry.working) != len(entry.frame.data):
            raise ValueError("Working copy length differs from its original")
    if len(entry.comment) > 8192 or not 0 <= entry.flags <= 7:
        raise ValueError("Invalid annotation")
    if len(entry.history) > 64 or any(len(value) > 512 for value in entry.history):
        raise ValueError("Invalid edit history")
    return len(entry.comment.encode("utf-8")) + sum(
        len(item.encode("utf-8")) for item in entry.history
    )


def load_session(path: Path, limits: WorkspaceLimits = WorkspaceLimits()) -> Session:
    with open_session_entries(path, limits) as (metadata, entries):
        return Session(list(entries), metadata)


@contextmanager
def open_session_entries(
    path: Path,
    limits: WorkspaceLimits = WorkspaceLimits(),
) -> Iterator[tuple[dict[str, object], Iterator[Entry]]]:
    """Read metadata and stream validated entries while the database stays open."""
    try:
        connection = sqlite3.connect(path.resolve().as_uri() + "?mode=ro", uri=True)
        try:
            metadata, version = _read_header(connection)
            yield metadata, _entries(connection, version, limits)
        finally:
            connection.close()
    except (sqlite3.Error, TypeError, RecursionError) as error:
        raise ValueError(f"Invalid Polymorph session: {error}") from error


def _validate_metadata(metadata: dict[str, object]) -> None:
    for key, validator in (("templates", ProtocolTemplate.from_json), ("rules", compile_rules)):
        value = metadata.get(key, "")
        if value:
            if not isinstance(value, str):
                raise ValueError(f"Invalid {key} value")
            validator(value)
    if "functions" in metadata:
        functions = object_map(metadata["functions"], "Python sources")
        if any(
            not name.isidentifier() or not isinstance(source, str) or len(source) > 256_000
            for name, source in functions.items()
        ):
            raise ValueError("Invalid Python source entry")


def _read_header(connection: sqlite3.Connection) -> tuple[dict[str, object], int]:
    connection.setlimit(sqlite3.SQLITE_LIMIT_LENGTH, MAX_META + MAX_FRAME * 2)
    connection.execute("PRAGMA trusted_schema=OFF")
    connection.execute("PRAGMA query_only=ON")
    version = connection.execute("PRAGMA user_version").fetchone()[0]
    if version not in (1, 2, 3, VERSION):
        raise ValueError(f"Unsupported session version {version}")
    tables = connection.execute("PRAGMA table_list").fetchall()
    required = {"frames", "settings"}
    if version >= 3:
        required.update(("capture_sections", "capture_interfaces"))
    if not required.issubset({row[1] for row in tables if row[2] == "table"}):
        raise ValueError("Invalid session schema")
    stored = connection.execute("SELECT body FROM settings WHERE id=1").fetchone()
    if (
        stored is None
        or not isinstance(stored[0], str)
        or len(stored[0].encode("utf-8")) > MAX_META
    ):
        raise ValueError("Missing or oversized session metadata")
    metadata = object_map(json.loads(stored[0]), "Session metadata")
    _validate_metadata(metadata)
    return metadata, cast(int, version)


def _capture_comments(value: object) -> tuple[str, ...]:
    if not isinstance(value, list) or not all(isinstance(item, str) for item in value):
        raise ValueError("Invalid capture comments in session")
    return tuple(cast(list[str], value))


def _optional_integer(value: object) -> int | None:
    if value is not None and type(value) is not int:
        raise ValueError("Invalid capture integer in session")
    return value


class _CaptureReader:
    def __init__(self, connection: sqlite3.Connection) -> None:
        self.connection = connection
        self.sections: dict[int, CaptureSection] = {}
        self.interfaces: dict[int, CaptureInterface] = {}
        self.section_values: dict[CaptureSection, CaptureSection] = {}
        self.interface_values: dict[CaptureInterface, CaptureInterface] = {}
        self.budget = CaptureMetadataBudget()

    def section(self, key: int | None) -> CaptureSection | None:
        if key is None:
            return None
        if key not in self.sections:
            row = self.connection.execute(
                "SELECT source_index,comments FROM capture_sections WHERE id=?", (key,)
            ).fetchone()
            if row is None:
                raise ValueError("Unknown capture section in session")
            section = CaptureSection(row[0], _capture_comments(json.loads(row[1])))
            self.sections[key] = self.section_values.setdefault(section, section)
        return self.sections[key]

    def interface(self, key: int | None) -> CaptureInterface | None:
        if key is None:
            return None
        if key not in self.interfaces:
            row = self.connection.execute(
                "SELECT section_id,source_index,snap_length,description,comments,fcs_bits "
                "FROM capture_interfaces WHERE id=?",
                (key,),
            ).fetchone()
            if row is None:
                raise ValueError("Unknown capture interface in session")
            section, index, snap, description, comments, fcs = row
            interface = CaptureInterface(
                snap,
                self.section(_optional_integer(section)),
                index,
                description,
                _capture_comments(json.loads(comments)),
                fcs,
            )
            # Imported projects can reference equal metadata through distinct rows.
            self.interfaces[key] = self.interface_values.setdefault(interface, interface)
        return self.interfaces[key]

    def record(self, name: str, key: object, encoded: str | None) -> CaptureMetadata:
        interface = self.interface(_optional_integer(key))
        if encoded is None:
            result = CaptureMetadata(interface)
        else:
            options = object_map(json.loads(encoded), "Capture metadata")
            result = CaptureMetadata(
                interface,
                _capture_comments(options.get("comments")),
                _optional_integer(options.get("flags")),
                _optional_integer(options.get("dropped")),
            )
        self.budget.add(name, result)
        return result


def _entries(
    connection: sqlite3.Connection, version: int, limits: WorkspaceLimits
) -> Iterator[Entry]:
    columns = "number,timestamp_ns,link_type,wire_length,data,interface,working,comment,flags," + (
        "history" if version >= 2 else "'[]'"
    )
    columns += ",capture_interface,capture_options" if version >= 3 else ",NULL,NULL"
    provenance = _CaptureReader(connection)
    captured = working_total = annotations = 0
    for index, row in enumerate(
        connection.execute(f"SELECT {columns} FROM frames ORDER BY number"), 1
    ):
        (
            number,
            timestamp,
            link,
            wire,
            data,
            iface,
            working,
            comment,
            flags,
            history,
            capture_key,
            capture_options,
        ) = row
        if (
            any(type(value) is not int for value in (number, link, wire, flags))
            or (timestamp is not None and type(timestamp) is not int)
            or not isinstance(data, bytes)
            or (working is not None and not isinstance(working, bytes))
            or not isinstance(iface, str)
            or len(iface) > 65535
            or not isinstance(comment, str)
        ):
            raise ValueError("Invalid session frame")
        captured += len(data)
        working_total += len(working or b"")
        limits.check(index, captured, working_total)
        edit_log = json.loads(history)
        if not isinstance(edit_log, list) or not all(isinstance(item, str) for item in edit_log):
            raise ValueError("Invalid edit history")
        entry = Entry(
            Frame(
                number,
                timestamp,
                link,
                wire,
                data,
                iface,
                provenance.record(iface, capture_key, capture_options),
            ),
            working,
            comment,
            flags,
            tuple(cast(list[str], edit_log)),
        )
        annotations += _validate_entry(entry, resizable=version >= 4)
        if annotations > MAX_ANNOTATIONS:
            raise ValueError("Session annotations exceed 16 MiB")
        yield entry
