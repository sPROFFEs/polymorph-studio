"""Atomic file replacement in the destination directory."""

import os
import tempfile
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path


def paths_alias(first: Path, second: Path) -> bool:
    """Compare names and filesystem identity even when the destination does not exist yet."""
    if first.resolve() == second.resolve():
        return True
    try:
        return first.samefile(second)
    except FileNotFoundError:
        return False


@contextmanager
def atomic_path(destination: Path) -> Iterator[Path]:
    with tempfile.NamedTemporaryFile(dir=destination.parent, delete=False) as handle:
        temporary = Path(handle.name)
    try:
        yield temporary
        os.replace(temporary, destination)
    finally:
        temporary.unlink(missing_ok=True)
