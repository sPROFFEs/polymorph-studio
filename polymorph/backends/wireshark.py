"""Interfaces to dumpcap and TShark's documented CLI formats."""

import os
import re
import shutil
import subprocess
import tempfile
import xml.etree.ElementTree as ET
from collections.abc import Callable, Iterable, Iterator
from dataclasses import dataclass
from pathlib import Path
from threading import Event

from polymorph.backends.capture import export_capture, read_stream
from polymorph.core.frames import Field, Frame, Span

NO_CONSOLE = getattr(subprocess, "CREATE_NO_WINDOW", 0)


def executable(name: str) -> str | None:
    candidate = shutil.which(name)
    if candidate is None and os.name == "nt":
        candidate_path = (
            Path(os.environ.get("ProgramFiles", r"C:\Program Files"))
            / "Wireshark"
            / (name + ".exe")
        )
        if candidate_path.is_file():
            return str(candidate_path)
    return candidate


def command(
    name: str,
    *args: str,
    timeout: float = 25,
    max_output: int = 64 * 1024 * 1024,
    require_output: bool = False,
) -> str:
    tool = executable(name)
    if not tool:
        raise RuntimeError(f"{name} is unavailable. Install Wireshark command-line tools.")
    with tempfile.TemporaryFile() as output, tempfile.TemporaryFile() as errors:
        result = subprocess.run(
            [tool, *args],
            stdout=output,
            stderr=errors,
            timeout=timeout,
            check=False,
            stdin=subprocess.DEVNULL,
            creationflags=NO_CONSOLE,
        )
        size_out = output.seek(0, os.SEEK_END)
        if result.returncode or (require_output and not size_out):
            size = errors.seek(0, os.SEEK_END)
            errors.seek(max(0, size - 4096))
            message = errors.read().decode("utf-8", "replace").strip()
            detail = message[-2000:] or (
                f"exit status {result.returncode}" if result.returncode else "no output"
            )
            raise RuntimeError(f"{name}: {detail}")
        if size_out > max_output:
            raise ValueError(f"{name} output exceeds the configured limit")
        output.seek(0)
        return output.read().decode("utf-8", "replace")


@dataclass(frozen=True, slots=True)
class CaptureInterface:
    name: str
    description: str


def interfaces() -> tuple[CaptureInterface, ...]:
    results = []
    for line in command("dumpcap", "-D").splitlines():
        match = re.fullmatch(r"\s*\d+\. (\S+)(?: \((.*)\))?", line)
        if match:
            name, description = match.groups()
            if name != "nfqueue":
                results.append(CaptureInterface(name, description or ""))
    return tuple(results)


def _capture_arguments(names: tuple[str, ...], bpf: str) -> list[str]:
    available = {device.name for device in interfaces()}
    if not names or any(name not in available for name in names):
        raise ValueError("Select an available capture interface.")
    args: list[str] = []
    for name in names:
        args.extend(("-i", name))
        if bpf:
            args.extend(("-f", bpf))
    return args


def validate_capture_filter(names: tuple[str, ...], bpf: str) -> None:
    """Ask dumpcap to compile BPF for each selected link and exit."""
    if not bpf.strip():
        raise ValueError("Enter a BPF capture filter.")
    arguments = _capture_arguments(names, bpf)
    for start in range(0, len(arguments), 4):
        output = command(
            "dumpcap",
            "-d",
            *arguments[start : start + 4],
            require_output=True,
            max_output=256 * 1024,
        )
        if not re.search(r"^\(\d+\)\s", output, re.MULTILINE):
            raise RuntimeError("dumpcap did not return compiled BPF instructions")


def field_catalog() -> tuple[str, ...]:
    fields = set()
    for line in command("tshark", "-G", "fields").splitlines():
        columns = line.split("\t")
        if len(columns) >= 3 and columns[0] in ("F", "P"):
            fields.add(columns[2])
    return tuple(sorted(fields, key=str.casefold))


def display_matches(frames: Iterable[Frame], expression: str) -> set[int]:
    with tempfile.TemporaryDirectory(prefix="polymorph-filter-") as directory:
        path = Path(directory) / "snapshot.pcapng"
        numbers = []

        def indexed() -> Iterator[Frame]:
            for frame in frames:
                numbers.append(frame.number)
                yield frame

        export_capture(path, indexed())
        output = command(
            "tshark",
            "-n",
            "-r",
            str(path),
            "-Y",
            expression,
            "-T",
            "fields",
            "-e",
            "frame.number",
            timeout=60,
        )
        indexes = (int(line) for line in output.splitlines() if line.isdecimal() and len(line) < 10)
        return {numbers[index - 1] for index in indexes if 1 <= index <= len(numbers)}


REASSEMBLY_REFERENCES = frozenset(
    f"{protocol}.{name}"
    for protocol, names in (
        ("tcp", ("segment", "segment.error", "reassembled_in")),
        ("ip", ("fragment", "fragment.error", "reassembled_in")),
        ("ipv6", ("fragment", "fragment.error", "reassembled_in")),
    )
    for name in names
)


def _pdml_node(
    element: ET.Element, data: bytes | None, depth: int, snapshot: tuple[int, ...]
) -> Field:
    name = element.get("name", "")
    label = element.get("showname") or name or element.tag
    value = element.get("show", "")
    offset = element.get("pos", "").strip()
    size = element.get("size", "").strip()
    wire = element.get("unmaskedvalue") or element.get("value", "")
    related = None
    if snapshot and name in REASSEMBLY_REFERENCES and value.isdecimal() and len(value) < 10:
        index = int(value)
        if 1 <= index <= len(snapshot):
            related = snapshot[index - 1]
            value = str(related)
            label = name
    span = None
    if (
        data is not None
        and offset.isdecimal()
        and size.isdecimal()
        and len(offset) < 10
        and len(size) < 10
    ):
        start, length = int(offset), int(size)
        if length and start + length <= len(data):
            if element.tag == "field" and element.get("hide") != "yes" and wire:
                try:
                    if bytes.fromhex(wire) == data[start : start + length]:
                        span = Span(start, length)
                except ValueError:
                    pass
    children = (
        tuple(
            _pdml_node(node, data, depth + 1, snapshot)
            for node in element
            if node.tag in ("proto", "field")
        )
        if depth < 32
        else ()
    )
    return Field(name, label, value, span, children=children, related_frame=related)


def _parse_pdml(
    output: str, data: bytes | None, snapshot: tuple[int, ...] = ()
) -> tuple[Field, ...]:
    if "<!DOCTYPE" in output.upper():
        raise ValueError("TShark returned an unsupported PDML document")
    try:
        root = ET.fromstring(output)
    except ET.ParseError as error:
        raise ValueError("TShark returned invalid PDML") from error
    packet = root.find("packet")
    if packet is None:
        return ()
    return tuple(_pdml_node(node, data, 0, snapshot) for node in packet if node.tag == "proto")


def dissect(frame: Frame) -> tuple[Field, ...]:
    with tempfile.TemporaryDirectory(prefix="polymorph-dissect-") as directory:
        path = Path(directory) / "packet.pcapng"
        export_capture(path, (frame,))
        output = command("tshark", "-n", "-r", str(path), "-T", "pdml", max_output=16 * 1024 * 1024)
    return _parse_pdml(output, frame.data)


def dissect_in_context(frames: Iterable[Frame], frame_number: int) -> tuple[Field, ...]:
    """Run two-pass dissection on a snapshot and return context fields without physical spans."""
    position = None
    numbers: list[int] = []

    def indexed() -> Iterator[Frame]:
        nonlocal position
        for index, frame in enumerate(frames, 1):
            numbers.append(frame.number)
            if frame.number == frame_number:
                position = index
            yield frame

    with tempfile.TemporaryDirectory(prefix="polymorph-context-") as directory:
        path = Path(directory) / "snapshot.pcapng"
        export_capture(path, indexed())
        if position is None:
            raise ValueError("The selected frame is outside the capture snapshot")
        output = command(
            "tshark",
            "-n",
            "-2",
            "-r",
            str(path),
            "-Y",
            f"frame.number == {position}",
            "-T",
            "pdml",
            timeout=90,
            max_output=16 * 1024 * 1024,
        )
    return _parse_pdml(output, None, tuple(numbers))


class PassiveCapture:
    """One dumpcap process with deterministic reaping and no firewall changes."""

    def __init__(self, names: tuple[str, ...], bpf: str) -> None:
        self.names = names
        self.bpf = bpf
        self.stop_requested = Event()
        self.process: subprocess.Popen[bytes] | None = None

    def stop(self) -> None:
        self.stop_requested.set()
        if self.process is not None and self.process.poll() is None:
            try:
                self.process.terminate()
            except ProcessLookupError:
                pass

    def run(self, on_frame: Callable[[Frame], None]) -> None:
        tool = executable("dumpcap")
        if not tool:
            raise RuntimeError("Install dumpcap (Wireshark) to capture live traffic.")
        args = [tool, "-q", "-w", "-", *_capture_arguments(self.names, self.bpf)]
        if self.stop_requested.is_set():
            return
        with tempfile.TemporaryFile() as errors:
            with subprocess.Popen(
                args,
                stdout=subprocess.PIPE,
                stderr=errors,
                stdin=subprocess.DEVNULL,
                creationflags=NO_CONSOLE,
            ) as process:
                self.process = process
                try:
                    if self.stop_requested.is_set():
                        self.stop()
                        return
                    assert process.stdout is not None
                    frames = read_stream(process.stdout)
                    while not self.stop_requested.is_set():
                        try:
                            frame = next(frames)
                        except StopIteration:
                            break
                        except ValueError:
                            errors.seek(0)
                            message = errors.read(4096).decode("utf-8", "replace").strip()
                            if self.stop_requested.is_set():
                                break
                            if message:
                                raise RuntimeError(f"dumpcap: {message}") from None
                            raise
                        if not self.stop_requested.is_set():
                            on_frame(frame)
                    if not self.stop_requested.is_set() and process.wait(timeout=5):
                        errors.seek(0)
                        message = errors.read(4096).decode("utf-8", "replace").strip()
                        raise RuntimeError(
                            f"dumpcap: {message or 'capture process exited with an error'}"
                        )
                finally:
                    if process.poll() is None:
                        process.terminate()
                        try:
                            process.wait(timeout=3)
                        except subprocess.TimeoutExpired:
                            process.kill()
                            process.wait()
                    self.process = None
