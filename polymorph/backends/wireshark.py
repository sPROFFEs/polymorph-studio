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


def command(name: str, *args: str, timeout: float = 25) -> str:
    tool = executable(name)
    if not tool:
        raise RuntimeError(f"{name} is unavailable. Install Wireshark command-line tools.")
    result = subprocess.run(
        [tool, *args],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        timeout=timeout,
        check=False,
        stdin=subprocess.DEVNULL,
    )
    if result.returncode:
        message = result.stderr.decode("utf-8", "replace").strip()
        raise RuntimeError(f"{name}: {message[-2000:] or result.returncode}")
    return result.stdout.decode("utf-8", "replace")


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


def field_catalog() -> tuple[str, ...]:
    fields = set()
    for line in command("tshark", "-G", "fields").splitlines():
        columns = line.split("\t")
        if len(columns) >= 3 and columns[0] in ("F", "P"):
            fields.add(columns[2])
    return tuple(sorted(fields))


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
        return {numbers[int(line) - 1] for line in output.splitlines() if line.isdecimal()}


def _pdml_node(element: ET.Element, data: bytes, depth: int) -> Field:
    name = element.get("name", "")
    label = element.get("showname") or name or element.tag
    value = element.get("show", "")
    offset = element.get("pos", "").strip()
    size = element.get("size", "").strip()
    wire = element.get("unmaskedvalue") or element.get("value", "")
    span = None
    if offset.isdecimal() and size.isdecimal() and len(offset) < 10 and len(size) < 10:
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
            _pdml_node(node, data, depth + 1) for node in element if node.tag in ("proto", "field")
        )
        if depth < 32
        else ()
    )
    return Field(name, label, value, span, children=children)


def dissect(frame: Frame) -> tuple[Field, ...]:
    with tempfile.TemporaryDirectory(prefix="polymorph-dissect-") as directory:
        path = Path(directory) / "packet.pcapng"
        export_capture(path, (frame,))
        output = command("tshark", "-n", "-r", str(path), "-T", "pdml")
    if len(output) > 16 * 1024 * 1024 or "<!DOCTYPE" in output.upper():
        raise ValueError("TShark returned an unsupported PDML document")
    try:
        root = ET.fromstring(output)
    except ET.ParseError as error:
        raise ValueError("TShark returned invalid PDML") from error
    packet = root.find("packet")
    if packet is None:
        return ()
    return tuple(_pdml_node(node, frame.data, 0) for node in packet if node.tag == "proto")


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
        available = {device.name for device in interfaces()}
        if not self.names or any(name not in available for name in self.names):
            raise ValueError("Select an available capture interface.")
        args = [tool, "-q", "-w", "-"]
        for name in self.names:
            args.extend(("-i", name))
            if self.bpf:
                args.extend(("-f", self.bpf))
        if self.stop_requested.is_set():
            return
        with tempfile.TemporaryFile() as errors:
            with subprocess.Popen(
                args, stdout=subprocess.PIPE, stderr=errors, stdin=subprocess.DEVNULL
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
