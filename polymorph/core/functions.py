"""Explicit offline sample execution in a child process with bounded output."""

import ast
import json
import subprocess
import sys
import tempfile
import traceback
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from typing import IO, Any, cast

MAX_OUTPUT = 128 * 1024
MAX_SOURCE = 256_000


def validate_source(source: str) -> None:
    if len(source) > MAX_SOURCE:
        raise ValueError("Python source exceeds 256,000 characters")
    tree = ast.parse(source, filename="<polymorph source>")
    if not any(isinstance(node, ast.FunctionDef) and node.name == "analyze" for node in tree.body):
        raise ValueError("Define analyze(packet) to process an offline sample")


def run_source(source: str, data: bytes) -> tuple[bool, str]:
    validate_source(source)
    with tempfile.TemporaryDirectory(prefix="polymorph-function-") as directory:
        path = Path(directory) / "sample.json"
        output = Path(directory) / "output.txt"
        path.write_text(json.dumps({"source": source, "packet": data.hex()}), encoding="utf-8")
        args = (
            [sys.executable, "--function-worker"]
            if getattr(sys, "frozen", False)
            else [sys.executable, "-I", str(Path(__file__).resolve())]
        )
        timed_out = False
        returncode = 1
        try:
            completed = subprocess.run(
                [*args, str(path), str(output)],
                cwd=directory,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=5,
                check=False,
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
            )
            returncode = completed.returncode
        except subprocess.TimeoutExpired:
            timed_out = True
        text = ""
        if output.is_file():
            with output.open("rb") as stream:
                text = stream.read(MAX_OUTPUT + 100).decode("utf-8", "replace")
        if timed_out:
            text += "\nExecution exceeded five seconds."
        elif not text and returncode:
            text = f"Python worker exited with status {returncode}."
        return returncode == 0, text


class OutputLimit(Exception):
    """Stop the worker when its text console exceeds its budget."""


class CappedOutput:
    def __init__(self, stream: IO[bytes]) -> None:
        self.stream = stream
        self.remaining = MAX_OUTPUT

    def write(self, text: str) -> int:
        data = text.encode("utf-8", "replace")
        self.stream.write(data[: self.remaining])
        if len(data) > self.remaining:
            self.remaining = 0
            raise OutputLimit
        self.remaining -= len(data)
        return len(text)

    def flush(self) -> None:
        self.stream.flush()


def execute_source(path: Path, output: Path) -> int:
    with output.open("wb", buffering=0) as stream:
        channel = CappedOutput(stream)
        console = cast(IO[str], channel)
        with redirect_stdout(console), redirect_stderr(console):
            try:
                sample = json.loads(path.read_text(encoding="utf-8"))
                validate_source(sample["source"])
                namespace: dict[str, Any] = {
                    "__name__": "__polymorph_sample__",
                    "__file__": "<polymorph source>",
                }
                exec(compile(sample["source"], "<polymorph source>", "exec"), namespace)
                result = namespace["analyze"](bytes.fromhex(sample["packet"]))
                if result is not None:
                    print(repr(result))
                return 0
            except OutputLimit:
                stream.write(b"\nOutput limit exceeded.\n")
            except Exception:
                try:
                    traceback.print_exc()
                except OutputLimit:
                    stream.write(b"\nOutput limit exceeded.\n")
    return 1


if __name__ == "__main__":
    raise SystemExit(execute_source(Path(sys.argv[1]), Path(sys.argv[2])))
