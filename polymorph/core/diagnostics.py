"""Redacted environment checks shared by the GUI and CLI."""

import importlib.metadata
import os
import platform
import subprocess
import sys
import tempfile

from polymorph import __version__
from polymorph.backends.wireshark import command, executable, interfaces


def diagnostics() -> dict[str, object]:
    result: dict[str, object] = {
        "Polymorph": __version__,
        "Python": platform.python_version(),
        "System": f"{platform.system()} {platform.machine()}",
        "Transparent interception": "Unavailable",
        "Local HTTP audit": "Authenticated IPv4 loopback reverse proxy",
    }
    if hasattr(os, "geteuid"):
        result["Elevated"] = os.geteuid() == 0
    elif sys.platform == "win32":
        import ctypes

        try:
            result["Elevated"] = bool(ctypes.windll.shell32.IsUserAnAdmin())
        except OSError:
            result["Elevated"] = "Could not determine"
    for package in (
        "PySide6-Essentials",
        "h11",
        "scapy",
        "construct",
        "NetfilterQueue",
        "pydivert",
    ):
        try:
            result[package] = importlib.metadata.version(package)
        except importlib.metadata.PackageNotFoundError:
            result[package] = "Unavailable"
    for tool in ("tshark", "dumpcap"):
        try:
            result[tool] = (
                (command(tool, "--version", timeout=5).splitlines() or ["Unknown"])[0]
                if executable(tool)
                else "Unavailable"
            )
        except (OSError, RuntimeError, subprocess.SubprocessError):
            result[tool] = "Installed; version check failed"
    if executable("dumpcap"):
        try:
            result["Capture interface count"] = len(interfaces())
            result["Capture permissions"] = (
                "Enumeration succeeded; opening an interface may still require permission"
            )
        except (OSError, RuntimeError, subprocess.SubprocessError):
            result["Capture permissions"] = (
                "Enumeration failed. Check dumpcap permissions or the Npcap installation."
            )
    else:
        result["Passive capture"] = "Requires Wireshark dumpcap"
    if os.name == "nt":
        result["Npcap"] = "Driver compatibility is checked by dumpcap when opening an interface"
    try:
        with tempfile.TemporaryFile() as handle:
            handle.write(b"polymorph")
        result["Temporary storage"] = "Writable"
    except OSError:
        result["Temporary storage"] = "Unavailable"
    return result
