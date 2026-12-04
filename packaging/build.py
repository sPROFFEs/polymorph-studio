"""Build and smoke-test a native one-directory distribution."""

import argparse
import os
import platform
import shutil
import struct
import subprocess
import sys
import tempfile
from dataclasses import replace
from importlib.metadata import distribution
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DIST = ROOT / "dist"


def smoke(launcher: Path) -> None:
    from polymorph.backends.capture import export_capture, read_capture
    from polymorph.core.sessions import Entry, save_session

    with tempfile.TemporaryDirectory(prefix="polymorph-smoke-") as directory:
        environment = os.environ | {
            "QT_QPA_PLATFORM": "offscreen",
            "XDG_CONFIG_HOME": directory,
            "APPDATA": directory,
        }
        capture = Path(directory) / "smoke.pcap"
        frame = bytes.fromhex(
            "ffffffffffff02000000000108060001080006040001020000000001c000020a000000000000c0000201"
        )
        capture.write_bytes(
            struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
            + struct.pack("<IIII", 1740000000, 0, len(frame), len(frame))
            + frame
        )
        with_capture_metadata = Path(directory) / "smoke.pcapng"
        project = Path(directory) / "smoke.polymorph"
        (original,) = read_capture(capture)
        annotated = replace(
            original, capture=replace(original.capture, comments=("Archive smoke fixture",))
        )
        export_capture(with_capture_metadata, (annotated,))
        save_session(project, (Entry(annotated, comment="Smoke workspace note"),), {})
        for sample_capture in (capture, with_capture_metadata, project):
            subprocess.run(
                [str(launcher), "--smoke-test", str(sample_capture)],
                cwd=directory,
                env=environment,
                timeout=30,
                check=True,
            )
        sample = Path(directory) / "sample.json"
        result = Path(directory) / "output.txt"
        sample.write_text(
            '{"source":"def analyze(packet):\\n    return packet.hex()\\n","packet":"504d"}',
            encoding="utf-8",
        )
        subprocess.run(
            [str(launcher), "--function-worker", str(sample), str(result)],
            cwd=directory,
            env=environment,
            timeout=30,
            check=True,
        )
        if result.read_text(encoding="utf-8").strip() != "'504d'":
            raise RuntimeError("Frozen Python sample worker returned unexpected output")


def build() -> None:
    system = platform.system()
    if system not in ("Windows", "Linux") or platform.machine().lower() not in ("x86_64", "amd64"):
        raise RuntimeError("Build on a native Windows or Linux x86_64 host")
    name = f"Polymorph-{system}-x86_64"
    args = [
        sys.executable,
        "-m",
        "PyInstaller",
        "--noconfirm",
        "--clean",
        "--onedir",
        "--specpath",
        "build",
        "--name",
        name,
        "--add-data",
        f"{ROOT / 'polymorph' / 'gui' / 'es.qm'}:polymorph/gui",
        "--copy-metadata",
        "PySide6-Essentials",
        "--copy-metadata",
        "h11",
        "--exclude-module",
        "scapy",
    ]
    if system == "Windows":
        args.append("--windowed")
    subprocess.run([*args, "packaging/desktop.py"], cwd=ROOT, timeout=600, check=True)
    package = DIST / name
    docs = package / "licenses"
    docs.mkdir(exist_ok=True)
    shutil.copy2(ROOT / "LICENSE", docs / "Polymorph-GPL-2.0.txt")
    shutil.copy2(ROOT / "packaging" / "THIRD_PARTY.md", docs)
    http_parser = distribution("h11")
    license_path = next(path for path in http_parser.files or () if path.name == "LICENSE.txt")
    shutil.copy2(http_parser.locate_file(license_path), docs / "h11-MIT.txt")
    approved = ROOT / "packaging" / "redistribution"
    if os.environ.get("BINARY_REDISTRIBUTION") == "approved":
        if not approved.is_dir() or not any(path.is_file() for path in approved.rglob("*")):
            raise RuntimeError("The approved redistribution bundle needs license and notice files")
        shutil.copytree(approved, docs / "redistribution")
    for file in (
        "README.md",
        "LICENSE",
        "ROADMAP.md",
        "ARCHITECTURE.md",
        "CONTRIBUTING.md",
        "SECURITY.md",
        "CHANGELOG.md",
        "docs/api.md",
        "docs/http-audit.md",
        "docs/network-audit.md",
        "docs/releases.md",
        "docs/images/workspace.png",
        "docs/images/conversations.png",
        "docs/images/protocol-samples.png",
        "docs/images/capture-provenance.png",
        "docs/images/traffic-timeline.png",
        "docs/images/local-http-audit.png",
        "docs/images/neighbor-audit.png",
        "docs/images/provisioning-audit.png",
        "docs/images/byte-interpreter.png",
        "packaging/THIRD_PARTY.md",
    ):
        destination = package / file
        destination.parent.mkdir(exist_ok=True, parents=True)
        shutil.copy2(ROOT / file, destination)
    launcher_name = name + (".exe" if system == "Windows" else "")
    archives = DIST / "archives"
    archives.mkdir(exist_ok=True)
    archive = shutil.make_archive(
        str(archives / name),
        "zip" if system == "Windows" else "gztar",
        root_dir=DIST,
        base_dir=name,
    )
    with tempfile.TemporaryDirectory(prefix="polymorph-archive-") as directory:
        if system == "Windows":
            shutil.unpack_archive(archive, directory, "zip")
        else:
            import tarfile

            with tarfile.open(archive, "r:gz") as bundle:
                bundle.extractall(directory, filter="data")
        extracted = Path(directory) / name
        translation = extracted / "_internal" / "polymorph" / "gui" / "es.qm"
        if not translation.is_file():
            raise RuntimeError("The archived Spanish translation is missing")
        if not (extracted / "licenses" / "h11-MIT.txt").is_file():
            raise RuntimeError("The archived h11 license is missing")
        if not (extracted / "docs" / "images" / "provisioning-audit.png").is_file():
            raise RuntimeError("The archived provisioning audit screenshot is missing")
        smoke(extracted / launcher_name)
    print(archive)


def manifest(directory: Path) -> None:
    from release import ARCHIVES, sha256, write_manifest

    write_manifest(
        directory / "SHA256SUMS.txt", {name: sha256(directory / name) for name in ARCHIVES}
    )


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--manifest", type=Path)
    args = parser.parse_args()
    if args.manifest:
        manifest(args.manifest)
    else:
        build()


if __name__ == "__main__":
    main()
