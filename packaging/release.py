"""Validate installable packages, native builds and their GitHub Release assets."""

import argparse
import hashlib
import json
import re
import subprocess
import tarfile
import tomllib
from email import policy
from email.parser import BytesParser
from pathlib import Path
from zipfile import BadZipFile, ZipFile

ROOT = Path(__file__).resolve().parents[1]
ARCHIVES = ("Polymorph-Linux-x86_64.tar.gz", "Polymorph-Windows-x86_64.zip")
VERSION_PATTERN = re.compile(r"(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)")
HEX_DIGEST = re.compile(r"[a-f0-9]{64}")


def version() -> str:
    value = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))["project"][
        "version"
    ]
    if not VERSION_PATTERN.fullmatch(value):
        raise ValueError(f"{value!r} is not a stable version")
    return value


def validate_tag(tag: str) -> str:
    expected = f"v{version()}"
    if tag != expected:
        raise ValueError(f"Tag {tag!r} must match package version {expected}")
    return expected


def package_names() -> tuple[str, str]:
    name = f"polymorph_studio-{version()}"
    return f"{name}-py3-none-any.whl", f"{name}.tar.gz"


def check_packages(directory: Path) -> None:
    wheel_name, source_name = package_names()
    stem = source_name.removesuffix(".tar.gz")
    dist = f"{stem}.dist-info"
    with ZipFile(directory / wheel_name) as wheel:
        names = set(wheel.namelist())
        required = {f"{dist}/METADATA", f"{dist}/licenses/LICENSE", "polymorph/gui/es.qm"}
        if not required <= names or any(
            not name.startswith(("polymorph/", f"{dist}/"))
            or (
                name.startswith("polymorph/")
                and (
                    name.startswith("polymorph/spoofs/")
                    or Path(name).suffix not in {".py", ".ts", ".qm"}
                )
            )
            for name in names
        ):
            raise ValueError(
                "The installable wheel contains unexpected files or lacks required resources"
            )
        metadata = BytesParser(policy=policy.default).parsebytes(wheel.read(f"{dist}/METADATA"))
        if (
            metadata["Name"] != "polymorph-studio"
            or metadata["Version"] != version()
            or metadata["License-Expression"] != "GPL-2.0-only"
        ):
            raise ValueError("The wheel metadata does not match the release version")
    with tarfile.open(directory / source_name, "r:gz") as source:
        names = {member.name for member in source}
        required = {
            f"{stem}/LICENSE",
            f"{stem}/pyproject.toml",
            f"{stem}/polymorph/gui/es.ts",
            f"{stem}/docs/network-audit.md",
            f"{stem}/docs/releases.md",
            f"{stem}/packaging/constraints.txt",
        }
        excluded = (f"{stem}/packaging/redistribution/", f"{stem}/polymorph/spoofs/")
        if not required <= names or any(name.startswith(excluded) for name in names):
            raise ValueError(
                "The source archive lacks build materials or contains redistribution files"
            )


def sha256(path: Path) -> str:
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def write_manifest(path: Path, hashes: dict[str, str]) -> None:
    path.write_text(
        "".join(f"{digest}  {name}\n" for name, digest in hashes.items()),
        encoding="ascii",
        newline="\n",
    )


def record_build(archive: Path, directory: Path, commit: str) -> None:
    if archive.name not in ARCHIVES:
        raise ValueError(f"Unexpected native archive {archive.name}")
    directory.mkdir(parents=True, exist_ok=True)
    data = {
        "version": version(),
        "commit": commit,
        "archive": archive.name,
        "size": archive.stat().st_size,
        "sha256": sha256(archive),
    }
    (directory / f"{archive.name}.json").write_text(
        json.dumps(data, indent=2) + "\n", encoding="utf-8"
    )


def release_notes(changelog: str, package_version: str, *, desktop: bool = False) -> str:
    heading = f"## {package_version}"
    changes = []
    selected = False
    for line in changelog.splitlines():
        if line.startswith("## "):
            if selected:
                break
            selected = line == heading or line.startswith(heading + " ")
        elif selected:
            changes.append(line)
    summary = "\n".join(changes).strip()
    downloads = (
        "Install the wheel with the `gui` extra using Python 3.11–3.13, or download the source archive. "
        "Use `SHA256SUMS.txt` to verify the downloads."
    )
    if desktop:
        downloads += " Windows and Linux desktop archives include the runtime."
    return "\n\n".join(part for part in (summary, "## Downloads", downloads) if part) + "\n"


def prepare(
    input_dir: Path, output_dir: Path, commit: str, directory: Path, *, desktop: bool = False
) -> None:
    check_packages(directory)
    assets = {name: sha256(directory / name) for name in package_names()}
    reports = []
    for name in ARCHIVES:
        data = json.loads((input_dir / f"{name}.json").read_text(encoding="utf-8"))
        if (
            data.get("archive") != name
            or data.get("version") != version()
            or data.get("commit") != commit
            or type(data.get("size")) is not int
            or data["size"] <= 0
            or not isinstance(data.get("sha256"), str)
            or not HEX_DIGEST.fullmatch(data["sha256"])
        ):
            raise ValueError(f"Invalid native build report for {name}")
        if desktop:
            asset = directory / name
            if asset.stat().st_size != data["size"] or sha256(asset) != data["sha256"]:
                raise ValueError(f"{name} does not match the verified native build")
            assets[name] = data["sha256"]
        reports.append(data)
    output_dir.mkdir(parents=True, exist_ok=True)
    write_manifest(output_dir / "SHA256SUMS.txt", assets)
    identity = {"tag": f"v{version()}", "commit": commit}
    (output_dir / "release-assets.json").write_text(
        json.dumps({**identity, "assets": assets}, indent=2) + "\n", encoding="utf-8"
    )
    (output_dir / "native-builds.json").write_text(
        json.dumps({**identity, "builds": reports}, indent=2) + "\n",
        encoding="utf-8",
    )
    changelog = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
    (output_dir / "release-notes.md").write_text(
        release_notes(changelog, version(), desktop=desktop), encoding="utf-8"
    )


def verify(directory: Path, plan: Path, commit: str) -> list[Path]:
    release = json.loads((plan / "release-assets.json").read_text(encoding="utf-8"))
    if release.get("tag") != f"v{version()}" or release.get("commit") != commit:
        raise ValueError("The release plan belongs to a different tag or commit")
    packages = package_names()
    assets = release.get("assets")
    if not isinstance(assets, dict) or set(assets) not in (set(packages), {*packages, *ARCHIVES}):
        raise ValueError("The release plan has an unexpected set of assets")
    names = [name for name in (*packages, *ARCHIVES) if name in assets]
    paths = [directory / name for name in names]
    manifest = plan / "SHA256SUMS.txt"
    expected = manifest.read_text(encoding="ascii").splitlines()
    actual = {path.name: sha256(path) for path in paths}
    if actual != assets or [f"{digest}  {name}" for name, digest in actual.items()] != expected:
        raise ValueError("The downloaded release files do not match the verified checksums")
    return [*paths, manifest]


def missing_assets(paths: list[Path], assets: list[dict[str, object]]) -> list[Path]:
    known = {item["name"]: item for item in assets}
    missing = []
    for path in paths:
        asset = known.get(path.name)
        if asset is None:
            missing.append(path)
        elif asset.get("state") != "uploaded" or asset.get("digest") != f"sha256:{sha256(path)}":
            raise ValueError(f"Existing release asset {path.name} differs from the verified file")
    return missing


def publish(directory: Path, plan: Path, tag: str, repository: str, commit: str) -> None:
    validate_tag(tag)
    paths = verify(directory, plan, commit)
    title = f"Polymorph {tag}"

    def gh(*args: str, check: bool = True) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            ("gh", *args), text=True, capture_output=True, check=check, timeout=600
        )

    def check_remote_tag() -> None:
        target = json.loads(gh("api", f"repos/{repository}/git/ref/tags/{tag}").stdout)["object"]
        while target["type"] == "tag":
            target = json.loads(gh("api", f"repos/{repository}/git/tags/{target['sha']}").stdout)[
                "object"
            ]
        if target["type"] != "commit" or target["sha"] != commit:
            raise ValueError(f"{tag} no longer points to the verified commit")

    def metadata(*, check: bool = True) -> subprocess.CompletedProcess[str]:
        return gh(
            "release",
            "view",
            tag,
            "--repo",
            repository,
            "--json",
            "databaseId,isDraft",
            check=check,
        )

    check_remote_tag()
    viewed = metadata(check=False)
    if viewed.returncode != 0:
        gh(
            "release",
            "create",
            tag,
            "--repo",
            repository,
            "--verify-tag",
            "--draft",
            "--generate-notes",
            "--notes-file",
            str(plan / "release-notes.md"),
            "--title",
            title,
        )
        viewed = metadata()
    release = json.loads(viewed.stdout)
    endpoint = f"repos/{repository}/releases/{release['databaseId']}/assets"

    def assets() -> list[dict[str, object]]:
        pages = json.loads(gh("api", endpoint, "--paginate", "--slurp").stdout)
        return [asset for page in pages for asset in page]

    remaining = missing_assets(paths, assets())
    if remaining:
        gh("release", "upload", tag, *(str(path) for path in remaining), "--repo", repository)
    if missing_assets(paths, assets()):
        raise RuntimeError("The GitHub Release is missing verified assets")
    if release["isDraft"]:
        check_remote_tag()
        gh("release", "edit", tag, "--repo", repository, "--draft=false")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    candidate = commands.add_parser("version")
    candidate.add_argument("--tag")
    build = commands.add_parser("record")
    build.add_argument("archive", type=Path)
    build.add_argument("directory", type=Path)
    packages = commands.add_parser("verify-packages")
    packages.add_argument("directory", type=Path)
    plan = commands.add_parser("prepare")
    plan.add_argument("input", type=Path)
    plan.add_argument("output", type=Path)
    plan.add_argument("directory", type=Path)
    plan.add_argument("--desktop", action="store_true")
    check = commands.add_parser("verify")
    check.add_argument("directory", type=Path)
    check.add_argument("plan", type=Path)
    release = commands.add_parser("publish")
    release.add_argument("directory", type=Path)
    release.add_argument("plan", type=Path)
    release.add_argument("tag")
    release.add_argument("repository")
    args = parser.parse_args()
    try:
        if args.command not in ("version", "verify-packages"):
            commit = subprocess.run(
                ("git", "rev-parse", "HEAD"), cwd=ROOT, text=True, capture_output=True, check=True
            ).stdout.strip()
        if args.command == "version":
            print(validate_tag(args.tag) if args.tag else f"v{version()}")
        elif args.command == "record":
            record_build(args.archive, args.directory, commit)
        elif args.command == "verify-packages":
            check_packages(args.directory)
        elif args.command == "prepare":
            prepare(args.input, args.output, commit, args.directory, desktop=args.desktop)
        elif args.command == "verify":
            verify(args.directory, args.plan, commit)
        elif args.command == "publish":
            publish(args.directory, args.plan, args.tag, args.repository, commit)
    except subprocess.CalledProcessError as error:
        parser.exit(1, f"{error.stderr.strip()}\n")
    except (OSError, ValueError, RuntimeError, BadZipFile, tarfile.TarError) as error:
        parser.exit(1, f"{error}\n")


if __name__ == "__main__":
    main()
