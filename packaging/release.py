"""Generate and validate the metadata that ties native builds to a GitHub Release."""

import argparse
import hashlib
import json
import re
import subprocess
import tomllib
from pathlib import Path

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


def sha256(path: Path) -> str:
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def write_manifest(path: Path, hashes: dict[str, str]) -> None:
    path.write_text(
        "".join(f"{hashes[name]}  {name}\n" for name in ARCHIVES),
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


def prepare(input_dir: Path, output_dir: Path, commit: str) -> None:
    reports = []
    hashes = {}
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
        hashes[name] = data["sha256"]
        reports.append(data)
    output_dir.mkdir(parents=True, exist_ok=True)
    write_manifest(output_dir / "SHA256SUMS.txt", hashes)
    (output_dir / "native-builds.json").write_text(
        json.dumps({"tag": f"v{version()}", "commit": commit, "builds": reports}, indent=2) + "\n",
        encoding="utf-8",
    )


def verify(directory: Path, plan: Path, commit: str) -> list[Path]:
    release = json.loads((plan / "native-builds.json").read_text(encoding="utf-8"))
    if release.get("tag") != f"v{version()}" or release.get("commit") != commit:
        raise ValueError("The release plan belongs to a different tag or commit")
    paths = [directory / name for name in ARCHIVES]
    manifest = plan / "SHA256SUMS.txt"
    expected = manifest.read_text(encoding="ascii").splitlines()
    actual = [f"{sha256(path)}  {path.name}" for path in paths]
    if actual != expected:
        raise ValueError("The downloaded native archives do not match the verified build checksums")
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
    plan = commands.add_parser("prepare")
    plan.add_argument("input", type=Path)
    plan.add_argument("output", type=Path)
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
        if args.command != "version":
            commit = subprocess.run(
                ("git", "rev-parse", "HEAD"), cwd=ROOT, text=True, capture_output=True, check=True
            ).stdout.strip()
        if args.command == "version":
            print(validate_tag(args.tag) if args.tag else f"v{version()}")
        elif args.command == "record":
            record_build(args.archive, args.directory, commit)
        elif args.command == "prepare":
            prepare(args.input, args.output, commit)
        elif args.command == "verify":
            verify(args.directory, args.plan, commit)
        elif args.command == "publish":
            publish(args.directory, args.plan, args.tag, args.repository, commit)
    except subprocess.CalledProcessError as error:
        parser.exit(1, f"{error.stderr.strip()}\n")
    except (OSError, ValueError, RuntimeError) as error:
        parser.exit(1, f"{error}\n")


if __name__ == "__main__":
    main()
