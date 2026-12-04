import json
import subprocess
import tarfile
from pathlib import Path
from runpy import run_path
from zipfile import ZipFile

import pytest

release = run_path(str(Path(__file__).resolve().parents[1] / "packaging/release.py"))
COMMIT = "a" * 40


def build_plan(tmp_path, *, desktop=False):
    archives, reports, plan = (tmp_path / name for name in ("archives", "reports", "plan"))
    archives.mkdir()
    wheel_name, source_name = release["package_names"]()
    stem = source_name.removesuffix(".tar.gz")
    dist = f"{stem}.dist-info"
    with ZipFile(archives / wheel_name, "w") as wheel:
        wheel.writestr(
            f"{dist}/METADATA",
            f"Name: polymorph-studio\nVersion: {release['version']()}\nLicense-Expression: GPL-2.0-only\n",
        )
        wheel.writestr(f"{dist}/licenses/LICENSE", b"fixture")
        wheel.writestr("polymorph/gui/es.qm", b"fixture")
    with tarfile.open(archives / source_name, "w:gz") as source:
        for name in (
            "LICENSE",
            "pyproject.toml",
            "polymorph/gui/es.ts",
            "docs/network-audit.md",
            "docs/releases.md",
            "packaging/constraints.txt",
        ):
            source.addfile(tarfile.TarInfo(f"{stem}/{name}"))
    for name in release["ARCHIVES"]:
        archive = archives / name
        archive.write_bytes(name.encode())
        release["record_build"](archive, reports, COMMIT)
    release["prepare"](reports, plan, COMMIT, archives, desktop=desktop)
    return archives, reports, plan


def test_release_validates_version_commit_and_archive_digests(tmp_path):
    archives, reports, plan = build_plan(tmp_path)
    assert release["validate_tag"]("v" + release["version"]())
    with pytest.raises(ValueError, match="Tag"):
        release["validate_tag"]("v0.0.0")
    with pytest.raises(ValueError, match="different tag or commit"):
        release["verify"](archives, plan, "b" * 40)
    with pytest.raises(ValueError, match="Invalid native build report"):
        release["prepare"](reports, plan, "b" * 40, archives)
    verified = release["verify"](archives, plan, COMMIT)
    assert [path.name for path in verified] == [*release["package_names"](), "SHA256SUMS.txt"]
    verified[0].write_bytes(b"changed")
    with pytest.raises(ValueError, match="do not match"):
        release["verify"](archives, plan, COMMIT)


def test_release_notes_use_exact_version_and_verified_download_types():
    changelog = "# Changelog\n\n## 2.2.01\n\nOther\n\n## 2.2.0 — Desktop\n\nThis version\n\n## 2.1.0\nPrevious"
    notes = release["release_notes"](changelog, "2.2.0")
    assert "This version" in notes and "Other" not in notes and "Previous" not in notes
    assert "SHA256SUMS.txt" in notes and "desktop archives" not in notes
    desktop = release["release_notes"](changelog, "2.2.0", desktop=True)
    assert "Windows and Linux desktop archives" in desktop


@pytest.mark.parametrize("desktop", [False, True])
def test_release_publishes_only_after_github_reports_matching_assets(
    tmp_path, monkeypatch, desktop
):
    archives, _reports, plan = build_plan(tmp_path, desktop=desktop)
    expected = [
        *release["package_names"](),
        *(release["ARCHIVES"] if desktop else ()),
        "SHA256SUMS.txt",
    ]
    calls = []
    assets = []
    state = {"exists": False, "draft": False, "commit": COMMIT}

    def github(args, **_kwargs):
        command = args[1:3]
        calls.append(command)
        if command == ("release", "view"):
            output = json.dumps({"databaseId": 4, "isDraft": state["draft"]})
            return subprocess.CompletedProcess(args, 0 if state["exists"] else 1, output)
        if command == ("release", "create"):
            assert "--draft" in args and "--verify-tag" in args and "--generate-notes" in args
            assert args[args.index("--notes-file") + 1] == str(plan / "release-notes.md")
            state.update(exists=True, draft=True)
        if command == ("release", "upload"):
            assert "--clobber" not in args and state["draft"]
            for name in args[4:-2]:
                path = Path(name)
                assets.append(
                    {
                        "name": path.name,
                        "digest": "sha256:" + release["sha256"](path),
                        "state": "uploaded",
                    }
                )
        if command[0] == "api":
            if "/git/ref/tags/" in args[2]:
                return subprocess.CompletedProcess(
                    args, 0, json.dumps({"object": {"type": "tag", "sha": "c" * 40}})
                )
            if "/git/tags/" in args[2]:
                return subprocess.CompletedProcess(
                    args, 0, json.dumps({"object": {"type": "commit", "sha": state["commit"]}})
                )
            return subprocess.CompletedProcess(args, 0, json.dumps([assets]))
        if command == ("release", "edit"):
            assert [asset["name"] for asset in assets] == expected and "--draft=false" in args
            state["draft"] = False
        return subprocess.CompletedProcess(args, 0, "")

    monkeypatch.setattr(subprocess, "run", github)
    args = (archives, plan, "v" + release["version"](), "owner/repo", COMMIT)
    release["publish"](*args)
    assert not state["draft"] and [asset["name"] for asset in assets] == expected
    assert calls.count(("release", "upload")) == calls.count(("release", "edit")) == 1
    release["publish"](*args)
    assert calls.count(("release", "upload")) == calls.count(("release", "edit")) == 1

    assets[0]["digest"] = "sha256:" + "0" * 64
    with pytest.raises(ValueError, match="Existing release asset"):
        release["publish"](*args)
    assert calls.count(("release", "upload")) == calls.count(("release", "edit")) == 1
    state["commit"] = "b" * 40
    with pytest.raises(ValueError, match="no longer points"):
        release["publish"](*args)


def test_optional_native_upload_requires_original_approved_archives(tmp_path):
    archives, reports, plan = build_plan(tmp_path)
    (archives / release["ARCHIVES"][0]).write_bytes(b"changed")
    with pytest.raises(ValueError, match="verified native build"):
        release["prepare"](reports, plan, COMMIT, archives, desktop=True)
    assert len(release["verify"](archives, plan, COMMIT)) == 3


def test_release_rejects_bundled_qt_in_the_python_wheel(tmp_path):
    archives, _reports, _plan = build_plan(tmp_path)
    wheel_name, _ = release["package_names"]()
    with ZipFile(archives / wheel_name, "a") as wheel:
        wheel.writestr("polymorph/libQt6Core.so.6", b"fixture")
    with pytest.raises(ValueError, match="unexpected files"):
        release["check_packages"](archives)
