import json
import subprocess
from pathlib import Path
from runpy import run_path

import pytest

release = run_path(str(Path(__file__).resolve().parents[1] / "packaging/release.py"))
COMMIT = "a" * 40


def build_plan(tmp_path):
    archives, reports, plan = (tmp_path / name for name in ("archives", "reports", "plan"))
    archives.mkdir()
    for name in release["ARCHIVES"]:
        archive = archives / name
        archive.write_bytes(name.encode())
        release["record_build"](archive, reports, COMMIT)
    release["prepare"](reports, plan, COMMIT)
    return archives, reports, plan


def test_release_validates_version_commit_and_archive_digests(tmp_path):
    archives, reports, plan = build_plan(tmp_path)
    assert release["validate_tag"]("v" + release["version"]())
    with pytest.raises(ValueError, match="Tag"):
        release["validate_tag"]("v0.0.0")
    with pytest.raises(ValueError, match="different tag or commit"):
        release["verify"](archives, plan, "b" * 40)
    with pytest.raises(ValueError, match="Invalid native build report"):
        release["prepare"](reports, plan, "b" * 40)
    verified = release["verify"](archives, plan, COMMIT)
    assert [path.name for path in verified] == [*release["ARCHIVES"], "SHA256SUMS.txt"]
    verified[0].write_bytes(b"changed")
    with pytest.raises(ValueError, match="do not match"):
        release["verify"](archives, plan, COMMIT)


def test_release_publishes_only_after_github_reports_matching_assets(tmp_path, monkeypatch):
    archives, _reports, plan = build_plan(tmp_path)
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
            assert len(assets) == 3 and "--draft=false" in args
            state["draft"] = False
        return subprocess.CompletedProcess(args, 0, "")

    monkeypatch.setattr(subprocess, "run", github)
    args = (archives, plan, "v" + release["version"](), "owner/repo", COMMIT)
    release["publish"](*args)
    assert not state["draft"] and len(assets) == 3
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
