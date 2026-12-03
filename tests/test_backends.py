import os

import pytest

from polymorph.backends.wireshark import PassiveCapture, display_matches, dissect, executable
from polymorph.core.templates import fields_in


@pytest.mark.skipif(executable("tshark") is None, reason="TShark unavailable")
def test_tshark_filtering_and_pdml(frames):
    matches = display_matches(frames, "udp.dstport == 8000")
    assert matches == {1}
    with pytest.raises(RuntimeError, match="tshark"):
        display_matches(frames, "udp.dstport ==")
    details = list(fields_in(dissect(frames[0])))
    node = next(node for node in details if node.name == "udp.dstport")
    assert node.span is not None and node.span.start == 44


@pytest.mark.skipif(os.name == "nt", reason="Uses a local POSIX helper script")
def test_passive_capture_reaps_helper(monkeypatch, tmp_path, capture):
    tool = tmp_path / "dumpcap"
    tool.write_text(
        "#!/usr/bin/env python3\n"
        "import pathlib, sys, time\n"
        "if '-D' in sys.argv:\n"
        "    print('1. sample (Synthetic fixture)')\n"
        "else:\n"
        f"    sys.stdout.buffer.write(pathlib.Path({str(capture)!r}).read_bytes())\n"
        "    sys.stdout.buffer.flush()\n"
        "    time.sleep(20)\n"
    )
    tool.chmod(0o755)
    monkeypatch.setattr("polymorph.backends.wireshark.executable", lambda _: str(tool))
    runner = PassiveCapture(("sample",), "udp")
    result = []

    def on_frame(frame):
        result.append(frame)
        runner.stop()

    runner.run(on_frame)
    assert [frame.number for frame in result] == [1]
    assert runner.process is None


@pytest.mark.skipif(os.name == "nt", reason="Uses a local POSIX helper script")
def test_capture_permission_failure_is_reported(monkeypatch, tmp_path):
    tool = tmp_path / "dumpcap"
    tool.write_text(
        "#!/usr/bin/env python3\n"
        "import sys\n"
        "if '-D' in sys.argv:\n"
        "    print('1. sample')\n"
        "else:\n"
        "    sys.stderr.write('Permission denied opening sample interface\\n')\n"
        "    sys.exit(1)\n"
    )
    tool.chmod(0o755)
    monkeypatch.setattr("polymorph.backends.wireshark.executable", lambda _: str(tool))
    runner = PassiveCapture(("sample",), "udp")
    with pytest.raises(RuntimeError, match="Permission denied"):
        runner.run(lambda _: pytest.fail("The helper cannot produce a frame without permissions."))
    assert runner.process is None
