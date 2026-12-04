import json
import sys

from polymorph.backends.wireshark import CaptureInterface
from polymorph.cli import main
from polymorph.core import diagnostics


def test_diagnostics_redacts_interface_names_and_configuration_path(tmp_path, monkeypatch, capsys):
    interfaces = (CaptureInterface("private-link", "private device"),)
    monkeypatch.setattr(diagnostics, "interfaces", lambda: interfaces)
    monkeypatch.setattr(diagnostics, "executable", lambda _: True)
    monkeypatch.setattr(diagnostics, "command", lambda tool, *_, **_options: f"{tool} 4.4.19")
    configuration = tmp_path / "private-config"
    redacted = diagnostics.diagnostics(configuration=configuration)
    assert redacted["Capture interface count"] == 1
    assert redacted["Configuration directory"] == "Directory has not been created"
    assert "private" not in json.dumps(redacted)
    assert redacted["Temporary storage"] == "Writable"

    configuration.mkdir()
    detailed = diagnostics.diagnostics(configuration=configuration, include_private=True)
    assert detailed["Configuration directory"] == "Available"
    assert detailed["Configuration path"] == str(configuration)
    assert detailed["Capture interfaces"] == [
        {"name": "private-link", "description": "private device"}
    ]

    monkeypatch.setattr(sys, "argv", ["polymorph", "doctor", "--include-interfaces"])
    assert main() == 0
    assert (
        json.loads(capsys.readouterr().out)["Capture interfaces"] == detailed["Capture interfaces"]
    )
