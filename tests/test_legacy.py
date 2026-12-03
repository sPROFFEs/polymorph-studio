import json

import pytest

from polymorph.converter import Converter
from polymorph.ftype import Ftype, Ttype
from polymorph.packet import Packet
from polymorph.template import Template
from polymorph.tfield import TField
from polymorph.tgenerator import TGenerator
from polymorph.tlayer import TLayer


def test_legacy_template_roundtrip_never_executes(tmp_path):
    path = tmp_path / "old.json"
    marker = tmp_path / "executed"
    source = f"open({str(marker)!r}, 'w').close()\ndef inspect_packet(packet):\n    return packet\n"
    template = Template("legacy", raw=b"\x01\x03hello")
    template.add_function("inspect_packet", source)
    template.write(path)
    loaded = Template(from_path=path)
    assert loaded.get_function_source("inspect_packet") == source
    with pytest.raises(PermissionError):
        loaded.get_function("inspect_packet")
    assert not marker.exists()
    data = json.loads(path.read_text())
    data.pop("FunctionFormat")
    data["Functions"]["inspect_packet"] = "212223"
    path.write_text(json.dumps(data))
    with pytest.warns(UserWarning, match="skipped"):
        assert not Template(from_path=path).function_names()
    data["layers"] = [
        {
            "name": "bad",
            "lslice": f"open({str(marker)!r}, 'w').close()",
            "fields": [],
            "structs": {},
        }
    ]
    path.write_text(json.dumps(data))
    with pytest.warns(UserWarning), pytest.raises(ValueError, match="slice"):
        Template(from_path=path)
    assert not marker.exists()


def test_construct_offsets_and_instance_state():
    raw = b"\x02\x02abab"
    template = Template("layout", raw=raw)
    layer = TLayer("raw", raw, slice(0, len(raw)))
    for name, span, kind in (
        ("len", slice(0, 1), Ftype.FT_INT_BE),
        ("body", slice(2, 4), Ftype.FT_BYTES),
    ):
        layer.addfield(
            TField(
                name,
                span,
                span.stop - span.start,
                raw,
                "",
                Ttype.FT_BYTES.value,
                0,
                layer,
                ftype=kind,
            )
        )
    layer.add_struct("body", ["len"], "this.len + 2", "this.len")
    template.addlayer(layer)
    first, second = Packet(template), Packet(template)
    first["RAW"]["body"] = b"xy"
    assert first.raw == b"\x02\x02abxy"
    assert second.raw == raw
    assert Converter().bin2raw(1, b"\x00", 1, 1) == b"\x01"


def test_legacy_generator_uses_physical_offsets(capture):
    template = next(TGenerator(capture))
    assert template["IP"]["len"].slice.start == 20
    assert template["UDP"]["dstport"].slice.start == 44
