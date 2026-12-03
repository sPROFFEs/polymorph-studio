# File from polymorph project
# Copyright (C) 2020 Santiago Hernandez Ramos <shramos@protonmail.com>
# For more information about the project: https://github.com/shramos/polymorph

from pathlib import Path

from polymorph.backends.capture import read_capture
from polymorph.core.decode import decode
from polymorph.backends.wireshark import display_matches
from polymorph.ftype import Ftype, Ttype
from polymorph.template import Template
from polymorph.tfield import TField
from polymorph.tlayer import TLayer


class TGenerator:
    """Generate classic templates using authoritative frame offsets."""

    def __init__(self, pcapfile, userfilter=None):
        path = Path(pcapfile)
        matches = display_matches(read_capture(path), userfilter) if userfilter else None
        self._frames = (frame for frame in read_capture(path)
                        if matches is None or frame.number in matches)

    def __iter__(self):
        return self

    def __next__(self):
        frame = next(self._frames)
        info = decode(frame)
        template = Template("Packet %s" % frame.number, raw=frame.data)
        for group in info.fields:
            if not group.span:
                continue
            layer = TLayer(group.name, frame.data, slice(group.span.start, group.span.end))
            for node in group.children:
                if node.span is None:
                    continue
                kind = {"uint": Ftype.FT_INT_BE, "hex": Ftype.FT_HEX,
                        "mac": Ftype.FT_ETHER, "ipv4": Ftype.FT_IPv4,
                        "ipv6": Ftype.FT_IPv6}.get(node.kind, Ftype.FT_BYTES)
                if node.mask:
                    kind = Ftype.FT_BIN_BE
                span = node.span
                name = node.name.split(".", 1)[-1]
                layer.addfield(TField(name, slice(span.start, span.end), span.size,
                                      frame.data, node.value, Ttype.FT_BYTES.value,
                                      node.mask or 0, layer, ftype=kind))
            template.addlayer(layer)
        template.name = "Template: " + " / ".join(template.layernames())
        return template
