# File from polymorph project
# Copyright (C) 2020 Santiago Hernandez Ramos <shramos@protonmail.com>
# For more information about the project: https://github.com/shramos/polymorph

from polymorph.converter import Converter


class Packet:
    """Template-backed offline working copy, with packet-relative offsets."""

    def __init__(self, template):
        self.raw = bytes(template.raw or b"")
        self._layers = {layer.name: PacketLayer(layer, self) for layer in template.layers}
        self.drop = False
        self.rec_chksums = True

    def __getitem__(self, item):
        return self._layers[item]

    def __len__(self):
        return len(self.raw)

    def get_payload(self):
        return self.raw

    def set_payload(self, payload):
        self.raw = bytes(payload)

    def global_var(self, name, default):
        if not isinstance(name, str) or not name.isidentifier() or name.startswith("_"):
            raise ValueError("Invalid variable name")
        if not hasattr(self, name):
            setattr(self, name, default)

    def insert(self, index1, index2, value):
        if not isinstance(value, bytes) or not 0 <= index1 <= index2 <= len(self.raw):
            raise ValueError("Invalid byte replacement")
        self.raw = self.raw[:index1] + value + self.raw[index2:]


class PacketLayer:
    def __init__(self, tlayer, packet):
        self._tlayer = tlayer
        self._packet = packet
        self._cv = Converter()

    def _value(self, name):
        raw = self._packet.raw
        field = self._tlayer[name]
        if field is None:
            raise KeyError(name)
        if self._tlayer.is_struct(name):
            parsed = self._tlayer.get_structs()[name].parse(raw)
            return field, parsed["_field_offset"], parsed[name]
        if field.slice.stop > len(raw):
            raise ValueError("Field exceeds the packet buffer")
        return field, field.slice.start, raw[field.slice]

    def __getitem__(self, item):
        field, _, value = self._value(item)
        return self._cv.get_frepr(field.type, value, len(value), field.mask, item)

    def __setitem__(self, key, value):
        field, start, old = self._value(key)
        new = self._cv.get_fraw(value, field.type, old, len(old), field.mask, key)
        if len(new) != len(old):
            raise ValueError("Use insert() for explicit length changes")
        self._packet.insert(start, start + len(old), new)

    def __len__(self):
        return max(0, min(len(self._packet), self.slice.stop) - self.slice.start)

    @property
    def slice(self):
        return self._tlayer.slice
