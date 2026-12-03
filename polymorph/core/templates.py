"""Versioned declarative protocol definitions and bounded dynamic layouts."""

import codecs
import json
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass
from typing import cast

from polymorph.core.editing import field_value, mask_shift
from polymorph.core.expressions import integer_expression, rename_reference
from polymorph.core.frames import MAX_FRAME, ByteOrder, Field, Span

MAX_LAYOUT_FIELDS = 1024
MAX_RESOLVED_BYTES = 8 * MAX_FRAME
KINDS = ("uint", "bytes", "hex", "text", "ipv4", "ipv6", "mac")


def object_map(value: object, label: str) -> dict[str, object]:
    if not isinstance(value, dict) or any(not isinstance(key, str) for key in value):
        raise ValueError(f"{label} must be an object")
    return cast(dict[str, object], value)


def object_list(value: object, label: str) -> list[object]:
    if not isinstance(value, list):
        raise ValueError(f"{label} must be a list")
    return cast(list[object], value)


def text_value(value: object, label: str, limit: int = 1024) -> str:
    if not isinstance(value, str) or not value.strip() or len(value) > limit:
        raise ValueError(f"Invalid {label}")
    return value


def expression(value: object, names: set[str]) -> Callable[[dict[str, int]], int]:
    if type(value) is int or isinstance(value, str):
        return integer_expression(value, names)
    raise ValueError("Offset and size must be an integer or integer expression")


@dataclass(frozen=True, slots=True)
class Definition:
    layer: str
    name: str
    kind: str
    order: ByteOrder
    offset: Callable[[dict[str, int]], int]
    length: Callable[[dict[str, int]], int]
    mask: int | None
    choices: Mapping[str, str]
    layer_index: int = 0


@dataclass(frozen=True, slots=True)
class ProtocolTemplate:
    name: str
    fields: tuple[Definition, ...]

    @classmethod
    def from_json(cls, source: str) -> "ProtocolTemplate":
        if len(source) > 1024 * 1024:
            raise ValueError("Protocol definition exceeds 1 MiB")
        try:
            document = object_map(json.loads(source), "Protocol definition")
        except RecursionError as error:
            raise ValueError("Protocol definition nesting exceeds the limit") from error
        if type(document.get("version")) is not int or document["version"] != 1:
            raise ValueError("Unsupported protocol definition version")
        names: set[str] = set()
        numeric: set[str] = set()
        fields: list[Definition] = []
        layers = object_list(document.get("layers"), "Layers")
        if len(layers) > 128:
            raise ValueError("Too many layers")
        for layer_index, raw_layer in enumerate(layers):
            layer = object_map(raw_layer, "Layer")
            layer_name = text_value(layer.get("name"), "layer name", 128)
            for raw_field in object_list(layer.get("fields"), "Fields"):
                if len(fields) >= MAX_LAYOUT_FIELDS:
                    raise ValueError("Too many template fields")
                spec = object_map(raw_field, "Field")
                name = text_value(spec.get("name"), "field name", 128)
                if not name.isidentifier() or name.startswith("_") or name in names:
                    raise ValueError(f"Field {name!r} must be a unique identifier")
                kind = text_value(spec.get("type", "bytes"), "field type")
                if kind not in KINDS:
                    raise ValueError(f"Unknown field type {kind!r}")
                order = spec.get("endian", "big")
                if order not in ("big", "little"):
                    raise ValueError("Endianness must be big or little")
                mask = spec.get("mask")
                if isinstance(mask, str):
                    mask = int(mask, 0)
                if mask is not None and (
                    type(mask) is not int or not 1 <= mask < 1 << 64 or kind != "uint"
                ):
                    raise ValueError("Mask requires an unsigned integer field")
                choices = {
                    key: text_value(value, "enumeration label")
                    for key, value in object_map(spec.get("enum", {}), "Enumeration").items()
                }
                if choices and (
                    kind != "uint"
                    or any(
                        not key.isascii() or not key.isdecimal() or len(key) > 20 for key in choices
                    )
                ):
                    raise ValueError("Enumerations require unsigned integer keys")
                fields.append(
                    Definition(
                        layer_name,
                        name,
                        kind,
                        cast(ByteOrder, order),
                        expression(spec.get("offset"), numeric),
                        expression(spec.get("size"), numeric),
                        mask,
                        choices,
                        layer_index,
                    )
                )
                names.add(name)
                if kind == "uint":
                    numeric.add(name)
        return cls(text_value(document.get("name"), "template name"), tuple(fields))

    def apply(self, data: bytes, *, preview_bytes: int | None = None) -> tuple[Field, ...]:
        """Resolve the layout against a frame, optionally clipping large display values."""
        if preview_bytes is not None and preview_bytes < 1:
            raise ValueError("Preview length must be positive")
        values: dict[str, int] = {}
        fields: dict[tuple[int, str], list[Field]] = {}
        total = 0
        for definition in self.fields:
            start, size = definition.offset(values), definition.length(values)
            if not 0 <= start <= start + size <= min(MAX_FRAME, len(data)):
                raise ValueError(
                    f"{definition.name}: computed range {start}..{start + size} is outside the buffer"
                )
            if definition.kind == "uint" and not 1 <= size <= 8:
                raise ValueError(f"{definition.name}: integers require 1–8 bytes")
            if definition.kind == "mac" and size != 6:
                raise ValueError(f"{definition.name}: MAC addresses require six bytes")
            total += size
            if total > MAX_RESOLVED_BYTES:
                raise ValueError("Resolved template exceeds the aggregate field-size limit")
            span = Span(start, size)
            if definition.mask is not None:
                mask_shift(definition.mask, size)
            display = _display_value(definition, span, data, preview_bytes)
            if definition.kind == "uint":
                values[definition.name] = int(display)
            choice = definition.choices.get(display)
            if choice:
                display = f"{display} ({choice})"
            fields.setdefault((definition.layer_index, definition.layer), []).append(
                Field(
                    definition.name,
                    definition.name,
                    display,
                    span,
                    definition.kind,
                    definition.order,
                    definition.mask,
                    choices=tuple((int(key), label) for key, label in definition.choices.items()),
                )
            )
        return tuple(
            Field(key, key, children=tuple(children)) for (_, key), children in fields.items()
        )


def _display_value(definition: Definition, span: Span, data: bytes, limit: int | None) -> str:
    try:
        if limit is not None and span.size > limit and definition.kind in ("bytes", "hex", "text"):
            sample = data[span.start : span.start + limit]
            if definition.kind == "text":
                # Validate the entire field while allowing the display cut to split a code point.
                decoder = codecs.getincrementaldecoder("utf-8")()
                display = decoder.decode(sample)
                for start in range(span.start + limit, span.end, 4096):
                    decoder.decode(data[start : min(start + 4096, span.end)])
                decoder.decode(b"", final=True)
            else:
                display = field_value(sample, definition.kind, definition.order, definition.mask)
            return display + " …"
        return field_value(span.read(data), definition.kind, definition.order, definition.mask)
    except ValueError as error:
        raise ValueError(f"{definition.name}: {error}") from error


def update_field_references(document: object, old: str, new: str) -> None:
    """Update dependent expressions after the caller has renamed a field."""
    if old == new:
        return
    root = object_map(document, "Protocol definition")
    for raw_layer in object_list(root.get("layers"), "Layers"):
        layer = object_map(raw_layer, "Layer")
        for raw_field in object_list(layer.get("fields"), "Fields"):
            field = object_map(raw_field, "Field")
            for key in ("offset", "size"):
                value = field.get(key)
                if isinstance(value, str):
                    field[key] = rename_reference(value, old, new)


def fields_in(nodes: Iterable[Field]) -> Iterable[Field]:
    for node in nodes:
        yield node
        yield from fields_in(node.children)


def from_fields(name: str, layers: Iterable[Field]) -> str:
    seen: set[str] = set()
    groups = []
    for layer in layers:
        items = []
        for field in fields_in(layer.children or (layer,)):
            if field.span is None or field.children:
                continue
            key = "".join(char if char.isalnum() else "_" for char in "f_" + field.name)
            while key in seen:
                key += "_"
            seen.add(key)
            kind = "uint" if field.mask else field.kind
            record: dict[str, object] = dict(
                name=key,
                offset=field.span.start,
                size=field.span.size,
                type=kind,
                endian=field.order,
            )
            if field.mask:
                record["mask"] = hex(field.mask)
            items.append(record)
        if items:
            groups.append(dict(name=layer.label, fields=items))
    return json.dumps(dict(version=1, name=name, layers=groups), ensure_ascii=False, indent=2)


def import_classic(source: str) -> str:
    """Convert classic layout JSON using data only; function records are ignored."""
    import re

    if len(source) > 1024 * 1024:
        raise ValueError("Classic template exceeds 1 MiB")
    try:
        document = object_map(json.loads(source), "Classic template")
    except RecursionError as error:
        raise ValueError("Classic template nesting exceeds the limit") from error
    groups = []
    identifiers: set[str] = set()
    for raw_layer in object_list(document.get("layers"), "Classic layers"):
        layer = object_map(raw_layer, "Layer")
        label = text_value(layer.get("name"), "layer name", 128)
        specs: dict[str, dict[str, object]] = {}
        aliases: dict[str, str] = {}
        structures = object_map(layer.get("structs", {}), "Structures")
        for raw_field in object_list(layer.get("fields"), "Classic fields"):
            field = object_map(raw_field, "Field")
            name = text_value(field.get("name"), "field name", 128)
            if name in specs:
                raise ValueError(f"Duplicate classic field {name!r}")
            slice_text = text_value(field.get("slice"), "field slice", 80)
            match = re.fullmatch(
                r"slice\(\s*(\d{1,8})\s*,\s*(\d{1,8})\s*,\s*(?:None|1)\s*\)", slice_text
            )
            if not match:
                raise ValueError(f"{name}: expected a contiguous classic slice")
            start, end = map(int, match.groups())
            if not 0 <= start <= end <= MAX_FRAME:
                raise ValueError(f"{name}: classic slice exceeds the supported range")
            key = "".join(char if char.isalnum() else "_" for char in f"f_{label}_{name}")
            while key in identifiers:
                key += "_"
            identifiers.add(key)
            aliases[name] = key
            old_type = field.get("type")
            if type(old_type) is not int:
                raise ValueError(f"{name}: invalid classic field type")
            kind = {
                0: "uint",
                1: "uint",
                2: "text",
                4: "uint",
                5: "uint",
                6: "hex",
                7: "mac",
                8: "ipv4",
                9: "ipv6",
            }.get(old_type, "bytes")
            item: dict[str, object] = dict(
                name=key,
                offset=start,
                size=end - start,
                type=kind,
                endian="little" if old_type in (1, 5) else "big",
            )
            if old_type in (4, 5):
                item["mask"] = field.get("mask")
            specs[name] = item

        def substitute(match: re.Match[str]) -> str:
            reference = match.group(1).replace(".", "_")
            candidates = [
                alias for name, alias in aliases.items() if name.replace(".", "_") == reference
            ]
            if len(candidates) != 1:
                raise ValueError(f"Unknown or ambiguous classic layout dependency {reference}")
            return candidates[0]

        ordered: list[dict[str, object]] = []
        pending = specs.copy()
        while pending:
            before = len(pending)
            for name in tuple(pending):
                if name in structures:
                    structure = object_map(structures[name], "Structure")
                    deps = object_list(structure.get("fdeps"), "Structure dependencies")
                    if any(not isinstance(dep, str) or dep not in specs for dep in deps):
                        raise ValueError(f"{name}: missing classic layout dependency")
                    if any(isinstance(dep, str) and dep in pending for dep in deps):
                        continue
                    for old_key, new_key in (("sb", "offset"), ("exp", "size")):
                        expr = text_value(structure.get(old_key), "structure expression", 512)
                        pending[name][new_key] = re.sub(
                            r"\bthis\.([a-zA-Z_][\w.]*)", substitute, expr
                        )
                ordered.append(pending.pop(name))
            if len(pending) == before:
                raise ValueError("Cycle in classic template layout")
        groups.append(dict(name=label, fields=ordered))
    output = json.dumps(
        dict(version=1, name=text_value(document.get("Name"), "template name"), layers=groups),
        ensure_ascii=False,
        indent=2,
    )
    ProtocolTemplate.from_json(output)
    return output
