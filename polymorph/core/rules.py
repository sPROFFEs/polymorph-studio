"""Declarative, read-only capture classification rules."""

import json
import operator
from collections.abc import Callable, Iterable
from dataclasses import dataclass

from polymorph.core.editing import field_value
from polymorph.core.frames import Field
from polymorph.core.templates import fields_in, object_list, object_map, text_value

Values = dict[str, list[str | int]]
Condition = Callable[[Values], bool]
OPERATORS = {
    "eq": operator.eq,
    "ne": operator.ne,
    "gt": operator.gt,
    "ge": operator.ge,
    "lt": operator.lt,
    "le": operator.le,
}


@dataclass(frozen=True, slots=True)
class Rule:
    name: str
    priority: int
    enabled: bool
    match: Condition


def compile_rules(source: str) -> tuple[Rule, ...]:
    if len(source) > 1024 * 1024:
        raise ValueError("Rule set exceeds 1 MiB")
    try:
        document = object_map(json.loads(source), "Rule set")
    except RecursionError as error:
        raise ValueError("Rule set nesting exceeds the limit") from error
    if type(document.get("version")) is not int or document["version"] != 1:
        raise ValueError("Unsupported rule set version")
    records = object_list(document.get("rules"), "Rules")
    if len(records) > 128:
        raise ValueError("Too many rules")
    remaining = 1024
    names = set()

    def compile_condition(raw: object, depth: int) -> Condition:
        nonlocal remaining
        remaining -= 1
        if remaining < 0 or depth > 12:
            raise ValueError("Rule set has too many conditions or groups")
        node = object_map(raw, "Condition")
        if "all" in node or "any" in node:
            group = "all" if "all" in node else "any"
            if set(node) != {group}:
                raise ValueError("A group must contain a single all/any key")
            children = tuple(
                compile_condition(child, depth + 1)
                for child in object_list(node[group], "Conditions")
            )
            if not children:
                raise ValueError("Condition groups must contain at least one entry")
            quantifier = all if group == "all" else any
            return lambda values: quantifier(child(values) for child in children)
        name = text_value(node.get("field"), "rule field", 256)
        operation = text_value(node.get("op"), "rule operator", 32)
        target = node.get("value")
        if operation == "exists":
            return lambda values: bool(values.get(name))
        if not isinstance(target, (str, int)) or isinstance(target, bool):
            raise ValueError("Rule value must be text or an integer")
        if operation == "contains" and isinstance(target, str):
            return lambda values: any(
                isinstance(v, str) and target in v for v in values.get(name, ())
            )
        if operation not in OPERATORS or (type(target) is str and operation not in ("eq", "ne")):
            raise ValueError("Operator is unsupported for the selected value type")
        compare = OPERATORS[operation]
        return lambda values: any(
            type(v) is type(target) and compare(v, target) for v in values.get(name, ())
        )

    rules = []
    for value in records:
        rule = object_map(value, "Rule")
        name = text_value(rule.get("name"), "rule name", 128)
        priority = rule.get("priority", 0)
        enabled = rule.get("enabled", True)
        if name in names or type(priority) is not int or not -(1 << 31) <= priority < (1 << 31):
            raise ValueError(
                "Rule name must be unique and priority must be a signed 32-bit integer"
            )
        if not isinstance(enabled, bool):
            raise ValueError("Rule enabled flag must be boolean")
        rules.append(Rule(name, priority, enabled, compile_condition(rule.get("match"), 0)))
        names.add(name)
    return tuple(sorted(rules, key=lambda rule: -rule.priority))


def field_values(data: bytes, fields: Iterable[Field]) -> Values:
    values: Values = {}
    for field in fields_in(fields):
        value: str | int = field.value or field.label
        if field.span is not None and field.kind == "uint":
            value = int(field_value(field.span.read(data), field.kind, field.order, field.mask))
        values.setdefault(field.name, []).append(value)
    return values
