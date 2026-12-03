"""Bounded integer expressions for legacy and declarative packet templates."""

import ast
import operator
import re
from collections.abc import Callable

OPERATIONS: dict[type[ast.operator], Callable[[int, int], int]] = {
    ast.Add: operator.add,
    ast.Sub: operator.sub,
    ast.Mult: operator.mul,
    ast.FloorDiv: operator.floordiv,
    ast.Mod: operator.mod,
}
LIMIT = (1 << 64) - 1


def _parse_integer_expression(source: int | str) -> ast.Expression:
    if type(source) is int:
        source = str(source)
    if not isinstance(source, str) or not source or len(source) > 512:
        raise ValueError("Invalid integer expression")
    # Legacy layouts use this.field and this.field.with.dots for dependencies.
    source = re.sub(
        r"\bthis\.([a-zA-Z_][\w.]*)", lambda match: match.group(1).replace(".", "_"), source
    )
    try:
        tree = ast.parse(source.strip(), mode="eval")
    except (SyntaxError, ValueError, RecursionError) as error:
        raise ValueError("Invalid integer expression syntax") from error
    if sum(1 for _ in ast.walk(tree)) > 72:
        raise ValueError("Integer expression is too complex")
    return tree


def rename_reference(source: str, old: str, new: str) -> str:
    """Replace a whole identifier in a declarative expression."""
    parsed = _parse_integer_expression(source)
    references = [
        node for node in ast.walk(parsed) if isinstance(node, ast.Name) and node.id == old
    ]
    if not references:
        return source
    for node in references:
        node.id = new
    return ast.unparse(parsed)


def integer_expression(
    source: int | str, dependencies: set[str]
) -> Callable[[dict[str, int]], int]:
    tree = _parse_integer_expression(source)

    def build(node: ast.AST) -> Callable[[dict[str, int]], int]:
        if isinstance(node, ast.Constant) and type(node.value) is int and abs(node.value) <= LIMIT:
            value: int = node.value
            return lambda _values: value
        if isinstance(node, ast.Name) and node.id in dependencies:
            name = node.id
            return lambda values: values[name]
        if isinstance(node, ast.UnaryOp) and isinstance(node.op, (ast.UAdd, ast.USub)):
            operand = build(node.operand)
            sign = -1 if isinstance(node.op, ast.USub) else 1
            return lambda values: sign * operand(values)
        if isinstance(node, ast.BinOp) and type(node.op) in OPERATIONS:
            operation = OPERATIONS[type(node.op)]
            left, right = build(node.left), build(node.right)

            def calculate(values: dict[str, int]) -> int:
                try:
                    result = operation(left(values), right(values))
                except ZeroDivisionError as error:
                    raise ValueError("Division by zero in layout") from error
                if abs(result) > LIMIT:
                    raise ValueError("Integer expression exceeds its bound")
                return result

            return calculate
        raise ValueError("Only declared integer fields and bounded arithmetic are allowed")

    return build(tree.body)
