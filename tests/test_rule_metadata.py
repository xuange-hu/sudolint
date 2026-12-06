"""Rule metadata contract: why is a string, not a one-element tuple.

39 rules wrote `why=("...",)` by accident. The extra comma made `why` a
tuple, so `sudolint explain` and docs/rules.md printed ('...',) to the user.
A trailing comma is invisible in review; this test is the only thing that
notices it.
"""
import ast
import pathlib

SOURCE = pathlib.Path(__file__).resolve().parent.parent / "src" / "sudolint" / "rules.py"


def test_why_is_a_plain_string_for_every_rule():
    tree = ast.parse(SOURCE.read_text(encoding="utf-8"))
    offenders = [
        f"line {node.lineno}"
        for node in ast.walk(tree)
        if isinstance(node, ast.Call)
        for kw in node.keywords
        if kw.arg == "why" and isinstance(kw.value, ast.Tuple)
    ]
    assert not offenders, f"why= is a tuple at {offenders}"


def test_every_rule_has_a_why_string():
    from sudolint.rules import REGISTRY

    assert REGISTRY
    for rule in REGISTRY:
        assert isinstance(rule.why, str) and rule.why.strip(), rule.id