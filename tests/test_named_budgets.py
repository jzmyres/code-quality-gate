"""Require names for run budgets, timeouts, and sleep intervals."""
import ast
import unittest
from collections.abc import Iterator
from pathlib import Path

__all__ = ()


def _bounded_arguments(call: ast.Call) -> Iterator[tuple[str, ast.expr]]:
    match call.func:
        case ast.Name(id=name) | ast.Attribute(attr=name):
            if name == "RunLimits":
                yield from (("RunLimits", argument) for argument in call.args)
                yield from (("RunLimits", keyword.value) for keyword in call.keywords)
            if name == "sleep" and call.args:
                yield "sleep", call.args[0]
    for keyword in call.keywords:
        if keyword.arg == "timeout":
            yield "timeout=", keyword.value


def _is_numeric_literal(argument: ast.expr) -> bool:
    if isinstance(argument, ast.UnaryOp) and isinstance(argument.op, (ast.UAdd, ast.USub)):
        argument = argument.operand
    return isinstance(argument, ast.Constant) and type(argument.value) in (int, float)


def _scan(source: str | bytes, filename: str) -> list[str]:
    findings: list[str] = []
    for node in ast.walk(ast.parse(source, filename=filename)):
        if isinstance(node, ast.Call):
            findings.extend(
                f"{filename}:{argument.lineno}: numeric literal in {sink}"
                for sink, argument in _bounded_arguments(node)
                if _is_numeric_literal(argument)
            )
    return findings


class NamedBudgetsTests(unittest.TestCase):
    def test_gate_names_its_budgets_and_timeouts(self) -> None:
        root = Path(__file__).resolve().parents[1]
        findings = [
            finding
            for path in sorted((root / "quality_gate").glob("*.py"))
            for finding in _scan(path.read_bytes(), path.relative_to(root).as_posix())
        ]
        self.assertFalse(findings, "\n".join(findings))

    def test_scan_flags_a_literal_and_accepts_a_name(self) -> None:
        literals = """\
RunLimits(budget_seconds=5)
run(x, timeout=3)
time.sleep(0.1)
runner.RunLimits(-5, capture_limit=+10)
"""
        names = """\
RunLimits(budget_seconds=RUN_BUDGET_SECONDS)
run(x, timeout=RUN_TIMEOUT_SECONDS)
time.sleep(POLL_INTERVAL_SECONDS)
runner.RunLimits(RUN_BUDGET_SECONDS, capture_limit=CAPTURE_LIMIT)
RunLimits(capture_limit=True)
run(3, timeout=False)
sleep(POLL_INTERVAL_SECONDS, 1)
"""
        self.assertEqual(_scan(literals, "example.py"), [
            "example.py:1: numeric literal in RunLimits",
            "example.py:2: numeric literal in timeout=",
            "example.py:3: numeric literal in sleep",
            "example.py:4: numeric literal in RunLimits",
            "example.py:4: numeric literal in RunLimits",
        ])
        self.assertEqual(_scan(names, "example.py"), [])
