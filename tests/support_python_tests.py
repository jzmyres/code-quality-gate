"""Policy fixture for Python unittest collection."""
from __future__ import annotations

import json
from pathlib import Path

from support import PYTHON_COMMON_RULE_LINES

__all__ = ()

PROBE_SUITE = """\
import unittest


class PassingTest(unittest.TestCase):
    def test_passes(self):
        self.assertTrue(True)

    def test_other(self):
        self.assertTrue(True)
"""


def write_probe_suite(root: Path) -> Path:
    """Write PROBE_SUITE under ROOT/tests and return the request file that selects every test."""
    (root / "tests").mkdir()
    (root / "tests" / "test_probe.py").write_text(PROBE_SUITE, encoding="utf-8")
    request = root / "request.json"
    request.write_text("null", encoding="utf-8")
    return request


PRODUCTION_SOURCE = """
[classes.python]
code = true
description = "Python source"

[[rule]]
pattern = "sample.py"
class = "python"
reason = "source"
"""


def tests_config(
    *,
    run: str = '["{python}", "-m", "unittest", "discover", "-s", "tests"]',
    tests_pattern: str = r"^Ran (\d+) tests? in",
    skipped_pattern: str | None = None,
    budget: int | None = None,
    adapter: str = "tests",
) -> str:
    lines = [
        "schema = 2",
        "",
        "",
        "",
        "[classes.test]",
        "code = true",
        "test = true",
        'description = "Python tests"',
        "",
        "[classes.config]",
        "code = false",
        'description = "Configuration"',
        "",
        "[classes.doc]",
        "code = false",
        'description = "Documentation"',
        "",
        "[checks.tests]",
        f'adapter = "{adapter}"',
        'enforcement = "enforced"',
        *(["[checks.tests.python]"] if adapter == "tests" else []),
        f"run = {run}",
        f"tests_pattern = {json.dumps(tests_pattern)}",
    ]
    if skipped_pattern is not None:
        lines.append(f"skipped_pattern = {json.dumps(skipped_pattern)}")
    if budget is not None:
        lines.append(f"budget_seconds = {budget}")
        if budget:
            lines.append('reasons.budget_seconds = "exercise the configured timeout"')
    lines.extend(
        [
            "",
            "[[rule]]",
            'pattern = "tests/*.py"',
            'class = "test"',
            'reason = "tests"',
        ]
    )
    lines.extend(PYTHON_COMMON_RULE_LINES)
    return "\n".join(lines)
