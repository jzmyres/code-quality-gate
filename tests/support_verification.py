"""Policy fixtures for verification checks."""
from __future__ import annotations

import json

from support import PYTHON_COMMON_RULE_LINES

__all__ = ()








def verification_config(
    *,
    requires: str | None = "tests",
) -> str:
    lines = [
        "schema = 2",
        "",
        "[code]",
        'patterns = ["*.py"]',
        'shebangs = ["python*"]',
        "",
        "",
        "[classes.python]",
        "code = true",
        'description = "Python source"',
        'checks = ["tests", "verification"]',
        "",
        "[classes.test]",
        "code = true",
        "test = true",
        'description = "Python tests"',
        'checks = ["tests", "verification"]',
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
        'adapter = "tests"',
        'enforcement = "enforced"',
        "[checks.tests.python]",
        'run = ["{python}", "-m", "unittest", "discover", "-s", "tests"]',
        f"tests_pattern = {json.dumps(r'^Ran (\d+) tests? in')}",
        f"skipped_pattern = {json.dumps(r'skipped=(\d+)')}",
        "",
        "[checks.verification]",
        'adapter = "verification"',
        'enforcement = "enforced"',
    ]
    if requires is not None:
        lines.append(f"requires = {json.dumps(requires)}")
    lines.extend(
        [
            "",
            "[[rule]]",
            'pattern = "tests/*.py"',
            'class = "test"',
            'reason = "tests"',
            "",
            "[[rule]]",
            'pattern = "pkg/*.py"',
            'class = "python"',
            'reason = "source"',
        ]
    )
    lines.extend(PYTHON_COMMON_RULE_LINES)
    return "\n".join(lines)
