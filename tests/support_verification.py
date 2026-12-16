"""Policy fixtures for verification checks."""
from __future__ import annotations

import json

from support import PYTHON_COMMON_RULE_LINES, tests_config_lines

__all__ = ()








def verification_config(
    *,
    requires: str | None = "tests",
) -> str:
    lines = [
        *tests_config_lines(r"^Ran (\d+) tests? in"),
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
