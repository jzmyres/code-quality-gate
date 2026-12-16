"""Policy fixture for Python CRAP checks."""
from __future__ import annotations

from pathlib import Path
from typing import TYPE_CHECKING

from support import PYTHON_COMMON_RULE_LINES, tests_config_lines

if TYPE_CHECKING:
    from quality_gate.adapter_core import AdapterDescriptor

__all__ = ()


def crap_descriptor(language: str) -> AdapterDescriptor:
    """Resolve a CRAP descriptor for tests of its language-specific capabilities."""
    from quality_gate.adapters import ADAPTERS, AdapterDescriptor

    parse = ADAPTERS["crap"].parse
    assert parse is not None
    parts = parse({"requires": "tests", language: {}}, Path("."), Path("policy.toml"), "checks.crap")
    assert isinstance(parts.descriptor, AdapterDescriptor)
    return parts.descriptor


def crap_config(
    *,
    threshold: int | float | None = None,
    tests_pattern: str = r"^Ran (\d+) tests? in",
) -> str:
    lines = [
        *tests_config_lines(tests_pattern),
        "",
        "[checks.crap]",
        'adapter = "crap"',
        'enforcement = "enforced"',
        'requires = "tests"',
    ]
    if threshold is not None:
        lines.append(f"threshold = {threshold}")
        if threshold:
            lines.append('reasons.threshold = "exercise the configured CRAP cutoff"')
    lines.extend(
        [
            "",
            "[checks.crap.python]",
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
