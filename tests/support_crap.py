"""Policy fixture for Python CRAP checks."""
from __future__ import annotations

import json
from pathlib import Path
from typing import TYPE_CHECKING

from support import PYTHON_COMMON_RULE_LINES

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
    baseline: str = "quality-gate-crap.toml",
    threshold: int | float | None = None,
    tests_pattern: str = r"^Ran (\d+) tests? in",
) -> str:
    lines = [
        "schema = 2",
        "",
        "[code]",
        'patterns = ["*.py"]',
        'shebangs = ["python*"]',
        "",
        "[levels]",
        "required_tiers = [1]",
        "",
        "[classes.python]",
        "code = true",
        'description = "Python source"',
        'checks = ["tests", "crap"]',
        "",
        "[classes.test]",
        "code = true",
        'description = "Python tests"',
        'checks = ["tests"]',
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
        "tier = 1",
        'enforcement = "enforced"',
        "[checks.tests.python]",
        'run = ["{python}", "-m", "unittest", "discover", "-s", "tests"]',
        f"tests_pattern = {json.dumps(tests_pattern)}",
        "",
        "[checks.crap]",
        'adapter = "crap"',
        "tier = 1",
        'enforcement = "enforced"',
        'requires = "tests"',
        f'baseline = "{baseline}"',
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
