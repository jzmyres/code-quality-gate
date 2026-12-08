"""Policy and baseline fixtures for verification checks."""
from __future__ import annotations

import json

from support import PYTHON_COMMON_RULE_LINES, baseline_text

__all__ = ()


BASELINE = "quality-gate-verification.toml"


METRIC_VERSION = "verification/1"


ADOPTION_REASON = "measured at adoption (M2c, 2026-10-25)"


def verification_config(
    *,
    baseline: str = BASELINE,
    requires: str | None = "tests",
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
        "tier = 1",
        'enforcement = "enforced"',
        "[checks.tests.python]",
        'run = ["{python}", "-m", "unittest", "discover", "-s", "tests"]',
        f"tests_pattern = {json.dumps(r'^Ran (\d+) tests? in')}",
        f"skipped_pattern = {json.dumps(r'skipped=(\d+)')}",
        "",
        "[checks.verification]",
        'adapter = "verification"',
        "tier = 1",
        'enforcement = "enforced"',
    ]
    if requires is not None:
        lines.append(f"requires = {json.dumps(requires)}")
    lines.append(f'baseline = "{baseline}"')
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


def verification_baseline(entries: list[dict[str, object]]) -> str:
    return baseline_text(
        entries, check="verification", metric_version=METRIC_VERSION
    )


def executed_entry(bound: int) -> dict[str, object]:
    return {
        "subject": "tests:tests:executed",
        "bound": bound,
        "reason": ADOPTION_REASON,
    }


def exclusion_entry(
    relative: str, metric: str, bound: int
) -> dict[str, object]:
    return {
        "subject": f"exclusions:{relative}:{metric}",
        "bound": bound,
        "reason": ADOPTION_REASON,
    }
