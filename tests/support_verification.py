"""Policy fixtures for verification checks."""
from __future__ import annotations

import json

from support import tests_config_lines

__all__ = ()








def verification_config() -> str:
    lines = [
        *tests_config_lines(r"^Ran (\d+) tests? in"),
        f"skipped_pattern = {json.dumps(r'skipped=(\d+)')}",
        "",
        "[checks.verification]",
        'adapter = "verification"',
    ]
    return "\n".join(lines) + "\n"
