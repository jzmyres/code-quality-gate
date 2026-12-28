"""Policy fixtures for verification checks."""
from __future__ import annotations

from support import tests_config_lines

__all__ = ()








def verification_config() -> str:
    lines = [
        *tests_config_lines(),
        "",
        "[checks.verification]",
        'adapter = "verification"',
    ]
    return "\n".join(lines) + "\n"
