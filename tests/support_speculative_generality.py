"""Policy fixture for speculative-generality checks."""
from __future__ import annotations

from support import BASE_CONFIG

__all__ = ()


CHECK = "speculative_generality"


CONFIG = BASE_CONFIG.replace('checks = ["smoke"]', f'checks = ["{CHECK}"]').replace(
    'pattern = "*.py"', 'pattern = "[as]*"',
) + f"""
[checks.{CHECK}]
adapter = "{CHECK}"
tier = 1
enforcement = "enforced"
"""
