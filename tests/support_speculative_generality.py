"""Policy fixture for speculative-generality checks."""
from __future__ import annotations

from support import BASE_CONFIG

__all__ = ()


CHECK = "speculative_generality"


CONFIG = BASE_CONFIG + f"""
[checks.{CHECK}]
adapter = "{CHECK}"
"""
