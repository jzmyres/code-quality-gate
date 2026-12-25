#!/usr/bin/env python3
"""code-quality-gate: policy checks, inventory, hygiene, thresholds and tools.

Run as 'python3 -I qg.py [--repo DIR] COMMAND'.  DIR is the top level of
a git work tree and its configuration is 'quality-gate.toml'.
"""
from __future__ import annotations

import sys
from pathlib import Path

if __name__ == "__main__":
    sys.dont_write_bytecode = True
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    import quality_gate

    sys.exit(quality_gate.main())
