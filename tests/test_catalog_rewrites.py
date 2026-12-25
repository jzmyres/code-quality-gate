"""Rewrite catalog examples in meaning-preserving ways and prove their rules still find them."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from support import GATE

from quality_gate.runner import explicit_environment

__all__ = ()

_RUNNER = Path(__file__).with_name("support_rewrite_runner.py")
_ANCHORS = (
    "api_shape-foreign-exception-lisp-flag.toml",
    "api_shape-foreign-exception-python-flag.toml",
    "api_shape-unused-public-python-flag.toml",
    "compat_shims-compat-shim-python-flag.toml",
    "crap-score-lisp-flag.toml",
    "module_depth-bound-lisp-flag.toml",
    "module_depth-move-lisp-flag.toml",
    "module_graph-ancestor-internal-lisp-flag.toml",
    "module_graph-cycle-lisp-flag.toml",
    "module_graph-folder-cycle-lisp-flag.toml",
    "module_graph-program-dependency-lisp-flag.toml",
    "module_graph-subtree-internal-lisp-flag.toml",
    "module_graph-suite-import-lisp-flag.toml",
    "module_graph-suite-import-python-flag.toml",
    "variant_dispatch-TRIAL-bash-flag.toml",
    "variant_dispatch-TRIAL-lisp-flag.toml",
    "variant_dispatch-TRIAL-python-flag.toml",
    "variant_dispatch-VSD-lisp-flag.toml",
    "variant_dispatch-vocabulary-literal-bash-flag.toml",
    "variant_dispatch-vocabulary-literal-lisp-flag.toml",
    "variant_dispatch-vocabulary-literal-python-flag.toml",
)
type _Row = list[str | None]


class CatalogRewriteTests(unittest.TestCase):
    """Rewrite every source catalog example in each language's three ways."""

    _results: dict[int, list[_Row]] = {}
    _failures: dict[int, str] = {}

    @classmethod
    def setUpClass(cls) -> None:
        environment = {
            **explicit_environment(),
            "HOME": str(Path.home()),
            "PYTHONPATH": os.pathsep.join([str(GATE), str(GATE / "tests")]),
        }

        def run(slot: int) -> tuple[int, subprocess.CompletedProcess[str]]:
            result = subprocess.run(
                [sys.executable, str(_RUNNER), str(slot), *_ANCHORS],
                cwd=GATE,
                env=environment,
                capture_output=True,
                text=True,
                check=False,
            )
            return slot, result

        with ThreadPoolExecutor(max_workers=8) as executor:
            for slot, result in executor.map(run, range(len(_ANCHORS))):
                if result.returncode == 0:
                    cls._results[slot] = json.loads(result.stdout)
                else:
                    cls._failures[slot] = result.stderr

    def _check_part(self, slot: int) -> None:
        self.assertNotIn(slot, self._failures, self._failures.get(slot))
        rows = self._results[slot]
        self.assertTrue(rows)
        self.assertEqual(rows[0][0], _ANCHORS[slot])
        for name, rule, way, problem, reason in rows:
            if problem is None:
                continue
            if reason is not None:
                print(f"{name}: {reason}")
                continue
            self.assertIsNone(problem, f"{name}: {rule} {way}: {problem}")


def _make_part(slot: int) -> object:
    def check(self: CatalogRewriteTests) -> None:
        """Rewrite this partition of catalog fixtures in every language way."""
        self._check_part(slot)

    check.__name__ = f"test_rewrite_part_{slot:02d}"
    check.__doc__ = f"Rewrite source catalog fixtures in part {slot} in every language way."
    return check


for _slot in range(len(_ANCHORS)):
    setattr(CatalogRewriteTests, f"test_rewrite_part_{_slot:02d}", _make_part(_slot))
