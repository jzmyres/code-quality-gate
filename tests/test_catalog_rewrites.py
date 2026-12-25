"""Rewrite catalog examples in meaning-preserving ways and prove their rules still find them."""

from __future__ import annotations

import unittest

from support_rewrite_runner import check_part

__all__ = ()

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


class CatalogRewriteTests(unittest.TestCase):
    """Rewrite every source catalog example in each language's three ways."""

    def _check_part(self, slot: int) -> None:
        rows = check_part(slot, _ANCHORS)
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
