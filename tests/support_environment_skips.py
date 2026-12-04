"""Require a reason for skips in the gate's test sources."""
from __future__ import annotations

import ast
import re
from collections.abc import Iterator
from pathlib import Path

__all__ = ()

_SKIP_NAMES = {
    "skip", "skipif", "skipIf", "skipUnless", "skipTest", "SkipTest", "importorskip",
    "__unittest_skip__",
}
_ALLOWED_SKIPS = {
    "test_pytest_impact.py:<module>": "Impact fixtures require optional pytest support.",
    "test_pytest_impact.py:PytestImpactTests": "The fixtures compare real full and selected pytest runs.",
    "test_pytest_impact.py:PytestImpactTests.test_shared_worker_collection_preserves_the_selected_set":
        "The selected collection fixture requires the optional pytest-xdist plugin.",
    "test_pytest_coverage.py:<module>": "The integration fixture depends on optional pytest support.",
    "test_pytest_coverage.py:PytestCoverageTests": "The integration fixture runs native pytest.",
    "test_pytest_coverage.py:PytestCoverageTests.test_xdist_preserves_the_same_contexts":
        "The worker aggregation fixture requires the optional pytest-xdist plugin.",
    "test_test_efficiency.py:CallbackTimingTests."
    "test_start_and_stop_boundaries_exclude_bookkeeping_and_event_collection.skip":
        "A nested fixture measures the timing of an invoked skip.",
    "test_test_shards.py:ShardsTests.test_shards_fixture_setup_and_subtest_outcomes.Blocked.setUpClass":
        "A nested fixture exercises a class setup skip.",
    "test_test_shards.py:ShardsTests."
    "test_shards_store_null_fixture_durations_and_invoked_subtest_evidence.Fixture.setUpClass":
        "A nested fixture exercises a class setup skip with no test duration.",
    "test_test_shards.py:ShardsTests."
    "test_shards_store_null_fixture_durations_and_invoked_subtest_evidence.Mixed.runTest":
        "A nested fixture exercises a skipped subtest.",
    "test_fails_first.py:FailsFirstTests."
    "test_pytest_probe_runs_with_real_pytest_and_captures_startup_errors":
        "The regression test invokes the real pytest probe when pytest is installed.",
}


def _skip_references(node: ast.AST, scope: str = "<module>") -> Iterator[tuple[str, int]]:
    match node:
        case ast.ClassDef(name=name) | ast.FunctionDef(name=name) | ast.AsyncFunctionDef(name=name):
            scope = name if scope == "<module>" else f"{scope}.{name}"
        case ast.Attribute(attr=name) | ast.alias(name=name) if name in _SKIP_NAMES:
            yield scope, node.lineno
        case ast.Call(func=ast.Name(id=name)) if name in _SKIP_NAMES:
            yield scope, node.lineno
        case ast.Name(id="__unittest_skip__", ctx=ast.Store()):
            yield scope, node.lineno
    for child in ast.iter_child_nodes(node):
        yield from _skip_references(child, scope)


_LISP_SKIP_TOKENS = re.compile(
    r'"(?:\\.|[^"\\])*"|;[^\n]*|\(ert-deftest\s+(?P<test>[^\s()]+)|'
    r'(?<![\w-])(?P<skip>ert-skip)(?![\w-])',
)


def _ert_skip_references(source: str) -> Iterator[tuple[str, int]]:
    scope = "<module>"
    for token in _LISP_SKIP_TOKENS.finditer(source):
        if token["test"]:
            scope = token["test"]
        if token["skip"]:
            yield scope, source.count("\n", 0, token.start()) + 1


def undeclared_skips(tests: Path) -> Iterator[str]:
    """Find skips without a declared reason even where their tests would run."""
    for path in sorted([*tests.rglob("*.py"), *tests.rglob("*.el")]):
        source = path.read_text(encoding="utf-8")
        skips = (
            _skip_references(ast.parse(source, filename=str(path)))
            if path.suffix == ".py" else _ert_skip_references(source)
        )
        for scope, line in skips:
            name = f"{path.relative_to(tests)}:{scope}"
            if not _ALLOWED_SKIPS.get(name):
                yield f"{name} (line {line})"
