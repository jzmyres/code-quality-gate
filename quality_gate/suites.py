"""Apply the test-suite rule to evidence from one language driver."""
from __future__ import annotations

from collections.abc import Mapping
from dataclasses import replace
from functools import partial
from pathlib import Path

from . import languages, policy
from .guidance import AdapterGuidance
from .adapter_core import (
    AdapterContext, AdapterDescriptor, LanguageRegistry, ProfileRule, spec_budget,
    CatalogRule,
)
from .gate_result import CheckResult
from .test_results import CaseSelection, SuiteDriver, run_selection

NAME = "tests"


def _parse(
    raw: policy.RawTable, root: Path | None, path: Path, key: str, *,
    drivers: Mapping[str, SuiteDriver],
) -> policy.ParsedSpec:
    """Parse the single language table with the driver for that language."""
    table = policy.PolicyTable(raw, path, key)
    language, runner = table.language(drivers, kind="suite runner")
    driver = drivers[language]
    runner.check_keys((*driver.keys, "reasons"))
    spec = driver.parse(runner.fields, root, path, runner.key)
    if spec.runner_language != language:
        raise ValueError(f"{runner.key}: driver returned suite policy for {spec.runner_language}")
    runner.check_reasons()
    return policy.ParsedSpec(
        spec, "test-count/1", ("tests",), suite_coverage=driver.instrumented_languages,
    )


def _run_tests(context: AdapterContext) -> CheckResult:
    """Resolve the configured driver for a whole suite."""
    language = context.check.suite_language
    driver = SuiteDriver.declared(context.language_drivers, language)
    if driver is None:
        raise policy.GateError(f"check {context.check.id}: no suite driver for {language}")
    return driver.run(context, CaseSelection())


def _read_languages(context: AdapterContext) -> dict[str | None, tuple[str, ...]]:
    """Read the runner's language and every language whose code the suite is traced through."""
    return dict.fromkeys(sorted(context.config.evidence_languages(context.check)), ())


def _with_language(
    descriptor: AdapterDescriptor, language: str, *, drivers: Mapping[str, SuiteDriver],
) -> AdapterDescriptor:
    driver = drivers[language]
    return replace(
        descriptor, location_coverage=driver.location_coverage, run_selection=run_selection,
        full_measurement_reason=driver.full_measurement_reason,
    )


def _traced_languages(registry: LanguageRegistry) -> frozenset[str]:
    """List the languages whose code a declared native suite traces."""
    return frozenset().union(*(
        driver.instrumented_languages for driver in languages.Languages(registry).suites().values()
    ))


ADAPTER = AdapterDescriptor(
    NAME,
    (),
    None,
    _run_tests,
    budget=spec_budget,
    runs_suite=True,
    judges_tests=False,
    judges_non_code=False,
    measures="tree",
    declaration_evidence="tests",
    profile_rule=ProfileRule(
        required=True, driver="suite", measured_languages=_traced_languages, coverage_priority=7,
    ),
    read_languages=_read_languages,
    layer="no_debt",
    guidance=AdapterGuidance(
        principle="Run the designated suite and require executed cases that prove real behavior.",
        fixes=(
            "Delete redundant cases whose guarantee is already demonstrated.",
            "Repair failing behavior, test discovery or fixture setup so required cases execute.",
            "Assert the observable guarantee and exercise its failure paths.",
        ),
        refused=(
            "Counting skipped or undiscovered tests as evidence.",
            "Swallowing runner failures or supplying fabricated totals.",
        ),
        limits=(
            'An assertion implemented in C and called directly is not observed.',
            'The leak reader covers Python unittest cases only; other suites report no test '
            'leaks reader and do not pass that rule silently.',
            'A runner that cannot report which test is running leaves running tests unnamed.',
            'When per-test assertion measurement is unavailable, the result names the language '
            'and driver test assertions and records a missing reader.',
            'Python preflight narrows supported unittest discovery, the shared sharder and '
            'pytest. Other commands run the whole suite.',
            'An empty preflight selection can pass without running a test.',
            'Emacs Lisp selects by file and still loads the suite.',
            'Per-case leaks cover changes to Python arguments, import paths and the '
            'environment. Temporary leftovers are reported only after a passing run.',
            'Python coverage is line-only. Repository coverage configuration and COVERAGE_* '
            'variables have no effect.',
            'Python coverage cannot safely represent roots containing commas, dollar signs, '
            'line separators or leading or trailing whitespace.',
            'Python coverage exclude_lines matches the whole source text, so the comment form '
            'inside a string is excluded too.',
            'A Python interpreter other than the pinned 3.12 or 3.13 leaves coverage-backed '
            'checks unsupported, naming the running version and pinned tools.',
            'Pytest refuses remote or proxied xdist workers and accepts only local popen '
            'transports.',
            'Sampled memory can miss short peaks. A test without a sample has no memory reading.',
            'Resident size gives only an upper bound when smaps_rollup cannot be read.',
        ),
    ),
    rules=CatalogRule.catalog(("python", "lisp", "bash"), "failure", "unasserted", "leak"),
)


def bind(registry: LanguageRegistry) -> AdapterDescriptor:
    """Bind policy parsing to the suite drivers supplied by composition."""
    drivers = languages.Languages(registry).suites()
    return replace(
        ADAPTER, keys=tuple(drivers), parse=partial(_parse, drivers=drivers),
        with_language=partial(_with_language, drivers=drivers),
    )
