"""Apply the test-suite rule to evidence from one language driver."""
from __future__ import annotations

from collections.abc import Mapping
from dataclasses import replace
from functools import partial
from pathlib import Path

from . import languages, policy
from .guidance import AdapterGuidance
from .adapter_core import (
    CatalogRule,
    AdapterContext, AdapterDescriptor, LanguageRegistry, ProfileRule, spec_budget,
)
from .gate_result import CheckResult
from .test_results import SuiteDriver, suite_driver

NAME = "tests"


def _parse(
    raw: policy.RawTable, root: Path | None, path: Path, key: str, *,
    drivers: Mapping[str, SuiteDriver],
) -> policy.ParsedSpec:
    """Parse the single language table with the driver for that language."""
    language, fields = policy.check_language_table(raw, (path, key), languages=drivers, kind="suite runner")
    driver = drivers[language]
    runner_key = f"{key}.{language}"
    policy.check_keys(fields, (*driver.keys, "reasons"), path, runner_key)
    spec = driver.parse(fields, root, path, runner_key)
    if spec.runner_language != language:
        raise ValueError(f"{runner_key}: driver returned suite policy for {spec.runner_language}")
    policy.validate_threshold_reasons(fields, path, runner_key)
    return policy.ParsedSpec(
        spec, "test-count/1", ("tests",), suite_coverage=driver.instrumented_languages,
    )


def _driver(context: AdapterContext) -> SuiteDriver:
    language = policy.suite_language(context.check)
    driver = suite_driver(context.language_drivers, language)
    if driver is None:
        raise policy.GateError(f"check {context.check.id}: no suite driver for {language}")
    return driver


def _run(context: AdapterContext) -> CheckResult:
    return _driver(context).run(context)


def _read_languages(context: AdapterContext) -> dict[str | None, tuple[str, ...]]:
    """Read the runner's language and every language whose code the suite is traced through."""
    return dict.fromkeys(sorted(policy.evidence_languages(context.config, context.check)), ())


def _with_language(
    descriptor: AdapterDescriptor, language: str, *, drivers: Mapping[str, SuiteDriver],
) -> AdapterDescriptor:
    driver = drivers[language]
    return replace(
        descriptor, location_coverage=driver.location_coverage, run_selection=driver.run_selection,
        full_measurement_reason=driver.full_measurement_reason,
    )


def _traced_languages(registry: LanguageRegistry) -> frozenset[str]:
    """List the languages whose code a declared native suite traces."""
    return frozenset().union(*(
        driver.instrumented_languages for driver in languages.suite_drivers(registry).values()
    ))


ADAPTER = AdapterDescriptor(
    NAME,
    (),
    None,
    _run,
    budget=spec_budget,
    parser_validates_keys=True,
    runs_suite=True,
    judges_tests=False,
    judges_non_code=False,
    measures="tree",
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
    ),
    rules=(
        CatalogRule('failure', ('python', 'lisp', 'bash')), CatalogRule('no-assertion', ('python', 'lisp', 'bash')),
    ),
)


def bind(registry: LanguageRegistry) -> AdapterDescriptor:
    """Bind policy parsing to the suite drivers supplied by composition."""
    drivers = languages.suite_drivers(registry)
    return replace(
        ADAPTER, keys=tuple(drivers), parse=partial(_parse, drivers=drivers),
        with_language=partial(_with_language, drivers=drivers),
        suite_coverage_runners={
            language: " or ".join(
                sorted(name for name, driver in drivers.items()
                       if language in driver.instrumented_languages)
            ) + " runner"
            for language in _traced_languages(registry)
        },
    )
