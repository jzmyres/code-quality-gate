"""Apply the test-suite rule to evidence from one language driver."""
from __future__ import annotations

from collections.abc import Mapping
from dataclasses import replace
from functools import partial
from pathlib import Path

from . import languages, policy
from .adapter_core import (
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
    tables = sorted(raw.keys() - set(policy.COMMON_CHECK_KEYS))
    match [(table, raw[table]) for table in tables]:
        case [(language, dict() as fields)] if language in drivers:
            driver = drivers[language]
            runner_key = f"{key}.{language}"
            policy.check_keys(fields, (*driver.keys, "reasons"), path, runner_key)
            spec = driver.parse(fields, root, path, runner_key)
            if spec.runner_language != language:
                raise ValueError(f"{runner_key}: driver returned suite policy for {spec.runner_language}")
            policy.validate_threshold_reasons(fields, path, runner_key, historical=False)
            return policy.ParsedSpec(
                spec, "test-count/1", ("tests",), suite_coverage=driver.instrumented_languages,
            )
    allowed = ", ".join(sorted(drivers))
    raise policy.config_error(
        path, key, f"exactly one suite runner table ({allowed})", ", ".join(tables) or "none",
    )


def _driver(context: AdapterContext) -> SuiteDriver:
    language = policy.suite_language(context.check)
    driver = suite_driver(context.language_drivers, language)
    if driver is None:
        raise policy.GateError(f"check {context.check.id}: no suite driver for {language}")
    return driver


def _run(context: AdapterContext) -> CheckResult:
    return _driver(context).run(context)


ADAPTER = AdapterDescriptor(
    NAME,
    (),
    None,
    _run,
    budget=spec_budget,
    parse_candidate_inputs=True,
    parser_validates_keys=True,
    runs_suite=True,
    measures="tree",
    profile_rule=ProfileRule(required=True, driver="suite_translation", coverage_priority=7),
    layer="no_debt",
)


def bind(registry: LanguageRegistry) -> AdapterDescriptor:
    """Bind policy parsing to the suite drivers supplied by composition."""
    drivers = languages.suite_drivers(registry)
    coverage_languages = {
        language for driver in drivers.values() for language in driver.instrumented_languages
    }
    return replace(
        ADAPTER, keys=tuple(drivers), parse=partial(_parse, drivers=drivers),
        suite_coverage_runners={
            language: " or ".join(
                sorted(name for name, driver in drivers.items()
                       if language in driver.instrumented_languages)
            ) + " runner"
            for language in coverage_languages
        },
    )
