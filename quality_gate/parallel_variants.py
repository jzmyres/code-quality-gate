"""Find families of functions that differ only in literal values."""
from __future__ import annotations

import sys
from collections import defaultdict
from collections.abc import Iterator
from dataclasses import dataclass
from hashlib import sha256
from pathlib import Path

from . import languages, policy, ratchet
from .adapter_core import AdapterContext, AdapterDescriptor, adapter_selection
from .files import MeasurementUnavailableError, partition_languages, source_languages
from .gate_result import CheckResult, RatchetRecord, finish_ratchet, load_check_baseline, ratchet_error
from .policy import GateError, IntegerBounds, ParsedSpec, RawTable, baseline_path, integer


@dataclass(frozen=True)
class _ParallelSpec:
    min_family: int
    min_nodes: int


def _parallel_variants_spec(raw: RawTable, root: Path, path: Path, key: str) -> ParsedSpec:
    """Require explicit family and node minima and accept a reasoned baseline."""
    spec = _ParallelSpec(
        min_family=integer(raw, "min_family", path, f"{key}.min_family", bounds=IntegerBounds(minimum=1)),
        min_nodes=integer(raw, "min_nodes", path, f"{key}.min_nodes", bounds=IntegerBounds(minimum=1)),
    )
    return ParsedSpec(
        spec, "parallel-variants/1", ("static",), threshold=0,
        baseline=baseline_path(raw, root, path, key),
    )


def _parallel_literal_positions(members: list[languages.DefinitionShape]) -> list[int]:
    return [
        position for position, values in enumerate(zip(*(row.literals for row in members), strict=True), 1)
        if len(set(values)) > 1
    ]


def _parallel_family(language: str | None, members: list[languages.DefinitionShape]) -> ratchet.Finding:
    members.sort(key=lambda member: (member.path, member.line, member.name))
    shape = members[0]
    digest = sha256(shape.syntax.encode("utf-8", errors="surrogatepass")).hexdigest()
    locations = tuple(ratchet.Location(row.path, row.line, row.line) for row in members)
    positions = _parallel_literal_positions(members)
    sites = ", ".join(map(str, locations))
    differing = ", ".join(map(str, positions)) or "none"
    message = (
        f"{sites}. Differing literal positions: {differing}. "
        "Use one function that takes these values from a table."
    )
    return ratchet.Finding(
        f"{language}/{digest}", len(members), message,
        {
            "language": language, "nodes": shape.nodes, "literal_positions": positions,
            "members": [dict(path=row.path, line=row.line, name=row.name) for row in members],
            "message": message,
        },
        locations,
    )


def _parallel_families(
    language: str | None, shapes: list[languages.DefinitionShape], spec: _ParallelSpec,
) -> Iterator[ratchet.Finding]:
    groups: dict[str, list[languages.DefinitionShape]] = defaultdict(list)
    for definition in shapes:
        if definition.nodes >= spec.min_nodes:
            groups[definition.syntax].append(definition)
    for members in groups.values():
        if len(members) >= spec.min_family:
            yield _parallel_family(language, members)


def _parallel_production_paths(
    context: AdapterContext, selected: list[str],
) -> Iterator[tuple[str | None, list[str]]]:
    classified = source_languages(context.root, selected, context.config, context.classes)
    for language, paths in partition_languages(classified).items():
        suites = languages.shape_suites(context, language or "")
        production = [path for path in paths if not languages.is_native_test_path(path, suites)]
        if production:
            yield language, production


def _parallel_findings(
    context: AdapterContext, selected: list[str], spec: _ParallelSpec,
) -> tuple[list[ratchet.Finding], list[dict[str, str]]]:
    findings: list[ratchet.Finding] = []
    unavailable: list[dict[str, str]] = []
    driver_for = languages.driver_lookup(
        context.language_drivers, policy.AdapterName.PARALLEL_VARIANTS, lambda record: record.shapes,
    )
    for language, production in _parallel_production_paths(context, selected):
        try:
            reader = driver_for(language)
        except MeasurementUnavailableError as error:
            unavailable.extend(dict(path=path, reason=str(error)) for path in production)
        else:
            findings.extend(_parallel_families(language, reader(context.root, production), spec))
    return findings, unavailable


def _run_parallel_variants(context: AdapterContext) -> CheckResult:
    """Measure families through the registered language drivers and evaluate their baseline."""
    spec, start, selected, _classes = adapter_selection(context)
    assert isinstance(spec, _ParallelSpec)
    try:
        entries = load_check_baseline(context.check)
        findings, unavailable = _parallel_findings(context, selected, spec)
    except (GateError, OSError, ValueError, RecursionError) as error:
        return ratchet_error(context.check, start, context.prefix, error)
    for row in unavailable:
        print(f"{context.prefix}: {row['path']}: {row['reason']}", file=sys.stderr)
    findings.sort(key=lambda finding: finding.subject)
    return finish_ratchet(
        context.check, context.prefix, start, f"{len(findings)} parallel variant families measured",
        record=RatchetRecord(
            findings=findings, entries=entries, domain=ratchet.Domain.all(),
            measurement={"not_measured": unavailable},
        ),
    )


ADAPTER = AdapterDescriptor(
    policy.AdapterName.PARALLEL_VARIANTS,
    ("min_family", "min_nodes", "baseline"),
    _parallel_variants_spec,
    _run_parallel_variants,
    location_coverage="complete",
    subject_noun="parallel variant family",
    default_direction="max",
    runs_suite=False,
    measures="tree",
    layer=policy.INTERFACE_LAYER,
    advisory_context_adapters=(policy.AdapterName.ELISP_TESTS,),
)
