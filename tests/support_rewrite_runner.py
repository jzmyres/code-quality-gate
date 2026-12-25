"""Rewrite one catalog partition in a clean process and report what the gate measured."""

from __future__ import annotations

import json
import sys
from dataclasses import replace
from pathlib import Path

import support_rewrites as rewrites

from quality_gate import adapters, checks
from quality_gate.runner import Scratch

_TOOLS_DIR = Path(__file__).resolve().parent.parent

_WAYS = ("block", "layout", "rename")


def _source_rule(identifier: str) -> bool:
    adapter_name, _, rule_name = identifier.partition("/")
    descriptor = adapters.ADAPTERS.get(adapter_name)
    if descriptor is None:
        return False
    driver = descriptor.profile_rule.driver
    if driver is None or (descriptor.needs_suite and driver != "crap"):
        return False
    rule = next((candidate for candidate in descriptor.rules if candidate.id == rule_name), None)
    return rule is not None and not rule.delegated


def _source_fixtures() -> dict[str, checks._CatalogFixture]:
    fixtures: dict[str, checks._CatalogFixture] = {}
    for path in sorted((_TOOLS_DIR / "tests" / "fixtures" / "catalog").glob("*.toml")):
        fixture = checks._read_fixture(path)
        if fixture.language in rewrites.REWRITES and _source_rule(fixture.rule):
            fixtures[path.name] = fixture
    return fixtures


def _rewrite_files(files: dict[str, str], way: str) -> dict[str, str]:
    rewritten: dict[str, str] = {}
    for path, content in files.items():
        language = rewrites.source_language(path)
        rewritten[path] = (
            content if language is None else rewrites.rewrite_source(language, way, content)
        )
    return rewritten


def _rewrite_fixture(fixture: checks._CatalogFixture, way: str) -> checks._CatalogFixture:
    commits = tuple((message, _rewrite_files(files, way)) for message, files in fixture.commits)
    return replace(fixture, commits=commits)


def _removed_reason(fixture: checks._CatalogFixture) -> str | None:
    names: set[str] = set()
    for path, content in fixture.commits[-1][1].items():
        language = rewrites.source_language(path)
        if language is not None:
            names |= rewrites.local_binding_names(language, content)
    with Scratch.directory(prefix="qg-catalog-") as directory:
        root = Path(directory)
        base = checks._build_fixture(root, fixture)
        adapter_name = fixture.rule.partition("/")[0]
        check_id, only = checks._fixture_check(root, adapter_name)
        document = json.loads(checks._run_this_gate(root, only, base))
    row = checks._result_row(json.dumps(document), check_id)
    findings = row.get("findings")
    if not isinstance(findings, list):
        return None
    for finding in findings:
        if not isinstance(finding, dict) or finding.get("rule") != fixture.rule:
            continue
        measurement = finding.get("measurement")
        if not isinstance(measurement, dict):
            continue
        measured = measurement.get("name")
        if isinstance(measured, str) and measured in names:
            return (
                f"{fixture.rule} {fixture.language}: local rename changed binding {measured!r}; "
                "the rewrite removed the defect"
            )
    return None


def _check_part(slot: int, anchors: tuple[str, ...]) -> list[list[str | None]]:
    fixtures = _source_fixtures()
    anchor_set = set(anchors)
    names = [anchors[slot], *[name for name in fixtures if name not in anchor_set][slot::len(anchors)]]
    catalog = checks._catalog_languages()
    rows: list[list[str | None]] = []
    for name in names:
        fixture = fixtures[name]
        for way in _WAYS:
            rewritten = _rewrite_fixture(fixture, way)
            _, problem = checks._judge_fixture(rewritten, catalog, checks._run_this_gate)
            reason = None
            if (
                problem is not None and way == "rename" and fixture.expect == "flag"
                and problem == "expected flag, got no finding"
            ):
                reason = _removed_reason(fixture)
            rows.append([name, fixture.rule, way, problem, reason])
    return rows


def main() -> int:
    """Run one partition named by the first argument and its remaining anchor names."""
    slot = int(sys.argv[1])
    anchors = tuple(sys.argv[2:])
    print(json.dumps(_check_part(slot, anchors)))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
