"""Prove that spreading the work of a limited part over more parts does not meet the limit."""
from __future__ import annotations

import shutil
from dataclasses import replace
from unittest import mock

from support import GATE, FixtureCase, caller_environment

from quality_gate import adapters, checks
from quality_gate.adapter_core import ProfileRule
from quality_gate.tools import RunTools, default_lock_path

__all__ = ()

_CATALOG = GATE / "tests" / "fixtures" / "catalog"
_CASES = ("over", "spread", "reduced")
_GAP = "names no rule for the same work spread over more parts"
_UNCOVERED_FIXTURES = (
    ("lint", "pylint.max-args", ("lint/ruff", "shape/PTW-SU", "shape/SCC", "shape/RFB")),
    ("shape", "max_chain", ("shape/PTW-SU", "shape/SCC", "shape/RFB")),
    ("shape", "clone_min_tokens", ("shape/PTW-SU", "shape/SCC", "shape/RFB", "clones/clone")),
)


def _reported(
    case: FixtureCase, fixture: checks._CatalogFixture, rules: tuple[str, ...],
) -> set[str]:
    """Name every blocking rule that the checks owning RULES report on the fixture."""
    catalog = checks._catalog_languages()
    owners = {rule.partition("/")[0]: rule for rule in reversed(rules)}
    reported: set[str] = set()
    with (
        caller_environment(case.default_tool_env()),
        RunTools.pinned(default_lock_path()),
    ):
        for rule in owners.values():
            reported |= checks._measure_fixture(
                replace(fixture, rule=rule, language=catalog[rule][0]), catalog, checks._run_this_gate,
            )
    return reported


def _slug(adapter: str, key: str) -> str:
    return f"{adapter}-{key.replace('.', '_').replace('-', '_')}"


def _load_triple(
    case: FixtureCase, adapter: str, key: str,
) -> tuple[checks._CatalogFixture, checks._CatalogFixture, checks._CatalogFixture]:
    directory = case.base / "cases"
    directory.mkdir()
    names = [f"spread-{_slug(adapter, key)}-{part}.toml" for part in _CASES]
    for name in names:
        shutil.copy2(_CATALOG / name, directory / name)
    fixtures = checks._read_fixtures(str(directory))
    over, spread, reduced = (fixtures[name] for name in names)
    case.assertEqual(over.rule.partition("/")[0], adapter)
    return over, spread, reduced


class SpreadFixtureTests(FixtureCase):
    """Judge the same work in one part over its limit, spread over several parts, and reduced."""

    enforce_profile = True

    def _prove(self, adapter: str, key: str) -> None:
        over, spread, reduced = _load_triple(self, adapter, key)
        rules = (over.rule, spread.rule)
        self.assertIn(over.rule, _reported(self, over, rules))
        found = _reported(self, spread, rules)
        self.assertIn(spread.rule, found)
        self.assertNotIn(over.rule, found)
        self.assertEqual(_reported(self, reduced, rules), set())
        profile = adapters.ADAPTERS[adapter].profile_rule
        self.assertEqual(vars(profile).get("spread_rules", {}).get(key), spread.rule)

    def test_clones_min_tokens(self) -> None:
        self._prove("clones", "min_tokens")

    def test_module_depth_threshold(self) -> None:
        self._prove("module_depth", "threshold")

    def test_test_cost_max_changed_test_cost_medians(self) -> None:
        self._prove("test_cost", "max_changed_test_cost_medians")

    def test_test_cost_threshold(self) -> None:
        self._prove("test_cost", "threshold")


class UncoveredSpreadTests(FixtureCase):
    """Record spread cases whose limits are explicitly documented as uncovered after retiring CPF."""

    enforce_profile = True

    def _prove_uncovered(self, adapter: str, key: str, checked_rules: tuple[str, ...]) -> None:
        over, spread, reduced = _load_triple(self, adapter, key)
        self.assertIn(over.rule, _reported(self, over, (over.rule,)))
        self.assertEqual(_reported(self, spread, checked_rules), set())
        self.assertEqual(_reported(self, reduced, checked_rules), set())
        profile = adapters.ADAPTERS[adapter].profile_rule
        self.assertTrue(profile.spread_exceptions.get(key, "").strip())

    def test_lint_pylint_max_args(self) -> None:
        self._prove_uncovered("lint", "pylint.max-args", _UNCOVERED_FIXTURES[0][2])

    def test_shape_max_chain(self) -> None:
        self._prove_uncovered("shape", "max_chain", _UNCOVERED_FIXTURES[1][2])

    def test_shape_clone_min_tokens(self) -> None:
        self._prove_uncovered("shape", "clone_min_tokens", _UNCOVERED_FIXTURES[2][2])


class SpreadRegistrationTests(FixtureCase):
    """Refuse a limit on a part that names neither a catalog spread rule nor an explicit exception."""

    def test_every_registered_limit_has_a_proven_rule_or_exception(self) -> None:
        """Hold the registry, the proofs, the exceptions and the fixture files to one list of limits."""
        self.assertFalse(adapters.ADAPTERS["crap"].profile_rule.spread_rules)
        positive = {
            (adapter, key)
            for adapter, descriptor in adapters.ADAPTERS.items()
            for profile in (descriptor.profile_rule,)
            for key, bound in (("threshold", profile.threshold or 0), *profile.limits)
            if bound > 0
        }
        ruled = {
            (adapter, key)
            for adapter, descriptor in adapters.ADAPTERS.items()
            for key in descriptor.profile_rule.spread_rules
        }
        excepted = {
            (adapter, key)
            for adapter, descriptor in adapters.ADAPTERS.items()
            for key, reason in descriptor.profile_rule.spread_exceptions.items()
            if reason.strip()
        }
        self.assertEqual(ruled & excepted, set())
        self.assertEqual(ruled | excepted, positive)
        self.assertEqual(
            {name for name in vars(SpreadFixtureTests) if name.startswith("test_")},
            {f"test_{_slug(*limit).replace('-', '_')}" for limit in ruled},
        )
        uncovered = {(adapter, key) for adapter, key, _rules in _UNCOVERED_FIXTURES}
        self.assertLessEqual(uncovered, excepted)
        self.assertEqual(
            {name for name in vars(UncoveredSpreadTests) if name.startswith("test_")},
            {f"test_{_slug(*limit).replace('-', '_')}" for limit in uncovered},
        )
        self.assertEqual(
            {path.name for path in _CATALOG.glob("spread-*.toml")},
            {
                f"spread-{_slug(*limit)}-{case}.toml"
                for limit in (ruled | uncovered) for case in _CASES
            },
        )

    def test_registration_refuses_a_limit_without_a_spread_rule(self) -> None:
        """Refuse a positive threshold or limit lacking a spread rule or non-blank exception."""
        refused = {
            "threshold": ProfileRule(3, "names", required=True),
            "ceiling": ProfileRule(
                0, "names", required=True, limits=(("floor", 0), ("ceiling", 2)),
            ),
        }
        for key, profile in refused.items():
            descriptor = replace(adapters.ADAPTERS["names"], name=f"unspread-{key}")
            vars(descriptor)["profile_rule"] = profile
            with self.subTest(limit=key), mock.patch.dict(adapters.ADAPTERS):
                with self.assertRaisesRegex(ValueError, f"unspread-{key}.*limit {key} {_GAP}"):
                    adapters._register_adapter(descriptor)
                self.assertNotIn(descriptor.name, adapters.ADAPTERS)

    def test_registration_refuses_an_unknown_spread_rule(self) -> None:
        for name in (" ", "shape/missing"):
            descriptor = replace(adapters.ADAPTERS["crap"], name="unknown-spread")
            profile = replace(descriptor.profile_rule)
            vars(profile)["spread_rules"] = {"threshold": name}
            vars(profile)["spread_exceptions"] = {"threshold": "cannot mask an unknown rule"}
            with self.subTest(rule=name), mock.patch.dict(adapters.ADAPTERS):
                with self.assertRaisesRegex(ValueError, f"unknown-spread.*limit threshold {_GAP}"):
                    adapters._register_adapter(replace(descriptor, profile_rule=profile))
                self.assertNotIn(descriptor.name, adapters.ADAPTERS)

    def test_the_catalog_refuses_a_spread_rule_that_no_check_reports(self) -> None:
        descriptor = replace(adapters.ADAPTERS["crap"], name="unknown-spread")
        profile = replace(descriptor.profile_rule)
        vars(profile)["spread_rules"] = {"threshold": "shape/missing"}
        vars(descriptor)["profile_rule"] = profile
        self.assertEqual(
            checks._standard_gaps({descriptor.name: descriptor}),
            [f"adapter 'unknown-spread': limit threshold {_GAP}"],
        )
