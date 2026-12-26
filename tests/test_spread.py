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


def _slug(adapter: str, key: str) -> str:
    return f"{adapter}-{key.replace('.', '_').replace('-', '_')}"


class SpreadFixtureTests(FixtureCase):
    """Judge the same work in one part over its limit, spread over several parts, and reduced."""

    enforce_profile = True

    def _reported(self, fixture: checks._CatalogFixture, rules: tuple[str, ...]) -> set[str]:
        """Name every blocking rule that the checks owning RULES report on the fixture."""
        catalog = checks._catalog_languages()
        owners = {rule.partition("/")[0]: rule for rule in reversed(rules)}
        reported: set[str] = set()
        with (
            caller_environment(self.default_tool_env()),
            RunTools.pinned(default_lock_path()),
        ):
            for rule in owners.values():
                reported |= checks._measure_fixture(
                    replace(fixture, rule=rule, language=catalog[rule][0]), catalog, checks._run_this_gate,
                )
        return reported

    def _prove(self, adapter: str, key: str) -> None:
        directory = self.base / "cases"
        directory.mkdir()
        names = [f"spread-{_slug(adapter, key)}-{case}.toml" for case in _CASES]
        for name in names:
            shutil.copy2(_CATALOG / name, directory / name)
        fixtures = checks._read_fixtures(str(directory))
        over, spread, reduced = (fixtures[name] for name in names)
        self.assertEqual(over.rule.partition("/")[0], adapter)
        rules = (over.rule, spread.rule)
        self.assertIn(over.rule, self._reported(over, rules))
        found = self._reported(spread, rules)
        self.assertIn(spread.rule, found)
        self.assertNotIn(over.rule, found)
        self.assertEqual(self._reported(reduced, rules), set())
        profile = adapters.ADAPTERS[adapter].profile_rule
        self.assertEqual(vars(profile).get("spread_rules", {}).get(key), spread.rule)

    def test_clones_min_tokens(self) -> None:
        self._prove("clones", "min_tokens")

    def test_crap_threshold(self) -> None:
        self._prove("crap", "threshold")

    def test_lint_pylint_max_args(self) -> None:
        self._prove("lint", "pylint.max-args")

    def test_module_depth_threshold(self) -> None:
        self._prove("module_depth", "threshold")

    def test_shape_clone_min_tokens(self) -> None:
        self._prove("shape", "clone_min_tokens")

    def test_shape_clone_similarity(self) -> None:
        self._prove("shape", "clone_similarity")

    def test_shape_max_chain(self) -> None:
        self._prove("shape", "max_chain")

    def test_test_cost_max_changed_test_cost_medians(self) -> None:
        self._prove("test_cost", "max_changed_test_cost_medians")

    def test_test_cost_threshold(self) -> None:
        self._prove("test_cost", "threshold")


class SpreadRegistrationTests(FixtureCase):
    """Refuse a limit on a part that names no rule for the same work spread over more parts."""

    def test_every_registered_limit_has_a_proven_rule(self) -> None:
        """Hold the registry, the proofs and the fixture files to one list of limits."""
        limits = {
            (adapter, key)
            for adapter, descriptor in adapters.ADAPTERS.items()
            for profile in (descriptor.profile_rule,)
            for key, bound in (("threshold", profile.threshold or 0), *profile.limits)
            if bound > 0
        }
        self.assertEqual(
            {name for name in vars(SpreadFixtureTests) if name.startswith("test_")},
            {f"test_{_slug(*limit).replace('-', '_')}" for limit in limits},
        )
        self.assertEqual(
            {path.name for path in _CATALOG.glob("spread-*.toml")},
            {f"spread-{_slug(*limit)}-{case}.toml" for limit in limits for case in _CASES},
        )

    def test_registration_refuses_a_limit_without_a_spread_rule(self) -> None:
        """Refuse a threshold or another limit above zero, and pass over a limit of zero."""
        refused = {
            "threshold": ProfileRule(3, "names", required=True),
            "ceiling": ProfileRule(0, "names", required=True, limits=(("floor", 0), ("ceiling", 2))),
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
