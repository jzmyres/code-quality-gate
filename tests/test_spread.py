"""Prove every positive limit names a rule and its over, spread and reduced fixtures."""
from __future__ import annotations

import json
from collections.abc import Mapping
from dataclasses import replace
from pathlib import Path
from unittest import mock

from support import FixtureCase, output

from quality_gate import adapters
from quality_gate.adapter_core import ProfileRule

__all__ = ()

_CATALOG = Path(__file__).resolve().parent / "fixtures" / "catalog"
_PAIRS = {
    ("clones", "min_tokens"): "shape/RFB",
    ("crap", "threshold"): "shape/RC",
    ("lint", "pylint.max-args"): "shape/CPF",
    ("module_depth", "threshold"): "module_depth/move",
    ("shape", "max_chain"): "shape/CPF",
    ("shape", "clone_min_tokens"): "shape/CPF",
    ("shape", "clone_similarity"): "shape/CPF",
    ("test_cost", "threshold"): "test_cost/test-cost",
    ("test_cost", "max_changed_test_cost_medians"): "test_cost/test-cost",
}


def _slug(key: str) -> str:
    return key.replace(".", "_").replace("-", "_")


def _fixture_name(adapter: str, key: str, case: str) -> str:
    return f"spread-{adapter}-{_slug(key)}-{case}.toml"


def _method_name(adapter: str, key: str) -> str:
    return f"test_pair_{adapter}_{_slug(key)}"


class SpreadRuleTests(FixtureCase):
    """Hold the registry limits, their named rules and the three-part fixture pairs."""

    enforce_profile = True

    def _pairs(self) -> list[tuple[str, str, str]]:
        pairs: list[tuple[str, str, str]] = []
        self.assertIn("_positive_limit_keys", vars(ProfileRule))
        for adapter, descriptor in sorted(adapters.ADAPTERS.items()):
            profile = descriptor.profile_rule
            self.assertIn("spread_rules", vars(profile), adapter)
            spread = profile.spread_rules
            self.assertIsInstance(spread, Mapping, adapter)
            assert isinstance(spread, Mapping)
            for key in profile._positive_limit_keys():
                rule = spread.get(key)
                self.assertIsInstance(rule, str, f"{adapter}.{key}")
                assert isinstance(rule, str)
                self.assertRegex(rule, r"^[a-z_]+/[A-Za-z-]+$")
                target, _separator, name = rule.partition("/")
                self.assertIn(target, adapters.ADAPTERS)
                self.assertIn(name, {item.id for item in adapters.ADAPTERS[target].rules})
                pairs.append((adapter, key, rule))
        self.assertTrue(pairs)
        return pairs

    def _write_case(
        self, directory: Path, name: str, rule: str, *, language: str | None = None,
        target_name: str | None = None,
    ) -> Path:
        source = _CATALOG / name
        self.assertTrue(source.is_file(), name)
        text = source.read_text(encoding="utf-8")
        lines = text.splitlines(keepends=True)
        lines[0] = f"rule = {json.dumps(rule)}\n"
        if language is not None:
            lines[1] = f"language = {json.dumps(language)}\n"
        target = directory / (target_name or name)
        target.write_text("".join(lines), encoding="utf-8")
        return target

    def _assert_case(self, spec: tuple[str, str, str, str]) -> None:
        adapter, key, case, spread_rule = spec
        self.assertIn((adapter, key, spread_rule), self._pairs())
        directory = self.base / f"case-{adapter}-{_slug(key)}-{case}-{spread_rule.partition('/')[0]}"
        directory.mkdir()
        source = _fixture_name(adapter, key, "reduced" if case == "reduced_spread" else case)
        if case == "over":
            rule, expect = self._rule(source), "flag"
        elif case == "spread":
            rule, expect = spread_rule, "flag"
        elif case == "reduced":
            rule, expect = self._rule(source), "pass"
        else:
            rule, expect = spread_rule, "pass"
        language = self._language(_fixture_name(adapter, key, "spread")) if case == "reduced_spread" else None
        self._write_case(directory, source, rule, language=language)
        result = self.run_qg(
            "catalog", "--fixtures", str(directory), env=self.default_tool_env(),
        )
        self.assertEqual(result.returncode, 0, output(result))
        used_language = language or self._language(source)
        self.assertIn(f"{rule} {used_language} {expect} {expect}", result.stdout.splitlines())

    def _assert_pair(self, adapter: str, key: str, spread_rule: str) -> None:
        self.assertIn((adapter, key, spread_rule), self._pairs())
        directory = self.base / f"cases-{adapter}-{_slug(key)}"
        directory.mkdir()
        over = _fixture_name(adapter, key, "over")
        spread = _fixture_name(adapter, key, "spread")
        reduced = _fixture_name(adapter, key, "reduced")
        over_rule = self._rule(over)
        reduced_rule = self._rule(reduced)
        spread_language = self._language(spread)
        self._write_case(directory, over, over_rule)
        self._write_case(directory, spread, spread_rule)
        self._write_case(directory, reduced, reduced_rule)
        other_name = f"reduced-{spread_rule.partition('/')[0]}-{_slug(key)}.toml"
        self._write_case(
            directory, reduced, spread_rule, language=spread_language, target_name=other_name,
        )
        result = self.run_qg(
            "catalog", "--fixtures", str(directory), env=self.default_tool_env(),
        )
        self.assertEqual(result.returncode, 0, output(result))
        lines = set(result.stdout.splitlines())
        self.assertIn(f"{over_rule} {self._language(over)} flag flag", lines)
        self.assertIn(f"{spread_rule} {spread_language} flag flag", lines)
        self.assertIn(f"{reduced_rule} {self._language(reduced)} pass pass", lines)
        self.assertIn(f"{spread_rule} {spread_language} pass pass", lines)

    def _rule(self, name: str) -> str:
        lines = (_CATALOG / name).read_text(encoding="utf-8").splitlines()
        value = json.loads(lines[0].partition("=")[2].strip())
        assert isinstance(value, str)
        return value

    def _language(self, name: str) -> str:
        lines = (_CATALOG / name).read_text(encoding="utf-8").splitlines()
        value = json.loads(lines[1].partition("=")[2].strip())
        assert isinstance(value, str)
        return value

    def test_every_positive_limit_names_a_spread_rule(self) -> None:
        """Require every registered positive limit and fixture method to agree with the pairs."""
        self.assertEqual(
            {(adapter, key): rule for adapter, key, rule in self._pairs()}, _PAIRS,
        )
        names = {name for name in dir(type(self)) if name.startswith("test_pair_")}
        expected: set[str] = set()
        for adapter, key in _PAIRS:
            base = _method_name(adapter, key)
            if adapter == "test_cost":
                expected.update(f"{base}_{case}" for case in ("over", "spread", "reduced", "reduced_spread"))
            else:
                expected.add(base)
        self.assertEqual(names, expected)

    def test_registration_refuses_a_positive_limit_without_a_spread_rule(self) -> None:
        """Refuse a check whose positive threshold names no spread rule."""
        descriptor = replace(adapters.ADAPTERS["source_chars"], name="missing-spread-fixture")
        vars(descriptor)["profile_rule"] = ProfileRule(
            3, "source_chars", required=True, threshold_reason="exercise a positive threshold",
        )
        with mock.patch.dict(adapters.ADAPTERS):
            with self.assertRaisesRegex(
                ValueError,
                "missing-spread-fixture.*threshold names no rule for the same work spread over more parts",
            ):
                adapters._register_adapter(descriptor)
            self.assertNotIn(descriptor.name, adapters.ADAPTERS)

    def test_registration_refuses_malformed_spread_rules(self) -> None:
        """Refuse a check whose spread rule table is not a mapping of rule identifiers."""
        descriptor = replace(adapters.ADAPTERS["source_chars"], name="malformed-spread-fixture")
        profile = ProfileRule(
            3, "source_chars", required=True, threshold_reason="exercise a positive threshold",
        )
        vars(profile)["spread_rules"] = []
        vars(descriptor)["profile_rule"] = profile
        with mock.patch.dict(adapters.ADAPTERS):
            with self.assertRaisesRegex(
                ValueError, "malformed-spread-fixture.*spread_rules must be a mapping",
            ):
                adapters._register_adapter(descriptor)
            self.assertNotIn(descriptor.name, adapters.ADAPTERS)

    def test_registration_refuses_unknown_spread_rule(self) -> None:
        """Refuse a spread rule naming a rule its own adapter does not declare."""
        descriptor = replace(adapters.ADAPTERS["source_chars"], name="unknown-spread-fixture")
        profile = ProfileRule(
            3, "source_chars", required=True, threshold_reason="exercise a positive threshold",
        )
        vars(profile)["spread_rules"] = {"threshold": "unknown-spread-fixture/missing"}
        vars(descriptor)["profile_rule"] = profile
        with mock.patch.dict(adapters.ADAPTERS):
            with self.assertRaisesRegex(
                ValueError,
                "unknown-spread-fixture.*spread rule for threshold names unknown rule",
            ):
                adapters._register_adapter(descriptor)
            self.assertNotIn(descriptor.name, adapters.ADAPTERS)

    def test_pair_clones_min_tokens(self) -> None:
        """Run the clones token limit pair."""
        self._assert_pair("clones", "min_tokens", "shape/RFB")

    def test_pair_crap_threshold(self) -> None:
        """Run the CRAP function limit pair."""
        self._assert_pair("crap", "threshold", "shape/RC")

    def test_pair_lint_pylint_max_args(self) -> None:
        """Run the lint parameter limit pair."""
        self._assert_pair("lint", "pylint.max-args", "shape/CPF")

    def test_pair_module_depth_threshold(self) -> None:
        """Run the module depth file limit pair."""
        self._assert_pair("module_depth", "threshold", "module_depth/move")

    def test_pair_shape_max_chain(self) -> None:
        """Run the call chain limit pair."""
        self._assert_pair("shape", "max_chain", "shape/CPF")

    def test_pair_shape_clone_min_tokens(self) -> None:
        """Run the shape clone token limit pair."""
        self._assert_pair("shape", "clone_min_tokens", "shape/CPF")

    def test_pair_shape_clone_similarity(self) -> None:
        """Run the shape clone similarity limit pair."""
        self._assert_pair("shape", "clone_similarity", "shape/CPF")

    def test_pair_test_cost_threshold_over(self) -> None:
        """Run the unchanged test cost over-limit fixture."""
        self._assert_case(("test_cost", "threshold", "over", "test_cost/test-cost"))

    def test_pair_test_cost_threshold_spread(self) -> None:
        """Run the unchanged test cost spread fixture."""
        self._assert_case(("test_cost", "threshold", "spread", "test_cost/test-cost"))

    def test_pair_test_cost_threshold_reduced(self) -> None:
        """Run the unchanged test cost reduced fixture."""
        self._assert_case(("test_cost", "threshold", "reduced", "test_cost/test-cost"))

    def test_pair_test_cost_threshold_reduced_spread(self) -> None:
        """Keep the spread rule clean on the unchanged reduced fixture."""
        self._assert_case(("test_cost", "threshold", "reduced_spread", "test_cost/test-cost"))

    def test_pair_test_cost_max_changed_test_cost_medians_over(self) -> None:
        """Run the changed test cost over-limit fixture."""
        self._assert_case((
            "test_cost", "max_changed_test_cost_medians", "over", "test_cost/test-cost",
        ))

    def test_pair_test_cost_max_changed_test_cost_medians_spread(self) -> None:
        """Run the changed test cost spread fixture."""
        self._assert_case((
            "test_cost", "max_changed_test_cost_medians", "spread", "test_cost/test-cost",
        ))

    def test_pair_test_cost_max_changed_test_cost_medians_reduced(self) -> None:
        """Run the changed test cost reduced fixture."""
        self._assert_case((
            "test_cost", "max_changed_test_cost_medians", "reduced", "test_cost/test-cost",
        ))

    def test_pair_test_cost_max_changed_test_cost_medians_reduced_spread(self) -> None:
        """Keep the spread rule clean on the changed reduced fixture."""
        self._assert_case((
            "test_cost", "max_changed_test_cost_medians", "reduced_spread", "test_cost/test-cost",
        ))
