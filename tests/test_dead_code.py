"""Tests for private Python definition reachability."""
from __future__ import annotations

import ast
import unittest
from dataclasses import replace

from support import (
    BASE_CONFIG,
    DEAD_CODE_CHECK,
    FixtureCase,
    _add_check_to_class,
    output,
    report_object,
    report_rows,
    report_text,
    report_value,
)

from quality_gate import adapters, dead_code, files, policy
from quality_gate.adapters import AdapterContext
from quality_gate.adapters import load_config

__all__ = ()


CHECK = "dead"
CONFIG = _add_check_to_class(BASE_CONFIG, "python", CHECK) + DEAD_CODE_CHECK
BASELINE = '''
check = "dead"
metric_version = "dead-code/1"

[[entry]]
subject = "a.py:_hidden"
bound = 1
reason = "Retire the old private entry point."
'''
BASELINED_CONFIG = CONFIG + 'baseline = "dead.toml"\n'
REFLECTIVE_CONSUMER = 'import a\n\ndef dispatch(name):\n    return getattr(a, name)()\n'


class DeadCodeTest(FixtureCase):
    def check(self, status: int, *args: str) -> dict[str, object]:
        result, report = self.run_json(*args)
        self.assertEqual(result.returncode, status, output(result))
        return self.check_by_id(report, CHECK)

    def test_zero_measured_definitions_rejects_selected_python(self) -> None:
        self.write_config(CONFIG)
        self.add_file("a.py", "def public():\n    return 1\n")
        self.commit_all()

        result, report = self.run_json()
        self.assertEqual(result.returncode, 1, output(result))
        self.assertIn("not measured (no supported private Python definitions", result.stderr)
        check = self.check_by_id(report, CHECK)
        self.assertEqual(check["outcome"], "unsupported")
        self.assertFalse(check["satisfied"])
        self.assertEqual(report_value(check, "measurement", "measured_definitions"), 0)

    def test_reports_unused_function_without_reporting_used_function(self) -> None:
        self.write_config(CONFIG)
        self.add_file("a.py", '''\
def _unused():
    return 1

def _used():
    return 2

print(_used())
''')
        self.commit_all()

        check = self.check(1)
        self.assertEqual(report_value(check, "measurement", "measured_definitions"), 2)
        self.assertEqual([row["subject"] for row in report_rows(check, "findings")], ["a.py:_unused"])

    def test_static_consumers_are_measured_alongside_module_reflection(self) -> None:
        self.write_config(CONFIG)
        self.add_file("runtime.py", REFLECTIVE_CONSUMER)
        self.add_file("a.py", '''\
def _used():
    return _leaf()

def _leaf():
    return 1

def _hidden():
    return _hidden()

print(_used())
''')
        self.commit_all()

        check = self.check(0)
        measurement = report_object(check, "measurement")
        self.assertEqual(measurement["measured_definitions"], 2)
        self.assertEqual(measurement["ambiguous_definitions"], {
            "a.py:_hidden": ["possible indirect module namespace access"],
        })
        self.assertEqual(check["findings"], [])

    def test_own_tests_and_untracked_consumer_do_not_root_dead_cycle(self) -> None:
        self.write_config(CONFIG)
        self.add_file("a.py", "def _first():\n    return _second()\n\ndef _second():\n    return _first()\n")
        self.add_file("tests/test_a.py", "from a import _first\nassert callable(_first)\n")
        self.commit_all()
        self.add_file("scratch.py", "from a import _second\nassert callable(_second)\n")

        check = self.check(1)
        self.assertEqual(
            [row["subject"] for row in report_rows(check, "findings")], ["a.py:_first", "a.py:_second"]
        )
        self.assertEqual(report_rows(check, "findings")[0]["locations"], [
            {"path": "a.py", "start_line": 1, "end_line": 2},
        ])
        self.assertEqual(report_value(check, "measurement", "test_files_excluded"), 1)

    def test_production_callback_and_transitive_cross_file_attribute_preserve_functions(self) -> None:
        self.write_config(CONFIG)
        self.add_file("a.py", '''\
import helpers

def _dispatch():
    return helpers._leaf()

callbacks = [_dispatch]
''')
        self.add_file("helpers.py", 'def _leaf():\n    return 1\n\ndef _selected():\n    return 2\n')
        self.add_file("runtime.py", 'import helpers\ncallback = getattr(helpers, "_selected")\n')
        self.commit_all()

        check = self.check(0)
        self.assertEqual(report_value(check, "measurement", "measured_definitions"), 3)
        self.assertEqual(check["findings"], [])

    def test_computed_namespace_lookup_retains_baseline_debt(self) -> None:
        self.write_config(CONFIG + 'baseline = "dead.toml"\n')
        self.add_file("dead.toml", BASELINE)
        self.add_file("a.py", 'def _hidden():\n    return 1\n')
        self.add_file("runtime.py", '''\
import a as provider

def dispatch(name):
    return getattr(provider, name)()
''')
        self.commit_all()

        check = self.check(1)
        self.assertIn("consumer evidence is unresolved", report_text(check, "reason"))
        self.assertEqual(check["findings"], [])
        self.assertEqual(check["unmeasured_baseline_entries"], ["a.py:_hidden"])
        self.assertEqual(check["resolved_baseline_entries"], [])
        self.assertIn("a.py:_hidden", report_object(check, "measurement", "ambiguous_definitions"))
        self.assertEqual(report_value(check, "measurement", "namespace_access"), {"runtime.py": ["getattr"]})

    def test_native_only_requires_reason_and_preserves_production_references(self) -> None:
        self.add_file("native/device.py", 'from a import _bridge\n\ndef _driver():\n    return _bridge()\n')
        self.add_file("a.py", 'def _bridge():\n    return 1\n')
        self.write_config(CONFIG + 'native_only = [{ pattern = "native/*.py", reason = "Device backend" }]\n')
        self.commit_all()

        check = self.check(0)
        self.assertEqual(check["findings"], [])
        self.assertEqual(
            report_value(check, "measurement", "native_only_paths"), {"native/device.py": ["Device backend"]}
        )

        self.write_config(CONFIG + 'native_only = [{ pattern = "native/*.py" }]\n')
        bad = self.run_qg("check", "--json")
        self.assertEqual(bad.returncode, 2, output(bad))
        self.assertIn("checks.dead.native_only[0].reason", output(bad))

    def test_external_dispatch_registration_preserves_module(self) -> None:
        self.write_config(CONFIG)
        self.add_file("a.py", 'def _hidden():\n    return 1\n')
        self.add_file("runtime.py", '''\
import importlib
import a as commands
from extension import register
register(commands)
register(importlib.import_module("a"))
''')
        self.commit_all()

        check = self.check(1)
        self.assertEqual(check["findings"], [])
        self.assertIn("a.py:_hidden", report_object(check, "measurement", "ambiguous_definitions"))
        self.assertEqual(report_value(check, "measurement", "namespace_access"), {
            "runtime.py": ["module escaped as commands", "module escaped as import_module"],
        })

    def test_nested_lexical_scope_survives_module_reflection(self) -> None:
        self.write_config(CONFIG)
        self.add_file("runtime.py", 'import a\n\ndef dispatch(name):\n    return getattr(a, name)()\n')
        self.add_file("a.py", '''\
def run():
    async def _unused():
        return 1

    def _used():
        return 2

    return _used
''')
        self.commit_all()

        check = self.check(1)
        self.assertEqual([row["subject"] for row in report_rows(check, "findings")], ["a.py:run._unused"])
        self.assertEqual(report_value(check, "measurement", "outside_supported_definition_syntax"), 2)

    def test_locals_reflection_preserves_nested_definition(self) -> None:
        self.write_config(CONFIG)
        self.add_file("a.py", '''\
def run(name):
    def _service():
        return 1

    return locals()[name]()
''')
        self.commit_all()

        check = self.check(1)
        self.assertEqual(
            report_value(check, "measurement", "ambiguous_definitions"), {"a.py:run._service": ["locals"]}
        )

    def test_removed_definition_resolves_baseline_debt(self) -> None:
        self.write_config(CONFIG + 'baseline = "dead.toml"\n')
        self.add_file("dead.toml", BASELINE)
        self.add_file("a.py", 'def _hidden():\n    return 1\n')
        self.add_file("b.py", 'def _used():\n    return "another source"\n\nprint(_used())\n')
        self.commit_all()
        check = self.check(0)
        self.assertEqual(report_rows(check, "findings")[0]["subject"], "a.py:_hidden")

        self.git("rm", "--cached", "a.py")
        incomplete = self.check(0)
        self.assertEqual(incomplete["unmeasured_baseline_entries"], ["a.py:_hidden"])
        self.git("add", "a.py")

        self.add_file("a.py", 'print("replacement")\n')
        fixed = self.check(0)
        self.assertEqual(fixed["findings"], [])
        self.assertEqual(fixed["resolved_baseline_entries"], ["a.py:_hidden"])

    def test_unreadable_production_source_errors(self) -> None:
        self.write_config(CONFIG)
        self.add_file("a.py", "def broken(\n")
        self.commit_all()

        check = self.check(2)
        self.assertIn("cannot parse a.py", report_text(check, "reason"))

    def test_tracked_manifest_can_reference_private_entry(self) -> None:
        self.write_config(CONFIG)
        self.add_file("a.py", 'def _command():\n    return 1\n')
        self.add_file("pyproject.toml", '[project.scripts]\ncommand = "a:_command"\n')
        self.commit_all()
        commit = self.git("rev-parse", "HEAD").stdout.strip()
        self.git("update-index", "--add", "--cacheinfo", f"160000,{commit},vendor.md")

        check = self.check(0)
        self.assertEqual(check["findings"], [])
        self.assertEqual(report_value(check, "measurement", "other_consumer_files"), 1)

    def test_unmeasured_baseline_keeps_elimination_active_until_resolved(self) -> None:
        self.write_config(BASELINED_CONFIG)
        self.add_file("dead.toml", BASELINE)
        self.add_file("a.py", 'def _hidden():\n    return 1\n')
        self.add_file("runtime.py", REFLECTIVE_CONSUMER)
        self.commit_all()

        result, report = self.run_json()
        self.assertEqual(result.returncode, 1, output(result))
        self.assertEqual(report["active_layer"], "elimination")
        check = self.check_by_id(report, CHECK)
        self.assertEqual(check["unmeasured_baseline_entries"], ["a.py:_hidden"])

        self.add_file("runtime.py", 'import a\ncallback = a._hidden\n')
        self.git("add", "runtime.py")
        resolved, report = self.run_json("--prune", "all")
        self.assertEqual(resolved.returncode, 0, output(resolved))
        self.assertIsNone(report["active_layer"])
        self.assertEqual(self.check_by_id(report, CHECK)["resolved_baseline_entries"], ["a.py:_hidden"])

    def test_gitlink_is_outside_consumer_scope_even_with_python_name(self) -> None:
        inventory = dead_code._Inventory(set(), {}, set())
        inventory.read_consumer(self.repo, files.GitFile("vendor.py", "160000"), frozenset({"vendor.py"}))
        self.assertEqual(inventory.outside, 1)
        self.assertEqual(inventory.trees, {})

    def test_spec_refuses_inverted_threshold_direction(self) -> None:
        self.write_config(CONFIG.replace('adapter = "dead_code"', 'adapter = "dead_code"\ndirection = "min"'))
        descriptor = adapters.adapter_for("dead_code")
        assert descriptor is not None
        self.assertIs(descriptor.parse, dead_code._parse_spec)
        with self.assertRaisesRegex(policy.ConfigError, r"checks.dead.direction: expected 'max'"):
            load_config(self.repo)

    def test_runner_refuses_empty_selected_production_scope(self) -> None:
        self.write_config(CONFIG)
        config = load_config(self.repo)
        context = AdapterContext(
            self.repo, config, config.checks[CHECK], [], {}, "check: dead", {}, self.base,
            language_drivers=adapters.language_drivers(),
            inventory_files=[],
        )
        result = dead_code._run_dead_code(context)
        self.assertTrue(result.configuration_error)
        self.assertIn("expected at least one selected tracked production Python source", result.reason or "")


class ReferenceSymbolTests(FixtureCase):
    def test_record_symbol_separates_reflection_from_ordinary_attribute_calls(self) -> None:
        references = dead_code._References()
        for expression in ("subject.eval", "subject.f_locals", "_private", "globals"):
            references.record_symbol(ast.parse(expression, mode="eval").body, literal_call=False)
        self.assertEqual(references.local, {"globals"})
        self.assertEqual(references.frame, {"f_locals"})
        self.assertEqual(references.names, {"_private"})


class MeasureScopesTests(unittest.TestCase):
    def setUp(self) -> None:
        tree = ast.parse('''\
def _used():
    return 1

def _unused():
    return 2

def run():
    def _used_nested():
        return 3

    def _unused_nested():
        return 4

    return _used_nested()

_used()
''')
        self.inventory = dead_code._Inventory({"a.py"}, {}, set(), trees={"a.py": tree})
        self.scopes = dead_code._source_groups(self.inventory)
        self.evidence = dead_code._ConsumerEvidence(
            local={}, frames={}, namespaces={}, external_names=set(), opaque=[],
        )

    def test_without_uncertainty_measures_every_candidate(self) -> None:
        result = dead_code._measure_scopes(self.inventory, self.evidence, self.scopes)

        self.assertEqual(result.measured, {
            "a.py:_used", "a.py:_unused", "a.py:run._used_nested", "a.py:run._unused_nested",
        })
        self.assertEqual(result.ambiguous, {})
        self.assertEqual(
            [finding.subject for finding in result.findings], ["a.py:_unused", "a.py:run._unused_nested"],
        )

    def assert_only_unused_module_definition_is_ambiguous(self, result: dead_code._Analysis) -> None:
        self.assertEqual(result.measured, {"a.py:_used", "a.py:run._used_nested", "a.py:run._unused_nested"})
        self.assertEqual(result.ambiguous, {"a.py:_unused": ["possible indirect module namespace access"]})
        self.assertEqual([finding.subject for finding in result.findings], ["a.py:run._unused_nested"])

    def test_namespace_access_leaves_unused_module_definition_ambiguous(self) -> None:
        evidence = replace(self.evidence, namespaces={"consumer.py": ["getattr"]})

        result = dead_code._measure_scopes(self.inventory, evidence, self.scopes)

        self.assert_only_unused_module_definition_is_ambiguous(result)

    def test_opaque_consumer_leaves_unused_module_definition_ambiguous(self) -> None:
        evidence = replace(self.evidence, opaque=["consumer.toml"])

        result = dead_code._measure_scopes(self.inventory, evidence, self.scopes)

        self.assert_only_unused_module_definition_is_ambiguous(result)

    def test_frame_access_leaves_unused_definitions_ambiguous_in_both_scopes(self) -> None:
        evidence = replace(self.evidence, frames={"consumer.py": ["currentframe"]})

        result = dead_code._measure_scopes(self.inventory, evidence, self.scopes)

        self.assertEqual(result.measured, {"a.py:_used", "a.py:run._used_nested"})
        self.assertEqual(result.ambiguous, {
            "a.py:_unused": ["possible indirect module namespace access"],
            "a.py:run._unused_nested": ["possible indirect frame access"],
        })
        self.assertEqual(result.findings, [])

    def test_local_access_keeps_direct_consumers_and_leaves_unused_definitions_ambiguous(self) -> None:
        self.inventory.selected.add("b.py")
        self.inventory.trees["b.py"] = ast.parse("def _independent():\n    return 1\n")
        scopes = dead_code._source_groups(self.inventory)
        evidence = replace(self.evidence, local={"a.py": ["locals"]})

        result = dead_code._measure_scopes(self.inventory, evidence, scopes)

        self.assertEqual(result.measured, {"a.py:_used", "a.py:run._used_nested", "b.py:_independent"})
        self.assertEqual(result.ambiguous, {
            "a.py:_unused": ["locals"],
            "a.py:run._unused_nested": ["locals"],
        })
        self.assertEqual([finding.subject for finding in result.findings], ["b.py:_independent"])

    def test_local_consumer_proof_rejects_literals_shadowed_names_and_unrooted_calls(self) -> None:
        tree = ast.parse('''\
def _leaf():
    return 1

def _live():
    return _leaf()

def _shadowed():
    return 2

def _only_mentioned():
    return 3

def _unrooted():
    return _only_mentioned()

def external(_shadowed):
    return _shadowed(), "_only_mentioned", locals()

_live()
''')
        self.inventory.trees["a.py"] = tree
        self.inventory.trees["b.py"] = ast.parse("_only_mentioned()\n")
        scopes = dead_code._source_groups(self.inventory)
        evidence = replace(self.evidence, local={"a.py": ["locals"]})

        result = dead_code._measure_scopes(self.inventory, evidence, scopes)

        self.assertEqual(result.measured, {"a.py:_live", "a.py:_leaf"})
        self.assertEqual(set(result.ambiguous), {"a.py:_shadowed", "a.py:_only_mentioned", "a.py:_unrooted"})

    def test_local_consumer_proof_refuses_a_star_import(self) -> None:
        tree = ast.parse("def _live():\n    return 1\n\nfrom foreign import *\n\n_live()\n")
        self.inventory.trees["a.py"] = tree
        scopes = dead_code._source_groups(self.inventory)
        evidence = replace(self.evidence, local={"a.py": ["locals"]})

        result = dead_code._measure_scopes(self.inventory, evidence, scopes)

        self.assertEqual(result.measured, set())
        self.assertEqual(result.ambiguous, {"a.py:_live": ["locals"]})
