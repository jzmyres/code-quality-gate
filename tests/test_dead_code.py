"""End-to-end fixtures for private Python definition reachability."""
from __future__ import annotations

import ast

from support import BASE_CONFIG, FixtureCase, _add_check_to_class, output

from quality_gate import dead_code, files, policy
from quality_gate.adapters import AdapterContext
from quality_gate.adapters import load_config


CHECK = "dead"
CONFIG = _add_check_to_class(BASE_CONFIG, "python", CHECK) + '''
[checks.dead]
adapter = "dead_code"
tier = 1
enforcement = "enforced"
'''
BASELINE = '''
check = "dead"
metric_version = "dead-code/1"

[[entry]]
subject = "a.py:_hidden"
bound = 1
reason = "Retire the old private entry point."
'''
STAGED_CONFIG = CONFIG + '''\
baseline = "dead.toml"

[[stages]]
name = "reachability"
checks = ["dead"]
'''
REFLECTIVE_CONSUMER = 'import a\n\ndef dispatch(name):\n    return getattr(a, name)()\n'


class DeadCodeTest(FixtureCase):
    def check(self, status: int, *args: str) -> dict:
        result, report = self.run_json(*args)
        self.assertEqual(result.returncode, status, output(result))
        return self.check_by_id(report, CHECK)

    def test_own_tests_and_untracked_consumer_do_not_root_dead_cycle(self) -> None:
        self.write_config(CONFIG)
        self.add_file("a.py", "def _first():\n    return _second()\n\ndef _second():\n    return _first()\n")
        self.add_file("tests/test_a.py", "from a import _first\nassert callable(_first)\n")
        self.commit_all()
        self.add_file("scratch.py", "from a import _second\nassert callable(_second)\n")

        check = self.check(1)
        self.assertEqual([row["subject"] for row in check["findings"]], ["a.py:_first", "a.py:_second"])
        self.assertEqual(check["findings"][0]["locations"], [
            {"path": "a.py", "start_line": 1, "end_line": 2},
        ])
        self.assertEqual(check["measurement"]["test_files_excluded"], 1)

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
        self.assertEqual(check["measurement"]["measured_definitions"], 3)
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

        check = self.check(0)
        self.assertEqual(check["findings"], [])
        self.assertEqual(check["unmeasured_baseline_entries"], ["a.py:_hidden"])
        self.assertEqual(check["resolved_baseline_entries"], [])
        self.assertIn("a.py:_hidden", check["measurement"]["ambiguous_definitions"])
        self.assertEqual(check["measurement"]["namespace_access"], {"runtime.py": ["getattr"]})

    def test_native_only_requires_reason_and_preserves_production_references(self) -> None:
        self.add_file("native/device.py", 'from a import _bridge\n\ndef _driver():\n    return _bridge()\n')
        self.add_file("a.py", 'def _bridge():\n    return 1\n')
        self.write_config(CONFIG + 'native_only = [{ pattern = "native/*.py", reason = "Device backend" }]\n')
        self.commit_all()

        check = self.check(0)
        self.assertEqual(check["findings"], [])
        self.assertEqual(check["measurement"]["native_only_paths"], {"native/device.py": ["Device backend"]})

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

        check = self.check(0)
        self.assertEqual(check["findings"], [])
        self.assertIn("a.py:_hidden", check["measurement"]["ambiguous_definitions"])
        self.assertEqual(check["measurement"]["namespace_access"], {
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
        self.assertEqual([row["subject"] for row in check["findings"]], ["a.py:run._unused"])
        self.assertEqual(check["measurement"]["outside_supported_definition_syntax"], 2)

    def test_locals_reflection_preserves_nested_definition(self) -> None:
        self.write_config(CONFIG)
        self.add_file("a.py", '''\
def run(name):
    def _service():
        return 1

    return locals()[name]()
''')
        self.commit_all()

        check = self.check(0)
        self.assertEqual(check["measurement"]["ambiguous_definitions"], {"a.py:run._service": ["locals"]})

    def test_removed_definition_resolves_baseline_debt(self) -> None:
        self.write_config(CONFIG + 'baseline = "dead.toml"\n')
        self.add_file("dead.toml", BASELINE)
        self.add_file("a.py", 'def _hidden():\n    return 1\n')
        self.add_file("b.py", 'print("another source")\n')
        self.commit_all()
        check = self.check(0)
        self.assertEqual(check["findings"][0]["subject"], "a.py:_hidden")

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
        self.assertIn("cannot parse a.py", check["reason"])

    def test_tracked_manifest_can_reference_private_entry(self) -> None:
        self.write_config(CONFIG)
        self.add_file("a.py", 'def _command():\n    return 1\n')
        self.add_file("pyproject.toml", '[project.scripts]\ncommand = "a:_command"\n')
        self.commit_all()
        commit = self.git("rev-parse", "HEAD").stdout.strip()
        self.git("update-index", "--add", "--cacheinfo", f"160000,{commit},vendor.md")

        check = self.check(0)
        self.assertEqual(check["findings"], [])
        self.assertEqual(check["measurement"]["other_consumer_files"], 1)

    def test_debt_cannot_be_reduced_after_the_definition_becomes_ambiguous(self) -> None:
        self.write_config(STAGED_CONFIG)
        self.add_file("dead.toml", BASELINE)
        self.add_file("a.py", 'def _hidden():\n    return 1\n')
        self.commit_all()
        trusted = self.trusted_directory("HEAD")
        self.add_file("runtime.py", REFLECTIVE_CONSUMER)
        self.git("add", "runtime.py")

        variants = (BASELINE.partition("[[entry]]")[0], BASELINE.replace("bound = 1", "bound = 0"))
        for index, candidate in enumerate(variants):
            with self.subTest(candidate=candidate):
                self.add_file("dead.toml", candidate)
                check = self.check(1, "--policy-from", str(trusted))
                if index == 0:
                    self.assertEqual(check["unvalidated_baseline_reductions"], ["a.py:_hidden"])
                self.assertEqual(check["resolved_baseline_entries"], [])
                self.assertTrue(check["findings"][0]["blocking"])
                self.assertFalse(check["satisfied"])

    def test_tracked_ambiguity_is_separate_stage_debt_until_a_consumer_is_measured(self) -> None:
        self.write_config(STAGED_CONFIG)
        baseline = BASELINE.replace("Retire the old private entry point.", "Resolve dispatch.")
        self.add_file("dead.toml", baseline)
        source = 'def _hidden():\n    return 1\n'
        self.add_file("a.py", source)
        self.add_file("runtime.py", REFLECTIVE_CONSUMER)
        self.commit_all()
        trusted = self.trusted_directory("HEAD")

        result, report = self.run_json("--policy-from", str(trusted))
        self.assertEqual(result.returncode, 0, output(result))
        self.assertEqual(report["decision"], "accepted_with_exceptions")
        self.assertEqual(report["active_stage"], "reachability")
        self.assertIn("0 private Python definitions measured, 1 unresolved", output(result))
        debt = self.parse_json(self.run_qg("debt", "--json", "--revision", "HEAD"))
        self.assertEqual((debt["debt"], debt["active_stage"]), (1, "reachability"))
        check = self.check_by_id(report, CHECK)
        self.assertEqual(check["measurement"]["measured_definitions"], 0)
        finding, = check["findings"]
        self.assertEqual(finding["subject"], "a.py:_hidden")
        self.assertEqual(finding["measurement"]["rule"], "production-consumer-unresolved")
        self.assertTrue(finding["covered_by_baseline"])
        self.assertEqual(finding["locations"], [{"path": "a.py", "start_line": 1, "end_line": 2}])

        self.add_file("a.py", source + '\ndef _new():\n    return 2\n')
        rejected = self.check(1, "--policy-from", str(trusted))
        blocking = [row["subject"] for row in rejected["findings"] if row["blocking"]]
        self.assertEqual(blocking, ["a.py:_new"])

        self.add_file("a.py", source)
        self.add_file("runtime.py", 'import a\ncallback = a._hidden\n')
        resolved, report = self.run_json("--prune", "all")
        self.assertEqual(resolved.returncode, 0, output(resolved))
        self.assertIsNone(report["active_stage"])
        self.assertEqual(self.check_by_id(report, CHECK)["resolved_baseline_entries"], ["a.py:_hidden"])

    def test_gitlink_is_outside_consumer_scope_even_with_python_name(self) -> None:
        inventory = dead_code.Inventory(set(), {}, set())
        inventory.read_consumer(self.repo, files.GitFile("vendor.py", "160000"), frozenset({"vendor.py"}))
        self.assertEqual(inventory.outside, 1)
        self.assertEqual(inventory.trees, {})

    def test_spec_refuses_inverted_threshold_direction(self) -> None:
        with self.assertRaisesRegex(policy.ConfigError, r"checks.dead.direction: expected 'max'"):
            dead_code._dead_code_spec({"direction": "min"}, self.repo, self.config_path, "checks.dead")

    def test_runner_refuses_empty_selected_production_scope(self) -> None:
        self.write_config(CONFIG)
        config = load_config(self.repo)
        context = AdapterContext(
            self.repo, config, config.checks[CHECK], [], {}, "check: dead", {}, self.base, inventory_files=[],
        )
        result = dead_code._run_dead_code(context)
        self.assertTrue(result.configuration_error)
        self.assertIn("expected at least one selected tracked production Python source", result.reason)


class ReferenceSymbolTests(FixtureCase):
    def test_record_symbol_separates_reflection_from_ordinary_attribute_calls(self):
        references = dead_code.References()
        for expression in ("subject.eval", "subject.f_locals", "_private", "globals"):
            references.record_symbol(ast.parse(expression, mode="eval").body, False)
        self.assertEqual(references.local, {"globals"})
        self.assertEqual(references.frame, {"f_locals"})
        self.assertEqual(references.names, {"_private"})
