"""Exercise preflight selection, reporting, and verdicts."""
from __future__ import annotations

import ast
import contextlib
import dataclasses
import hashlib
import io
import unittest
from collections.abc import Iterator
from pathlib import Path
from unittest import mock

import support_gate_delta
import support_trust
from support import (
    BASE_CONFIG, GATE, PYTHON_TEST_HEADER, baseline_text, fixture_mapping, output,
    report_rows, report_value,
)
from support_adapters import FLOOR_STUB
from support_gate_delta import CONFIG, CRAP, _rows, _strings, _text

from quality_gate import adapters, comments, files, languages, module_graph, python_lang, source_chars, trust
from quality_gate.graph_evidence import Edge, GraphSource, ReaderRefusal

__all__ = ()


class PreflightTests(support_gate_delta.GateDeltaFixture):
    def test_preflight_decision_is_preflight_when_every_covered_check_passes(self) -> None:
        self.verify_base()
        self.add_file("pkg/b.py", "import pkg.a\nvalue = 2\n")
        result, document = self.run_gate("--preflight", "--diff-base", self.revision)
        self.assertEqual(result.returncode, 0, output(result))
        self.assertEqual(document["scope"], "preflight")
        self.assertEqual(document["decision"], "preflight")
        self.assertEqual(document["state"], "preflight")
        self.assertNotIn("selected", document)
        for obligation in report_rows(document, "obligations"):
            self.assertEqual(obligation["status"], "not_evaluated")
        preflight = fixture_mapping(document["preflight"], "preflight")
        self.assertEqual(preflight["affected_files"], ["pkg/b.py"])
        self.assertFalse(preflight["widened"])
        self.assertIsNone(preflight["widened_reason"])
        self.assertEqual(
            fixture_mapping(preflight["checks"], "preflight.checks")["chars"],
            {"part": "scoped", "measured": "affected"},
        )
        self.assertEqual(
            [row["id"] for row in report_rows(document, "checks")],
            ["inventory", "hygiene", "chars"],
        )

    def test_preflight_records_the_gate_commit_and_tool_lock_digest(self) -> None:
        self.verify_base()
        result, document = self.run_gate("--preflight", "--diff-base", self.revision)
        self.assertEqual(result.returncode, 0, output(result))
        preflight = fixture_mapping(document["preflight"], "preflight")
        gate_commit = files.run_git(GATE, ["rev-parse", "HEAD"], "read gate commit").stdout_text.strip()
        self.assertEqual(preflight["gate_commit"], gate_commit)
        self.assertEqual(preflight["gate_commit"], document["gate_version"])
        self.assertNotEqual(preflight["gate_commit"], document["revision"])
        self.assertEqual(
            preflight["tools_lock_sha256"],
            hashlib.sha256((GATE / "tools.lock.toml").read_bytes()).hexdigest(),
        )

    def test_preflight_never_reports_accepted(self) -> None:
        self.verify_base()
        full_result, full_doc = self.run_gate("--full", "--diff-base", self.revision)
        self.assertEqual(full_result.returncode, 0, output(full_result))
        self.assertEqual(full_doc["decision"], "accepted")

        preflight_result, preflight_doc = self.run_gate("--preflight", "--diff-base", self.revision)
        self.assertEqual(preflight_result.returncode, 0, output(preflight_result))
        self.assertEqual(preflight_doc["decision"], "preflight")
        self.assertNotIn(preflight_doc["decision"], {"accepted", "accepted_with_exceptions"})
        self.assertNotIn(preflight_doc["state"], {"accepted", "accepted_with_exceptions"})

    def _run_rejected_pair(self) -> tuple[dict[str, object], dict[str, object]]:
        full_result, full_doc = self.run_gate("--full", "--diff-base", self.revision)
        preflight_result, preflight_doc = self.run_gate("--preflight", "--diff-base", self.revision)
        self.assertEqual((full_result.returncode, full_doc["decision"]), (1, "rejected"), output(full_result))
        self.assertEqual(
            (preflight_result.returncode, preflight_doc["decision"]),
            (1, "rejected"),
            output(preflight_result),
        )
        return full_doc, preflight_doc

    def test_preflight_rejects_a_static_failure_the_full_run_rejects(self) -> None:
        self.verify_base()
        self.add_file("pkg/b.py", "import pkg.a\n# " + chr(27) + "\n")
        full_doc, preflight_doc = self._run_rejected_pair()
        self.assertEqual(
            [row["subject"] for row in report_rows(self.check_by_id(preflight_doc, "chars"), "findings")],
            [row["subject"] for row in report_rows(self.check_by_id(full_doc, "chars"), "findings")],
        )

    def test_preflight_names_every_check_it_did_not_run(self) -> None:
        policy = CONFIG.replace('"lint", "tests", "chars"', '"lint", "tests", "chars", "crap"')
        self.write_config(policy + CRAP)
        self.verify_base()
        result, document = self.run_gate("--preflight", "--diff-base", self.revision)
        self.assertEqual(result.returncode, 0, output(result))
        self.assertEqual(
            [row["id"] for row in report_rows(document, "checks")],
            ["inventory", "hygiene", "chars"],
        )
        not_covered = report_rows(document, "preflight", "not_covered")
        self.assertEqual(not_covered, [
            {"id": "lint", "reason": "runs an external command"},
            {"id": "tests", "reason": "runs a test suite"},
            {"id": "crap", "reason": "requires suite evidence"},
        ])

    def test_preflight_reports_checks_skipped_by_inventory_failure(self) -> None:
        self.verify_base()
        self.add_file("orphan.unknown", "unclassified\n")
        _full_doc, preflight_doc = self._run_rejected_pair()
        self.assertEqual(self.check_by_id(preflight_doc, "inventory")["outcome"], "fail")
        not_covered = report_rows(preflight_doc, "preflight", "not_covered")
        self.assertEqual(not_covered, [
            {"id": "lint", "reason": "runs an external command"},
            {"id": "chars", "reason": "skipped because inventory failed"},
            {"id": "tests", "reason": "runs a test suite"},
        ])

    def test_preflight_without_diff_base_is_a_usage_error(self) -> None:
        self.verify_base()
        result = self.run_qg("check", "--preflight")
        text = output(result)
        self.assertEqual(result.returncode, 2, text)
        self.assertIn("--diff-base", text)
        self.assertNotIn("check: inventory", text)
        json_result, document = self.run_gate("--preflight")
        self.assertEqual(json_result.returncode, 2, output(json_result))
        self.assertEqual(document["decision"], "error")
        self.assertEqual(document["scope"], "preflight")
        self.assertIn("--diff-base", str(document["error"]))
        self.assertNotIn("preflight", document)

    def test_preflight_excludes_base_full_only_prune_and_record(self) -> None:
        self.verify_base()
        cases = (
            ("--base", ("--base", self.revision)),
            ("--full", ("--full",)),
            ("--only", ("--only", "chars")),
            ("--prune", ("--prune", "chars")),
            ("--record", ("--record", "detail", "--reason", "fixture")),
        )
        for flag, extra in cases:
            with self.subTest(flag=flag):
                result = self.run_qg("check", "--preflight", "--diff-base", self.revision, *extra)
                text = output(result)
                self.assertEqual(result.returncode, 2, text)
                self.assertIn("--preflight", text)
                self.assertIn(flag, text)
                self.assertNotIn("check: inventory", text)

    def test_preflight_reports_changed_dependent_and_owning_test_files(self) -> None:
        self.add_file("pkg/c.py", "import pkg.b\n")
        self.add_file("pkg/unrelated.py", "other = 1\n")
        self.add_file(
            "tests/test_other.py",
            PYTHON_TEST_HEADER + "\nfrom pkg import unrelated\n"
            "class Other(unittest.TestCase):\n"
            "    def test_other(self):\n        self.assertEqual(unrelated.other, 1)\n",
        )
        self.verify_base()
        self.add_file("pkg/a.py", "value = 2\n")
        result, document = self.run_gate("--preflight", "--diff-base", self.revision)
        self.assertEqual(result.returncode, 0, output(result))
        self.assertEqual(document["decision"], "preflight")
        preflight = fixture_mapping(document["preflight"], "preflight")
        self.assertFalse(preflight["widened"])
        self.assertIsNone(preflight["widened_reason"])
        affected = fixture_mapping(preflight["affected"], "preflight.affected")
        self.assertEqual(affected["changed"], ["pkg/a.py"])
        self.assertEqual(affected["dependent"], ["pkg/b.py", "pkg/c.py"])
        self.assertEqual(affected["owning_tests"], ["tests/test_cases.py"])
        checks_measured = fixture_mapping(preflight["checks"], "preflight.checks")
        self.assertIn("chars", checks_measured)

    def assert_preflight_refused(self, *fragments: str) -> None:
        result, document = self.run_gate("--preflight", "--diff-base", self.revision)
        self.assertEqual(result.returncode, 2, output(result))
        self.assertEqual(document["decision"], "error")
        message = str(document.get("error", ""))
        for fragment in fragments:
            self.assertIn(fragment, message)
        self.assertIn("full gate", message.lower())

    def test_unresolved_import_is_always_affected(self) -> None:
        self.add_file(
            "pkg/loader.py",
            "import importlib\n\ndef load(name):\n    return importlib.import_module(name)\n",
        )
        self.add_file("pkg/loader.sh", '#!/bin/bash\nsource "$path"\n')
        self.add_file("README.md", "Before\n")
        self.verify_base()
        for path, content in (
            (None, ""),
            ("README.md", "After\n"),
            ("pkg/a.py", "value = 2\n"),
            ("pkg/loader.py", "import importlib\n\ndef use(name):\n    return importlib.import_module(name)\n"),
            ("quality-gate.toml", CONFIG + "\n# policy change\n"),
        ):
            with self.subTest(path=path):
                if path is not None:
                    self.add_file(path, content)
                result, document = self.run_gate("--preflight", "--diff-base", self.revision)
                if path is not None:
                    self.git("checkout", "--", path)
                self.assertEqual(result.returncode, 0, output(result))
                preflight = fixture_mapping(document["preflight"], "preflight")
                affected = fixture_mapping(preflight["affected"], "affected")
                if path == "quality-gate.toml":
                    self.assertTrue(preflight["widened"])
                    self.assertFalse(affected["graph_evaluated"])
                    self.assertEqual(report_rows(preflight, "affected", "always_affected"), [])
                    continue
                self.assertTrue(affected["graph_evaluated"])
                affected_files = preflight["affected_files"]
                assert isinstance(affected_files, list)
                self.assertIn("pkg/loader.py", affected_files)
                self.assertIn("pkg/loader.sh", affected_files)
                self.assertEqual(report_rows(preflight, "affected", "always_affected"), [{
                    "file": "pkg/loader.py",
                    "line": 4,
                    "reason": "module name must be a string literal",
                }, {
                    "file": "pkg/loader.sh",
                    "line": 2,
                    "reason": "path word is computed or cannot be verified",
                }])

    def test_changed_file_without_a_graph_reader_refuses_the_preflight(self) -> None:
        self.write_config(
            CONFIG.replace('patterns = ["*.py", "*.sh"]', 'patterns = ["*.py", "*.sh", "*.rb"]')
        )
        self.verify_base()
        self.add_file("pkg/script.rb", "puts 1\n")
        self.assert_preflight_refused("pkg/script.rb")

    def test_policy_change_widens_the_preflight_to_the_whole_tree(self) -> None:
        self.add_file("pkg/unrelated.py", "other = 1  # planted comment\n")
        self.verify_base()
        self.write_config(CONFIG.replace('description = "Sources"', 'description = "Source files"'))
        clean_result, clean_doc = self.run_gate("--preflight", "--diff-base", self.revision)
        self.assertEqual(clean_result.returncode, 0, output(clean_result))
        self.assertEqual(clean_doc["decision"], "preflight")
        clean_preflight = fixture_mapping(clean_doc["preflight"], "preflight")
        self.assertTrue(clean_preflight["widened"])
        self.assertIn("quality-gate.toml", str(clean_preflight["widened_reason"]))

        with_comments = (
            CONFIG.replace('"lint", "tests", "chars"', '"lint", "tests", "chars", "comments"')
            + '\n[checks.comments]\nadapter = "comments"\ntier = 1\nenforcement = "enforced"\n'
        )
        self.write_config(with_comments)
        fail_result, fail_doc = self.run_gate("--preflight", "--diff-base", self.revision)
        self.assertEqual(fail_result.returncode, 1, output(fail_result))
        self.assertEqual(fail_doc["decision"], "rejected")
        fail_preflight = fixture_mapping(fail_doc["preflight"], "preflight")
        self.assertTrue(fail_preflight["widened"])
        self.assertIn("quality-gate.toml", str(fail_preflight["widened_reason"]))
        self.assertEqual(self.check_by_id(fail_doc, "comments")["outcome"], "fail")
        self.assertIn("pkg/unrelated.py", output(fail_result))

    def test_tool_lock_or_gate_code_change_widens_the_preflight_to_the_whole_tree(self) -> None:
        extended = CONFIG + (
            '\n[[rule]]\npattern = "qg.py"\nclass = "source"\nreason = "Gate entry"\n'
            '\n[[rule]]\npattern = "quality_gate/*.py"\nclass = "source"\nreason = "Gate code"\n'
        )
        self.write_config(extended)
        self.add_file("tools.lock.toml", "schema = 1\n")
        self.add_file("qg.py", "version = 1\n")
        self.add_file("quality_gate/sample.py", "flag = 1\n")
        self.verify_base()
        cases = (
            ("tools.lock.toml", "schema = 2\n"),
            ("qg.py", "version = 2\n"),
            ("quality_gate/sample.py", "flag = 2\n"),
        )
        for path, content in cases:
            with self.subTest(path=path):
                self.add_file(path, content)
                try:
                    result, document = self.run_gate("--preflight", "--diff-base", self.revision)
                    self.assertEqual(result.returncode, 0, output(result))
                    self.assertEqual(document["decision"], "preflight")
                    preflight = fixture_mapping(document["preflight"], "preflight")
                    self.assertTrue(preflight["widened"])
                    self.assertIn(path, str(preflight["widened_reason"]))
                finally:
                    self.git("checkout", "--", path)

    def _preflight_ok(self) -> dict[str, object]:
        result, document = self.run_gate("--preflight", "--diff-base", self.revision)
        self.assertEqual((result.returncode, document["decision"]), (0, "preflight"), output(result))
        return fixture_mapping(document["preflight"], "preflight")

    def _preflight_at(self, gate: Path) -> dict[str, object]:
        result, document = self.run_gate_at(gate, "--preflight", "--diff-base", self.revision)
        self.assertEqual((result.returncode, document["decision"]), (0, "preflight"), output(result))
        return fixture_mapping(document["preflight"], "preflight")

    def test_gate_submodule_pin_bump_widens_preflight_and_names_gate_root(self) -> None:
        upstream, submodule = self.add_gate_submodule("tools/gate")
        self.verify_base(run=lambda *args: self.run_gate_at(submodule, *args))
        bumped = self.bump_gate_submodule(upstream, "tools/gate")
        self.assertEqual(self.git("diff", "--name-only", self.revision, "HEAD").stdout.splitlines(), ["tools/gate"])

        preflight = self._preflight_at(submodule)
        self.assertTrue(preflight["widened"])
        reason = str(preflight["widened_reason"])
        self.assertIn("tools/gate", reason)
        self.assertIn("gate's own root", reason)
        self.assertEqual(preflight["gate_commit"], bumped)
        self.assertEqual(
            preflight["tools_lock_sha256"],
            hashlib.sha256((submodule / "tools.lock.toml").read_bytes()).hexdigest(),
        )

    def test_gate_outside_repository_adds_no_protected_path(self) -> None:
        upstream, _submodule = self.add_gate_submodule("tools/gate")
        self.verify_base(run=lambda *args: self.run_gate_at(upstream, *args))
        self.bump_gate_submodule(upstream, "tools/gate")
        self.assertEqual(self.git("diff", "--name-only", self.revision, "HEAD").stdout.splitlines(), ["tools/gate"])

        preflight = self._preflight_at(upstream)
        self.assertEqual((preflight["widened"], preflight["widened_reason"]), (False, None))
        self.assertEqual(trust.changed_protected_inputs(adapters.load_config(self.repo), ["tools/gate"]), [])

    def test_deleted_module_with_importers_is_in_the_affected_set_or_refused(self) -> None:
        self.verify_base()
        (self.repo / "pkg/a.py").unlink()
        self.assert_preflight_refused("pkg/a.py", "pkg/b.py")

    def test_planner_refuses_a_source_it_cannot_read_or_parse(self) -> None:
        from quality_gate import affected_scope

        self.verify_base()
        self.add_file("pkg/a.py", "def value():\n    return 1\n")
        for raw, cause in ((None, "regular file"), (b"def (\n", "invalid syntax")):
            with self.subTest(cause=cause):
                with mock.patch.object(affected_scope, "read_regular", return_value=raw):
                    self.assert_preflight_refused("pkg/a.py", cause)

    def test_deleted_module_with_a_shebang_importer_is_refused(self) -> None:
        self.add_file("pkg/runner", "#!/usr/bin/env python3\nimport pkg.a\n")
        self.add_file("pkg/b.py", "value = 1\n")
        self.write_case("", "self.assertTrue(True)")
        self.verify_base()
        (self.repo / "pkg/a.py").unlink()
        self.assert_preflight_refused("pkg/a.py", "pkg/runner")

    def test_changed_baseline_widens_and_rejects_an_untouched_file(self) -> None:
        self.write_config(CONFIG.replace(
            'scope = "changed"\nbase = "HEAD"', 'scope = "all"\nbaseline = "character-baseline.toml"',
        ))
        subject = "pkg/untouched.py:U+001B"
        self.add_file("pkg/untouched.py", "# " + chr(27) + "\n")
        baseline = "character-baseline.toml"
        self.add_file(baseline, baseline_text(
            [{"subject": subject, "bound": 1, "reason": "fixture entry"}],
            check="chars", metric_version="source-chars/1",
        ))
        self.verify_base()
        self.add_file(baseline, baseline_text([], check="chars", metric_version="source-chars/1"))
        for scope in ("--preflight", "--full"):
            with self.subTest(scope=scope):
                result, document = self.run_gate(scope, "--diff-base", self.revision)
                self.assertEqual(result.returncode, 1, output(result))
                self.assertEqual(document["decision"], "rejected")
                self.assertEqual(
                    [row["subject"] for row in report_rows(self.check_by_id(document, "chars"), "findings")],
                    [subject],
                )
                if scope == "--preflight":
                    preflight = fixture_mapping(document["preflight"], "preflight")
                    self.assertTrue(preflight["widened"])
                    self.assertIn(baseline, str(preflight["widened_reason"]))

    def test_preflight_uses_readers_for_unchanged_languages(self) -> None:
        from quality_gate import affected_scope

        self.write_config(CONFIG.replace('"*.py", "*.sh"', '"*.py", "*.sh", "*.el"'))
        self.add_file("pkg/bridge.el", ";; an edge supplied by the language driver\n")
        self.verify_base()
        config = adapters.load_config(self.repo)
        inventory_files, classes, violations = files.validate_inventory(self.repo, config)
        self.assertEqual(violations, [])

        def bridge_edges(_graph: GraphSource, sources: list[str], _prepared: object) -> Iterator[Edge]:
            return (Edge(source, "pkg/a.py", 1) for source in sources)

        drivers = dict(adapters.language_drivers())
        drivers[languages.LISP] = dataclasses.replace(drivers[languages.LISP], module_edges=bridge_edges)
        inputs = affected_scope.PlanInputs(
            root=self.repo, config=config, inventory_files=inventory_files, classes=classes, drivers=drivers,
        )
        planned = affected_scope.plan_preflight(inputs, ["pkg/a.py"])
        self.assertIn("pkg/bridge.el", planned.dependent)

        def unreadable(graph: GraphSource, sources: list[str], _prepared: object) -> Iterator[Edge]:
            graph.evidence.reader_refusals.extend(
                ReaderRefusal(file=path, line=1, kind="reader-error", stage="reader", message="invalid form")
                for path in sources
            )
            return iter(())

        drivers[languages.LISP] = dataclasses.replace(drivers[languages.LISP], module_edges=unreadable)
        with self.assertRaisesRegex(
            affected_scope._PreflightRefusalError, r"pkg/bridge\.el:1: invalid form; run the full gate",
        ):
            affected_scope.plan_preflight(inputs, ["pkg/a.py"])

    def test_mutation_keeps_matching_relative_imports(self) -> None:
        source = "from .helpers import value\n"
        test_path = "tests/test_imports.py"
        self.add_file(test_path, source)
        node = ast.parse("def value():\n    return 1\n").body[0]
        assert isinstance(node, ast.FunctionDef)
        function = python_lang.ShapeFunction(
            "helpers.py:value", "helpers.py", "value", node, 1, 2, 1, "value",
        )
        imports = module_graph.PythonImports.from_repository(self.repo, (".",))
        identities = imports.identities([function.path])
        selected = python_lang._tests_by_function(self.repo, [function], [test_path], identities)
        self.assertEqual(selected[function.identity], (test_path,))

    def test_plan_preflight_direct_union_and_widening(self) -> None:
        from quality_gate import affected_scope

        self.verify_base()
        config = adapters.load_config(self.repo)
        inventory_files, classes, violations = files.validate_inventory(self.repo, config)
        self.assertEqual(violations, [])
        inputs = affected_scope.PlanInputs(
            root=self.repo,
            config=config,
            inventory_files=inventory_files,
            classes=classes,
            drivers=adapters.language_drivers(),
            protected_changes=trust.changed_protected_inputs,
        )
        planned = affected_scope.plan_preflight(inputs, ["pkg/a.py"])
        self.assertEqual(planned.changed, ("pkg/a.py",))
        self.assertEqual(planned.dependent, ("pkg/b.py",))
        self.assertEqual(planned.owning_tests, ("tests/test_cases.py",))
        self.assertEqual(planned.affected_files(), ("pkg/a.py", "pkg/b.py", "tests/test_cases.py"))
        widened = affected_scope.plan_preflight(inputs, ["quality-gate.toml"])
        self.assertTrue(widened.widened)
        self.assertIn("quality-gate.toml", widened.widened_reason or "")

    def test_gate_submodule_pin_bump_widens_even_when_git_ignores_submodules(self) -> None:
        upstream, submodule = self.add_gate_submodule("tools/gate")
        self.verify_base(run=lambda *args: self.run_gate_at(submodule, *args))
        self.bump_gate_submodule(upstream, "tools/gate")
        self.add_file("pkg/a.py", "value = 1\nother = 2\n")
        self.git("config", "diff.ignoreSubmodules", "all")

        preflight = self._preflight_at(submodule)
        self.assertTrue(preflight["widened"])
        reason = str(preflight["widened_reason"])
        self.assertIn("tools/gate", reason)
        self.assertIn("gate's own root", reason)

    def test_symlink_alias_and_its_importers_are_included_when_target_changes(self) -> None:
        self.add_file("pkg/real.py", "value = 1\n")
        (self.repo / "pkg/alias.py").symlink_to("real.py")
        self.add_file("pkg/consumer.py", "import pkg.alias\n")
        self.verify_base()
        self.add_file("pkg/real.py", "value = 2\n")

        result, document = self.run_gate("--preflight", "--diff-base", self.revision)
        self.assertEqual(result.returncode, 0, output(result))
        affected = fixture_mapping(document["preflight"], "preflight")["affected"]
        assert isinstance(affected, dict)
        self.assertIn("pkg/alias.py", affected["dependent"])
        self.assertIn("pkg/consumer.py", affected["dependent"])

    def test_protected_input_change_widens_before_graph_extraction(self) -> None:
        self.add_file("pkg/broken.py", "def broken(:\n")
        self.verify_base()
        self.write_config(CONFIG + "\n# policy doc edit\n")

        preflight = self._preflight_ok()
        self.assertTrue(preflight["widened"])
        self.assertIn("quality-gate.toml", str(preflight["widened_reason"]))
        affected = fixture_mapping(preflight["affected"], "affected")
        self.assertFalse(affected["graph_evaluated"])

    def test_cross_root_rename_and_relative_shell_deletion_are_handled(self) -> None:
        policy = (
            CONFIG.replace(
                'schema = 2',
                'schema = 2\npython_import_roots = ["src", "lib", "."]',
            )
            + '\n[[rule]]\npattern = "src/mod/*.py"\nclass = "source"\nreason = "Primary root"\n'
            + '\n[[rule]]\npattern = "lib/mod/*.py"\nclass = "source"\nreason = "Secondary root"\n'
        )
        self.write_config(policy)
        self.add_file("src/mod/item.py", "value = 1\n")
        self.add_file("src/mod/use.py", "import mod.item\n")
        self.add_file("lib/mod/other.py", "other = 1\n")
        self.add_file("pkg/lib.sh", "#!/bin/bash\nhelper() { :; }\n")
        self.add_file("pkg/run.sh", "#!/bin/bash\nsource ./lib.sh\n")
        self.verify_base()

        with self.subTest(case="cross-root-rename"):
            (self.repo / "src/mod/item.py").rename(self.repo / "lib/mod/item.py")
            result, document = self.run_gate("--preflight", "--diff-base", self.revision)
            self.assertEqual(result.returncode, 0, output(result))
            self.assertEqual(document["decision"], "preflight")
            (self.repo / "lib/mod/item.py").rename(self.repo / "src/mod/item.py")

        with self.subTest(case="relative-shell-delete"):
            (self.repo / "pkg/lib.sh").unlink()
            self.assert_preflight_refused("pkg/lib.sh", "pkg/run.sh")

    def test_preflight_reuses_planned_graph_cache_for_module_graph_check(self) -> None:
        from quality_gate import checks as checks_module
        from quality_gate import runner

        policy = CONFIG.replace(
            'checks = ["lint", "tests", "chars"]',
            'checks = ["lint", "tests", "chars", "graph"]',
        ).replace(
            'checks = ["tests"]',
            'checks = ["tests", "graph"]',
        ) + (
            '\n[checks.graph]\n'
            'adapter = "module_graph"\n'
            'tier = 1\n'
            'enforcement = "enforced"\n'
            'classes = ["source", "test"]\n'
        )
        self.write_config(policy)
        self.verify_base()
        self.add_file("pkg/a.py", "value = 1\nother = 2\n")
        config = adapters.load_config(self.repo)
        scope = files.requested_scope(preflight=True)
        files.resolve_scope(self.repo, scope, None, self.revision)
        with (
            mock.patch.object(
                module_graph, "_dependencies", wraps=module_graph._dependencies,
            ) as deps,
            mock.patch.object(runner, "CHECK_POOL", 1),
            contextlib.redirect_stdout(io.StringIO()),
            contextlib.redirect_stderr(io.StringIO()),
        ):
            code = checks_module.command_check(
                self.repo,
                config,
                options=checks_module.CheckOptions(scope=scope, json_output=True),
            )
        self.assertEqual(code, 0)
        self.assertEqual(deps.call_count, 1)

    def test_failure_planted_in_a_dependent_of_a_changed_file_is_caught(self) -> None:
        policy = (
            CONFIG.replace('"lint", "tests", "chars"', '"lint", "tests", "chars", "comments"')
            + '\n[checks.comments]\nadapter = "comments"\ntier = 1\nenforcement = "enforced"\n'
        )
        self.write_config(policy)
        self.add_file("pkg/b.py", "import pkg.a  # finding in an untouched importer\n")
        self.add_file(
            "pkg/loader.py",
            "import importlib\n\ndef load(name):\n    return importlib.import_module(name)  # load at runtime\n",
        )
        self.commit_all()
        base = self.git("rev-parse", "HEAD").stdout.strip()
        self.add_file("pkg/a.py", "value = 1\nother = 2\n")

        result, document = self.run_gate("--preflight", "--diff-base", base)
        self.assertEqual(result.returncode, 1, output(result))
        self.assertEqual(document["decision"], "rejected")
        preflight = fixture_mapping(document["preflight"], "preflight")
        self.assertFalse(preflight["widened"])
        affected = fixture_mapping(preflight["affected"], "preflight.affected")
        self.assertEqual(affected["changed"], ["pkg/a.py"])
        self.assertEqual(affected["dependent"], ["pkg/b.py", "pkg/loader.py"])
        measured = fixture_mapping(preflight["checks"], "preflight.checks")
        self.assertEqual(measured["comments"], {"part": "scoped", "measured": "affected"})
        check = self.check_by_id(document, "comments")
        self.assertEqual(check["outcome"], "fail")
        self.assertEqual([self._finding_path(row) for row in self._scoped_findings(check)], ["pkg/b.py", "pkg/loader.py"])

    @staticmethod
    def _finding_path(row: dict[str, object]) -> str:
        if "path" in row:
            return _text(row["path"])
        locations = _rows(row.get("locations", []))
        if locations:
            return _text(locations[0]["path"])
        return _text(row["subject"]).rpartition(":")[0]

    @staticmethod
    def _scoped_findings(check: dict[str, object]) -> list[dict[str, object]]:
        rows = report_rows(check, "findings")
        if rows:
            return rows
        return report_rows(check, "measurement", "findings")

    def test_scoped_findings_equal_full_findings_restricted_to_the_affected_files(self) -> None:
        scoped_adapters = {
            name for name, descriptor in adapters.ADAPTERS.items()
            if descriptor.preflight == "scoped"
        }
        cases = {
            "source_chars": ('scope = "all"\n', '', "value = 1  # \x1b\n"),
            "comments": ("", "", "value = 1  # fixture comment\n"),
            "swallowed_errors": ("", "", "try:\n    value = 1\nexcept Exception:\n    pass\n"),
            "names": ("", '\n[names]\nbanned = ["tmp"]\nmin_length = 2\n', "tmp = 1\n"),
            "untyped_interior": (
                'boundary = []\nsources = ["json.loads"]\n', "",
                'import json\nvalue = json.loads("{}")\n',
            ),
        }
        for adapter_name, (options, policy_suffix, bad_snippet) in cases.items():
            with self.subTest(adapter=adapter_name):
                policy = (
                    CONFIG.replace('"lint", "tests", "chars"', '"lint", "tests", "target"')
                    + f'\n[checks.target]\nadapter = "{adapter_name}"\ntier = 1\nenforcement = "enforced"\n'
                    + options + policy_suffix
                )
                self.write_config(policy)
                self.add_file("pkg/b.py", "import pkg.a\n" + bad_snippet)
                self.add_file("pkg/unrelated.py", bad_snippet)
                self.commit_all()
                base = self.git("rev-parse", "HEAD").stdout.strip()
                self.add_file("pkg/a.py", "value = 2\n" + bad_snippet)

                full_result, full_doc = self.run_gate("--full", "--diff-base", base)
                pre_result, pre_doc = self.run_gate("--preflight", "--diff-base", base)
                self.assertEqual(full_result.returncode, 1, output(full_result))
                self.assertEqual(pre_result.returncode, 1, output(pre_result))
                preflight = fixture_mapping(pre_doc["preflight"], "preflight")
                affected = set(_strings(preflight["affected_files"]))
                full = self._scoped_findings(self.check_by_id(full_doc, "target"))
                preflight_rows = self._scoped_findings(self.check_by_id(pre_doc, "target"))
                self.assertEqual(
                    {self._finding_path(row) for row in full},
                    {"pkg/a.py", "pkg/b.py", "pkg/unrelated.py"},
                )
                self.assertEqual(
                    preflight_rows, [row for row in full if self._finding_path(row) in affected],
                )
        self.write_config(
            CONFIG.replace('"lint", "tests", "chars"', '"lint", "tests", "chars", "environment"')
            + '\n[checks.environment]\nadapter = "env_surface"\ntier = 1\nenforcement = "enforced"\n'
        )
        self.add_file("pkg/a.py", "value = 1\n")
        self.add_file("pkg/assign.sh", '#!/bin/bash\nFIXTURE_ENV_VAR=local\n')
        self.add_file("pkg/read.sh", '#!/bin/bash\nprintf "%s\\n" "$FIXTURE_ENV_VAR"\n')
        self.verify_base()
        self.add_file("pkg/read.sh", '#!/bin/bash\nprintf "%s\\n" "${FIXTURE_ENV_VAR}"\n')
        full_result, full_doc = self.run_gate("--full", "--diff-base", self.revision)
        pre_result, pre_doc = self.run_gate("--preflight", "--diff-base", self.revision)
        self.assertEqual(full_result.returncode, 0, output(full_result))
        self.assertEqual(pre_result.returncode, 0, output(pre_result))
        self.assertEqual(report_value(pre_doc, "preflight", "checks", "environment"), {
            "part": "whole", "measured": "tree",
        })
        self.assertEqual(scoped_adapters, cases.keys(), "case table must cover every scoped adapter")

    def test_changed_checks_share_the_planned_live_set(self) -> None:
        self.write_config(
            CONFIG.replace('"lint", "tests", "chars"', '"lint", "tests", "chars", "chars-again"')
            + '\n[checks.chars-again]\nadapter = "source_chars"\ntier = 1\n'
            + 'enforcement = "enforced"\nscope = "changed"\nbase = "HEAD"\n'
        )
        self.add_file("pkg/untouched.py", "# " + chr(27) + "\n")
        self.verify_base()
        self.add_file("pkg/a.py", "value = 1  # " + chr(27) + "\n")
        with mock.patch.object(files, "_live_diff_paths", side_effect=[
            ["pkg/a.py"], ["pkg/untouched.py"],
        ]) as live_paths:
            result, document = self.run_gate("--full", "--diff-base", self.revision)
        self.assertEqual(result.returncode, 1, output(result))
        for check_id in ("chars", "chars-again"):
            findings = report_rows(self.check_by_id(document, check_id), "findings")
            self.assertEqual([row["subject"] for row in findings], ["pkg/a.py:U+001B"])
        live_paths.assert_called_once()

    def test_scoped_check_reads_only_affected_files(self) -> None:
        policy = (
            CONFIG.replace('scope = "changed"\nbase = "HEAD"', 'scope = "all"')
            .replace('"lint", "tests", "chars"', '"lint", "tests", "chars", "comments"')
            + '\n[checks.comments]\nadapter = "comments"\ntier = 1\nenforcement = "enforced"\n'
        )
        self.write_config(policy)
        self.add_file("pkg/unrelated.py", "other = 1\n")
        self.verify_base()
        self.add_file("pkg/b.py", "import pkg.a\nvalue = 3\n")
        with (
            mock.patch.object(source_chars, "_scan_file", wraps=source_chars._scan_file) as scan,
            mock.patch.object(
                comments, "_python_findings", wraps=comments._python_findings,
            ) as comment_read,
        ):
            result, document = self.run_gate("--preflight", "--diff-base", self.revision)
        self.assertEqual(result.returncode, 0, output(result))
        self.assertEqual(document["decision"], "preflight")
        self.assertEqual([call.args[1] for call in scan.call_args_list], ["pkg/b.py"])
        self.assertEqual([call.args[1] for call in comment_read.call_args_list], ["pkg/b.py"])

    def test_preflight_changed_source_chars_uses_the_net_live_diff(self) -> None:
        original = "import pkg.a  # \x1b\n"
        self.add_file("pkg/b.py", original)
        self.commit_all()
        base = self.git("rev-parse", "HEAD").stdout.strip()
        self.add_file("pkg/b.py", "import pkg.a\n")
        self.commit_all()
        self.add_file("pkg/b.py", original)
        self.git("add", "--", "pkg/b.py")

        full, full_doc = self.run_gate("--full", "--diff-base", base)
        preflight, preflight_doc = self.run_gate("--preflight", "--diff-base", base)
        self.assertEqual(full.returncode, 0, output(full))
        self.assertEqual(preflight.returncode, 0, output(preflight))
        self.assertEqual(report_value(preflight_doc, "preflight", "affected_files"), ["pkg/b.py"])
        for document in (full_doc, preflight_doc):
            self.assertEqual(report_rows(self.check_by_id(document, "chars"), "findings"), [])

    def test_preflight_scoped_baseline_reports_stale_and_keeps_present_unmeasured(self) -> None:
        self.write_config(CONFIG.replace(
            'scope = "changed"\nbase = "HEAD"', 'scope = "all"\nbaseline = "character-baseline.toml"',
        ))
        self.add_file("pkg/untouched.py", "value = 1\n")
        removed = self.add_file("pkg/removed.py", "value = 1\n")
        entries = [
            {"subject": f"pkg/{name}.py:U+001B", "bound": 1, "reason": "fixture entry"}
            for name in ("missing", "removed", "untouched")
        ]
        self.add_file("character-baseline.toml", baseline_text(
            entries, check="chars", metric_version="source-chars/1",
        ))
        self.commit_all()
        base = self.git("rev-parse", "HEAD").stdout.strip()
        removed.unlink()

        full, full_doc = self.run_gate("--full", "--diff-base", base)
        preflight, preflight_doc = self.run_gate("--preflight", "--diff-base", base)
        self.assertEqual(full.returncode, 1, output(full))
        self.assertEqual(preflight.returncode, 1, output(preflight))
        full_check = self.check_by_id(full_doc, "chars")
        scoped_check = self.check_by_id(preflight_doc, "chars")
        self.assertEqual(
            {row["subject"] for row in report_rows(full_check, "findings")},
            {"pkg/missing.py:U+001B", "pkg/removed.py:U+001B"},
        )
        self.assertEqual(
            {row["subject"] for row in report_rows(scoped_check, "findings")},
            {"pkg/missing.py:U+001B", "pkg/removed.py:U+001B"},
        )
        self.assertIn("pkg/untouched.py:U+001B", _strings(scoped_check["unmeasured_baseline_entries"]))

    def test_stale_baseline_entry_outside_affected_files_is_still_caught(self) -> None:
        self.write_config(CONFIG.replace(
            'scope = "changed"\nbase = "HEAD"', 'scope = "all"\nbaseline = "character-baseline.toml"',
        ))
        self.add_file("character-baseline.toml", baseline_text(
            [{"subject": "pkg/missing.py:U+001B", "bound": 1, "reason": "fixture entry"}],
            check="chars", metric_version="source-chars/1",
        ))
        self.commit_all()
        base = self.git("rev-parse", "HEAD").stdout.strip()
        self.add_file("pkg/a.py", "value = 2\n")

        full, full_doc = self.run_gate("--full", "--diff-base", base)
        preflight, preflight_doc = self.run_gate("--preflight", "--diff-base", base)
        self.assertEqual(full.returncode, 1, output(full))
        self.assertEqual(full_doc["decision"], "rejected")
        self.assertEqual(preflight.returncode, 1, output(preflight))
        self.assertEqual(preflight_doc["decision"], "rejected")
        for document in (full_doc, preflight_doc):
            findings = report_rows(self.check_by_id(document, "chars"), "findings")
            self.assertEqual([row["subject"] for row in findings], ["pkg/missing.py:U+001B"])
            self.assertEqual(findings[0]["error"], "stale baseline entry")

    def test_test_cost_and_fails_first_share_native_test_discovery(self) -> None:
        from quality_gate import checks as checks_module
        from quality_gate import fails_first, runner

        policy = (
            CONFIG.replace('"lint", "tests", "chars"', '"lint", "tests", "chars", "cost", "fails"')
            .replace('checks = ["tests"]', 'checks = ["tests", "cost", "fails"]')
            + '\n[checks.cost]\nadapter = "test_cost"\ntier = 1\nenforcement = "enforced"\n'
            + 'requires = "tests"\nmax_test_cost_medians = 10\n'
            + 'reasons.max_test_cost_medians = "fixture"\n'
            + '\n[checks.fails]\nadapter = "fails_first"\ntier = 1\nenforcement = "enforced"\n'
            + 'test_classes = ["test"]\n'
        )
        self.write_config(policy)
        self.verify_base()
        self.add_file(
            "tests/test_cases.py",
            (self.repo / "tests/test_cases.py").read_text(encoding="utf-8")
            + "\n    def test_extra(self):\n        self.assertEqual(1, 1)\n",
        )
        config = adapters.load_config(self.repo)
        scope = files.requested_scope(full=True)
        files.resolve_scope(self.repo, scope, None, self.revision)
        original = fails_first._Suite.discover
        calls = 0

        def counting(suite_self: fails_first._Suite, root: Path) -> object:
            nonlocal calls
            calls += 1
            return original(suite_self, root)

        with (
            mock.patch.object(fails_first._Suite, "discover", counting),
            mock.patch.object(runner, "CHECK_POOL", 1),
            contextlib.redirect_stdout(io.StringIO()),
            contextlib.redirect_stderr(io.StringIO()),
        ):
            checks_module.command_check(
                self.repo,
                config,
                options=checks_module.CheckOptions(scope=scope, json_output=True),
            )
        self.assertEqual(calls, 2)

    def test_scoped_comments_check_catches_finding_through_symlink_alias(self) -> None:
        policy = (
            CONFIG
            + '\n[classes.alias]\ncode = true\ndescription = "Alias sources"\nchecks = ["comments", "tests"]\n'
            + '\n[[rule]]\npattern = "aliases/*.py"\nclass = "alias"\nreason = "Tracked symlink alias"\n'
            + '\n[checks.comments]\nadapter = "comments"\ntier = 1\nenforcement = "enforced"\n'
        )
        self.write_config(policy)
        self.add_file("pkg/real.py", "value = 1\n")
        (self.repo / "aliases").mkdir()
        (self.repo / "aliases/alias.py").symlink_to("../pkg/real.py")
        self.verify_base()
        self.add_file("pkg/real.py", "value = 1  # prohibited comment\n")

        full, full_doc = self.run_gate("--full", "--diff-base", self.revision)
        preflight, preflight_doc = self.run_gate("--preflight", "--diff-base", self.revision)
        self.assertEqual(full.returncode, 1, output(full))
        self.assertEqual(preflight.returncode, 1, output(preflight))
        self.assertEqual(preflight_doc["decision"], "rejected")
        self.assertEqual(
            [self._finding_path(row) for row in self._scoped_findings(self.check_by_id(preflight_doc, "comments"))],
            ["aliases/alias.py"],
        )


class TrustedPreflightTests(support_trust.TrustCase):
    def test_trusted_preflight_uses_the_trusted_policy_when_the_candidate_weakens_it(self) -> None:
        config = BASE_CONFIG.replace(
            'checks = ["smoke"]', 'checks = ["smoke", "chars"]'
        ) + (
            '\n[checks.chars]\n'
            'adapter = "source_chars"\n'
            'tier = 1\n'
            'enforcement = "enforced"\n'
            'scope = "all"\n'
        )
        self.write_config(config)
        revision = self.directory_revision()
        base_sha = self.git("rev-parse", "HEAD").stdout.strip()
        trusted_sha = hashlib.sha256(
            (Path(revision) / "quality-gate.toml").read_bytes()
        ).hexdigest()
        self.add_file("a.py", "value = 1  # " + chr(27) + "\n")
        weakened = config.replace(
            '[checks.chars]\nadapter = "source_chars"\ntier = 1\nenforcement = "enforced"',
            '[checks.chars]\nadapter = "source_chars"\ntier = 1\nenforcement = "advisory"',
        )
        self.write_config(weakened)

        untrusted, untrusted_doc = self.run_json("--preflight", "--diff-base", base_sha)
        self.assertEqual(untrusted.returncode, 0, output(untrusted))
        self.assertEqual(untrusted_doc["decision"], "preflight")
        self.assertEqual(self.check_by_id(untrusted_doc, "chars")["enforcement"], "advisory")

        result, document = self.trust_json(revision, "--preflight", "--diff-base", base_sha)
        self.assertEqual(result.returncode, 1, output(result))
        self.assertEqual(document["schema"], 4)
        self.assertEqual(document["scope"], "preflight")
        self.assertEqual(document["decision"], "blocked")
        self.assertEqual(document["policy_sha256"], trusted_sha)
        self.assertEqual(self.protected(document, "quality-gate.toml")["status"], "blocked")
        chars_row = self.check_by_id(document, "chars")
        self.assertEqual(chars_row["enforcement"], "enforced")
        self.assertEqual(chars_row["outcome"], "fail")
        self.assertFalse(chars_row["satisfied"])
        not_covered = report_rows(document, "preflight", "not_covered")
        self.assertEqual([row["id"] for row in not_covered], ["smoke"])


class PreflightAdapterTests(unittest.TestCase):
    def test_every_adapter_declares_its_preflight_part(self) -> None:
        from quality_gate import adapter_core

        self.assertTrue(adapters.ADAPTERS)
        for name, descriptor in adapters.ADAPTERS.items():
            with self.subTest(adapter=name):
                self.assertIn(descriptor.preflight, adapter_core.PreflightPart)
                requires_suite = (
                    descriptor.runs_suite
                    or descriptor.requires_tests
                    or descriptor.requires_adapter is not None
                )
                if requires_suite:
                    self.assertEqual(descriptor.preflight, "not_covered")
        invalid = dataclasses.replace(FLOOR_STUB, name="bad-preflight-fixture")
        object.__setattr__(invalid, "preflight", "invalid")
        with mock.patch.dict(adapters.ADAPTERS):
            with self.assertRaisesRegex(ValueError, "preflight"):
                adapters._register_adapter(invalid)
