"""Exercise review-only change cost through committed Git fixtures."""
import tomllib
from unittest import mock

from support import (
    BASE_CONFIG, PARTIAL_EXIT, TOOLS_LOCK, FixtureCase, report_object, report_text, report_value,
)

from quality_gate import adapters, change_cost, checks, files, module_graph, python_lang
from quality_gate.policy import Config, ConfigError

__all__ = ()


class ChangeCostTests(FixtureCase):
    def test_reports_the_added_definition_import_key_and_environment_read(self) -> None:
        config = BASE_CONFIG + "\n[hygiene]\n"
        self.write_config(config)
        self.add_file("a.py", "import os\n")
        self.add_file("b.py", "")
        self.commit_all()
        self.add_file("a.py", "import os\nimport b\n\ndef added():\n    return os.getenv('FIXTURE')\n")
        self.write_config(config + 'forbidden_paths = ["*.unwanted"]\n')
        self.commit_all()
        self.add_file("a.py", "this working copy is not Python\n")

        run, result = self.run_json("--full", "--diff-base", "HEAD^")
        self.assertEqual(run.returncode, 0, run.stderr)
        self.assertEqual(result["decision"], "accepted")
        unavailable = {"status": "not measured", "reason": "no language-neutral CLI option driver"}
        self.assertEqual(result["change_cost"], {
            "lines_added": 5, "lines_removed": 0,
            "definitions_added": 1, "definitions_removed": 0,
            "files_added": 0, "files_removed": 0,
            "modules_added": 0, "modules_removed": 0,
            "import_edges_added": 1, "import_edges_removed": 0,
            "policy_keys_added": 1, "policy_keys_removed": 0,
            "cli_options_added": unavailable, "cli_options_removed": unavailable,
            "environment_reads_added": 1, "environment_reads_removed": 0,
            "tool_pins_added": 0, "tool_pins_removed": 0,
        })
        self.assertEqual(
            [line for line in run.stderr.splitlines() if line.startswith("check: change cost:")],
            ["check: change cost: lines_added=5, definitions_added=1, import_edges_added=1, "
             "policy_keys_added=1, environment_reads_added=1"],
        )

    def test_removing_classification_policy_counts_each_retired_key(self) -> None:
        self.write_config(BASE_CONFIG + """
[classes.doc]
code = false
description = "Documentation"

[[rule]]
pattern = "*.md"
class = "doc"
reason = "Markdown documents"

[[rule]]
pattern = "LICENSE"
class = "doc"
reason = "Licence text"
""")
        self.commit_all()
        self.write_config(BASE_CONFIG)
        self.commit_all()

        run, result = self.run_json("--full", "--diff-base", "HEAD^")
        self.assertEqual(run.returncode, 0, run.stderr)
        cost = report_object(result, "change_cost")
        self.assertEqual((cost["policy_keys_added"], cost["policy_keys_removed"]), (0, 11))

    def test_omits_change_cost_without_a_base(self) -> None:
        self.commit_all()
        run, result = self.run_json("--full")
        self.assertEqual(run.returncode, 0, run.stderr)
        self.assertNotIn("change_cost", result)
        self.assertNotIn("check: change cost:", run.stderr)
        _, with_base = self.run_json("--full", "--diff-base", "HEAD")
        self.assertIn("change_cost", with_base)

    def test_may_be_code_files_are_measured_by_change_cost(self) -> None:
        self.add_file("launch", "#!/usr/bin/env mystery\n")
        self.add_file("run", "echo hello\n").chmod(0o755)
        self.commit_all()
        endpoint = change_cost._Endpoint(
            self.repo, "HEAD", self.base / "stage", {"launch": "100644", "run": "100755"},
        )
        self.assertEqual(set(endpoint.sources), {"launch", "run"})

    def test_missing_language_driver_marks_source_counts_unavailable(self) -> None:
        self.commit_all()
        self.add_file("unsupported.js", "const example = 1;\n")
        self.commit_all()

        run, result = self.run_json("--full", "--diff-base", "HEAD^")
        self.assertEqual(run.returncode, 1, run.stderr)
        self.assertIn(
            "inventory/unclassified-file: unsupported.js: unclassified "
            "(programming language suffix .js has no reader; move or rename it)",
            run.stderr,
        )
        cost = report_object(result, "change_cost")
        self.assertEqual(report_value(cost, "lines_added"), 1)
        self.assertEqual(report_value(cost, "files_added"), 1)
        for field in ("definitions", "import_edges", "environment_reads"):
            added = report_object(cost, f"{field}_added")
            self.assertEqual(added["status"], "not measured")
            self.assertIn("unsupported.js", report_text(added, "reason"))
            self.assertEqual(cost[f"{field}_removed"], added)

    def test_change_cost_never_extracts_a_repository_graph_or_reads_untouched_source(self) -> None:
        self.add_file("untouched.py", "not valid Python !\n")
        self.add_file("changed.py", "pass\n")
        self.commit_all()
        self.add_file("changed.py", "import untouched\n")
        self.commit_all()
        try:
            config: Config | None = adapters.load_config(self.repo)
        except ConfigError:
            config = None
        self.assertIsNotNone(config)
        assert config is not None
        scope = files.CheckScope.requested(full=True)
        scope.resolve(self.repo, "HEAD^")
        with (
            mock.patch.object(module_graph, 'read_graph') as extract,
            mock.patch.object(module_graph, '_dependencies') as dependencies,
            mock.patch.object(
                files.Repository, "run", autospec=True, side_effect=files.Repository.run,
            ) as git,
            mock.patch("sys.stdout"),
        ):
            selection = checks._RunSelection(only_ids=None, scope=scope, json_output=False)
            code, document = checks._run_check_engine(self.repo, config, selection=selection, results=[])
            checks._attach_run_measurements(self.repo, document, selection=selection)
        extract.assert_not_called()
        dependencies.assert_not_called()
        blobs = [call.args[1][1].partition(":")[2] for call in git.call_args_list
                 if call.args[1][0] == "show"]
        self.assertCountEqual(blobs, ["changed.py"] * 2)
        self.assertEqual(code, 0)
        self.assertEqual(document["change_cost"]["import_edges_added"], 1)

    def test_first_and_last_owned_file_and_repin_count_in_both_directions(self) -> None:
        config = BASE_CONFIG + """
[checks.module-graph]
adapter = "module_graph"
"""
        self.write_config(config)
        lock = TOOLS_LOCK.read_text(encoding="utf-8")
        self.add_file("tools.lock.toml", lock)
        self.add_file("old/old.py", "import os\n")
        self.commit_all()
        (self.repo / "old/old.py").unlink()
        (self.repo / "old").rmdir()
        self.add_file("new/new.py", "import sys\n")
        self.add_file("retained.py", "")
        self.add_file("tools.lock.toml", lock.replace('version = "5.4.1"', 'version = "5.4.2"'))
        self.commit_all()

        run, result = self.run_json("--only", "smoke", "--diff-base", "HEAD^")
        self.assertEqual(run.returncode, PARTIAL_EXIT, run.stderr)
        cost = report_object(result, "change_cost")
        self.assertEqual((report_value(cost, "files_added"), report_value(cost, "files_removed")), (2, 1))
        for field in ("modules", "tool_pins", "import_edges"):
            self.assertEqual((cost[f"{field}_added"], cost[f"{field}_removed"]), (1, 1))

    def test_elisp_reads_declared_targets_without_a_provider_snapshot(self) -> None:
        self.add_file("program.el", "(provide 'program)\n")
        self.add_file("provider.el", "(provide 'provider)\n")
        self.commit_all()
        self.add_file("program.el", "(require 'provider)\n(defun added () (getenv \"FIXTURE\"))\n"
                                   "(provide 'program)\n")
        self.commit_all()

        run, result = self.run_json("--full", "--diff-base", "HEAD^")
        self.assertEqual(run.returncode, 0, run.stderr)
        cost = report_object(result, "change_cost")
        for field in ("definitions", "import_edges", "environment_reads"):
            self.assertEqual((cost[f"{field}_added"], cost[f"{field}_removed"]), (1, 0))

    def test_python_drivers_report_qualified_definitions_and_declared_targets(self) -> None:
        path = "pkg/reader.py"
        self.add_file(path, "import importlib\nimport os\nfrom . import local\n"
                            "class Reader:\n"
                            "    async def read(self):\n"
                            "        importlib.import_module('.peer', 'pkg')\n"
                            "        return os.environ['KEY']\n")
        self.assertEqual(adapters._python_definitions(self.repo, path), [f"{path}:Reader.read"])
        self.assertCountEqual(python_lang.measure_outgoing_edges(self.repo, path), [
            (path, "import", "importlib"), (path, "import", "os"),
            (path, "import", ".local"), (path, "import", "pkg.peer"),
        ])
        self.assertEqual(list(adapters._python_environment_reads(self.repo, path)), [
            ("read", path, "KEY"),
        ])

    def test_python_dynamic_import_requires_a_package_for_relative_names(self) -> None:
        path = "reader.py"
        self.add_file(path, "import importlib\nimportlib.import_module('.peer', __package__)\n")
        with self.assertRaisesRegex(ValueError, "relative dynamic import has no package"):
            list(python_lang.measure_outgoing_edges(self.repo, path))

    def test_python_path_load_counts_literal_targets_and_rejects_computed_ones(self) -> None:
        path = "reader.py"
        self.add_file(path, 'import runpy\nrunpy.run_path("settings.py")\n')
        self.assertEqual(list(python_lang.measure_outgoing_edges(self.repo, path)), [
            (path, "import", "runpy"), (path, "path-load", "settings.py"),
        ])
        self.add_file(path, "import runpy\nrunpy.run_path(settings)\n")
        with self.assertRaisesRegex(ValueError, "path-load target is computed"):
            list(python_lang.measure_outgoing_edges(self.repo, path))

    def test_elisp_drivers_distinguish_filename_loads_and_environment_writes(self) -> None:
        path = "reader.el"
        self.add_file(path, '(load "settings")\n'
                            '(defun read-key () (getenv "KEY"))\n'
                            '(setenv "KEY" "value")\n')
        self.assertEqual(adapters._elisp_definitions(self.repo, path), [f"{path}:read-key"])
        try:
            from quality_gate.elisp_lang import measure_outgoing_edges
            edges = list(measure_outgoing_edges(self.repo, path))
        except (ImportError, NotImplementedError) as error:
            self.fail(f"missing elisp outgoing edge reader: {error}")
        self.assertEqual(edges, [
            (path, "load", "settings", True, True, False),
        ])
        self.assertEqual(list(adapters._elisp_environment_reads(self.repo, path)), [
            ("read", path, "KEY"),
        ])

    def test_shell_drivers_report_literal_loads_and_reject_computed_targets(self) -> None:
        path = "reader.sh"
        self.add_file(path, '#!/bin/sh\n. ./settings.sh\nprintf "%s" "$KEY"\n')
        self.assertEqual(list(adapters._shell_outgoing_edges(self.repo, path)), [
            (path, "source", "./settings.sh"),
        ])
        self.assertEqual(list(adapters._shell_environment_reads(self.repo, path)), [
            ("read", path, "KEY"),
        ])
        self.add_file(path, '#!/bin/sh\n. "$SETTINGS"\n')
        with self.assertRaisesRegex(ValueError, "computed|dynamic|literal|expansion"):
            list(adapters._shell_outgoing_edges(self.repo, path))

    def test_binary_lines_do_not_prevent_other_counts_and_missing_head_has_reasons(self) -> None:
        self.commit_all()
        self.add_file("data.bin", b"\x00\x01")
        self.commit_all()

        with self.assertRaisesRegex(change_cost.MeasurementUnavailableError, "data.bin.*binary"):
            change_cost._lines(self.repo, "HEAD^", "HEAD")
        cost = adapters.measure_change_cost(self.repo, "HEAD^", "HEAD")
        self.assertEqual(cost["files_added"], 1)
        self.assertEqual(cost["lines_added"], cost["lines_removed"])
        self.assertEqual(report_text(cost, "lines_added", "status"), "not measured")
        missing = adapters.measure_change_cost(self.repo, "HEAD^", None)
        self.assertEqual(set(missing), set(cost))
        self.assertEqual(set(report_text(row, "reason") for row in missing.values()), {
            "the candidate revision is unavailable",
        })

    def test_an_undecodable_policy_leaves_folder_modules_measured(self) -> None:
        self.write_config("[invalid\n")
        self.commit_all()
        endpoint = change_cost._Endpoint(
            self.repo, "HEAD", self.base / "stage", {"quality-gate.toml": "100644"},
        )
        with self.assertRaises(tomllib.TOMLDecodeError):
            _ = endpoint.policy_data
        try:
            modules = endpoint.occupied_modules()
        except tomllib.TOMLDecodeError as error:
            self.fail(f"module occupancy read the policy: {error}")
        self.assertEqual(modules, {"root"})

    def test_policy_and_tool_deltas_when_files_are_removed(self) -> None:
        self.add_file("tools.lock.toml", TOOLS_LOCK.read_bytes())
        self.commit_all()
        for path in ("quality-gate.toml", "tools.lock.toml"):
            (self.repo / path).unlink()
        self.commit_all()
        paths = files.Repository(self.repo).raw_diff("HEAD^", "HEAD", "change-cost paths")
        before = change_cost._Endpoint(self.repo, "HEAD^", self.base / "before",
                                      {row.path: row.old_mode for row in paths})
        after = change_cost._Endpoint(self.repo, "HEAD", self.base / "after",
                                     {row.path: row.new_mode for row in paths})

        self.assertIn("schema", before.policy_data)
        self.assertEqual(after.policy_data, {})
        self.assertIn("quality-gate.toml", before.tree_paths)
        self.assertNotIn("quality-gate.toml", after.tree_paths)
        self.assertNotIn("module_contracts", vars(type(before.policy_document)))
        self.assertEqual(change_cost._modules(before, after, paths), (0, 0))
        self.assertEqual(change_cost._policy_change(before, after),
                         (0, len(set(change_cost._policy_keys(before.policy_data)))))
        self.assertEqual(change_cost._tool_change(before, after), (0, len(tuple(before.tool_pins()))))

    def test_source_deltas_preserve_known_counts_when_environment_access_is_computed(self) -> None:
        self.add_file("reader.py", "import os\n")
        self.commit_all()
        self.add_file("reader.py", "import os\nfrom sys import argv\nos.getenv(argv[1])\n")
        self.commit_all()
        before = change_cost._Endpoint(self.repo, "HEAD^", self.base / "before", {"reader.py": "100644"})
        after = change_cost._Endpoint(self.repo, "HEAD", self.base / "after", {"reader.py": "100644"})

        edges = change_cost._source_change(before, after, "outgoing_edges", adapters._source_driver)
        self.assertEqual(edges, (1, 0))
        try:
            changed = change_cost._environment_change(before, after, adapters._source_driver)
        except change_cost.MeasurementUnavailableError as error:
            self.fail(str(error))
        self.assertEqual(changed, (1, 0))
