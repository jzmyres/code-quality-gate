"""Exercise survey and check snapshots through the command line."""
from __future__ import annotations

import contextlib
import dataclasses
import json
from collections.abc import Mapping
from unittest import mock

from support import PARTIAL_EXIT, FixtureCase, caller_environment, output, report_array
from support_json import report_object, report_rows

from quality_gate import adapters, files, gate_result, policy, survey, tools
from quality_gate.adapter_core import AdapterDescriptor
from quality_gate.guidance import Guidance, load_guidance
from quality_gate.json_input import JsonObject
from quality_gate.map_derived import MapFile


_PROGRESS_PREFIX = "qg-progress "


class SurveyTests(FixtureCase):
    """Cover map output and the derived check's inputs."""

    def survey_snapshot(self) -> JsonObject:
        """Run the survey command and read its map."""
        path = self.base / "survey.json"
        result = self.run_qg("survey", "--map", str(path))
        self.assertEqual(result.returncode, 0, output(result))
        return report_object(json.loads(path.read_text(encoding="utf-8")))

    def test_inventory_row_classifies_paths_without_raising(self) -> None:
        """Report each survey inventory kind, including unreadable and non-regular paths."""
        self.add_file("text.py", "one\ntwo\n")
        self.add_file("binary.py", b"left\x00right")
        (self.repo / "link.py").symlink_to("text.py")
        classes = files.InventoryClasses(
            {
                "quality-gate.toml": "config", "gitlink.py": "python", "text.py": "python",
                "binary.py": "python", "link.py": "python", "missing.py": "python",
            },
            {},
            set(),
            gitlinks={"gitlink.py"},
        )
        expected = {
            "quality-gate.toml": ("unmeasured", None),
            "gitlink.py": ("gitlink", None),
            "text.py": ("text", 2),
            "binary.py": ("binary", None),
            "link.py": ("not_regular", None),
            "missing.py": ("unmeasured", None),
        }
        for path, (kind, lines) in expected.items():
            with self.subTest(path=path):
                row = survey._inventory_row(self.repo, path, classes)
                self.assertEqual((row["kind"], row["lines"]), (kind, lines))
                self.assertEqual(row["class"], classes[path])
                self.assertFalse(row["code"])

    def test_command_survey_writes_a_map_and_returns_zero(self) -> None:
        """Write the survey snapshot through the command surface."""
        self.commit_all()
        path = self.base / "survey.json"
        with contextlib.chdir(self.repo), caller_environment(self.env()):
            code = survey.command_survey(self.repo, str(path))
        self.assertEqual(code, 0)
        snapshot = report_object(json.loads(path.read_text(encoding="utf-8")))
        self.assertEqual(snapshot["schema"], "repo-map/3")
        self.assertIs(snapshot["survey"], expr2=True)

    def test_command_survey_refuses_a_directory_outside_git(self) -> None:
        """Report a survey failure without writing the requested map."""
        path = self.base / "survey.json"
        with contextlib.chdir(self.base), caller_environment(self.env()):
            with self.assertRaises(policy.GateError) as caught:
                survey.command_survey(self.base, str(path))
        self.assertIn("survey file enumeration", str(caught.exception))
        self.assertFalse(path.exists())

    def test_survey_progress_events_cover_its_steps(self) -> None:
        """Report one ordered start and done for each planned survey step."""
        self.commit_all()
        path = self.base / "survey.json"

        result = self.run_qg("survey", "--map", str(path), "--progress")

        self.assertEqual(result.returncode, 0, output(result))
        events = [
            report_object(json.loads(line.removeprefix(_PROGRESS_PREFIX)))
            for line in result.stderr.splitlines() if line.startswith(_PROGRESS_PREFIX)
        ]
        planned = ["inventory", "module-graph"]
        self.assertEqual(events[0], {"event": "plan", "total": len(planned), "checks": planned})
        snapshot = report_object(json.loads(path.read_text(encoding="utf-8")))
        self.assertEqual(events[-1], {"event": "end", "decision": snapshot["decision"]})
        self.assertEqual(len(events), 2 + 2 * len(planned))
        for check in planned:
            self.assertEqual([event["event"] for event in events if event.get("check") == check],
                             ["start", "done"])

    def test_survey_writes_no_progress_without_the_flag(self) -> None:
        """Keep progress events opt-in for surveys."""
        self.commit_all()
        path = self.base / "survey.json"

        result = self.run_qg("survey", "--map", str(path))

        self.assertEqual(result.returncode, 0, output(result))
        self.assertFalse(any(line.startswith(_PROGRESS_PREFIX) for line in result.stderr.splitlines()),
                         output(result))

    def test_survey_has_no_policy_classes(self) -> None:
        """Report class policy as unavailable in a survey snapshot."""
        self.config_path.unlink()
        self.commit_all()

        snapshot = self.survey_snapshot()

        self.assertEqual(snapshot.get("classes"), {
            "status": "not measured", "reason": "survey has no policy",
        })

    def test_survey_reports_file_churn_across_three_commits(self) -> None:
        """Count each commit that touched a tracked file."""
        self.config_path.unlink()
        for value in range(3):
            self.add_file("a/x.py", f"value = {value}\n")
            self.commit_all()

        snapshot = self.survey_snapshot()
        modules = {row["name"]: row for row in report_rows(snapshot, "modules")}
        file, = report_rows(modules["a"], "files")
        self.assertEqual(file["path"], "a/x.py")
        churn = report_object(file, "churn")
        self.assertEqual(churn.get("revisions"), 3, churn)
        self.assertEqual(file["hotspot"], {
            "status": "not measured", "reason": "no function complexity in result for this node",
        })

    def test_survey_measures_one_commit_without_reporting_coupling(self) -> None:
        """Require repeated shared revisions before reporting a pair, without a tools lock to read."""
        (self.fixture_gate() / "tools.lock.toml").unlink()
        self.config_path.unlink()
        (self.repo / ".gitignore").unlink()
        self.commit_all()

        snapshot = self.survey_snapshot()
        self.assertEqual([edge for edge in report_rows(snapshot, "edges") if edge["source"] == "history"], [])
        root, = report_rows(snapshot, "modules")
        self.assertEqual(
            {file["path"]: report_object(file, "churn")["status"] for file in report_rows(root, "files")},
            {"README.md": "measured", "a.py": "measured"},
        )
        config, _ = survey._survey_inventory(self.repo)
        self.assertEqual(config.history, policy._HistorySpec(500, 5, 5, 30, 30))

    def test_survey_refuses_a_tool_when_the_lock_was_unusable_at_its_start(self) -> None:
        """Ignore pins that appear later, and refuse only the tool that needs them."""
        lock = self.fixture_gate() / "tools.lock.toml"
        pins = lock.read_bytes()
        lock.unlink()
        self.commit_all()

        def restore_before_the_graph(adapters: Mapping[str, AdapterDescriptor]) -> Guidance:
            lock.write_bytes(pins)
            with self.assertRaisesRegex(policy.UsageError, "expected a tool lock file, got missing"):
                tools._pinned_tool("shfmt")
            return load_guidance(adapters)

        with mock.patch.object(survey, "load_guidance", side_effect=restore_before_the_graph):
            self.survey_snapshot()
        lock.write_text("[invalid\n", encoding="utf-8")
        with tools.deferred_tools(lock), self.assertRaisesRegex(policy.UsageError, "expected valid TOML"):
            tools._pinned_tool("shfmt")

    def test_survey_resolves_tools_from_the_lock_read_at_its_start(self) -> None:
        """Keep the first pins when the lock changes before the graph is measured."""
        lock = self.fixture_gate() / "tools.lock.toml"
        pin = tools.load_tools(lock)["shfmt"]
        self.commit_all()
        resolved: list[tools.Tool] = []

        def repin_before_the_graph(adapters: Mapping[str, AdapterDescriptor]) -> Guidance:
            self.set_tool_version("shfmt", "0.0.0")
            resolved.append(tools._pinned_tool("shfmt")[1])
            return load_guidance(adapters)

        with mock.patch.object(survey, "load_guidance", side_effect=repin_before_the_graph):
            self.survey_snapshot()
        self.assertEqual(resolved, [pin])
        self.assertEqual(tools.load_tools(lock)["shfmt"].version, "0.0.0")

    def test_survey_without_policy_reports_the_cycle_and_leaves_a_clean_tree(self) -> None:
        """Project the normal graph findings without changing the checkout."""
        self.config_path.unlink()
        (self.repo / "a.py").unlink()
        (self.repo / ".gitignore").unlink()
        self.add_file("a/one.py", "import b.two\n\ndef public_one():\n    return 1\n")
        self.add_file("b/two.py", "import a.one\n")
        self.add_file("script.sh", "#!/bin/sh\nprintf 'hello\\n'\n")
        self.commit_all()
        path = self.base / "survey.json"

        result = self.run_qg_process("survey", "--map", str(path), env=self.default_tool_env())
        self.assertEqual(result.returncode, 0, output(result))
        snapshot = report_object(json.loads(path.read_text(encoding="utf-8")))
        self.assertEqual(snapshot["schema"], "repo-map/3")
        self.assertIs(snapshot["survey"], expr2=True)
        status, *_ = report_rows(snapshot, "rows")
        _, result_row, next_row, *_ = report_rows(status, "children")
        self.assertEqual(result_row["columns"], ["Result", "survey only (no project policy)"])
        self.assertEqual(next_row["columns"], ["Next", "nothing measured to fix"])
        modules = {row["name"]: row for row in report_rows(snapshot, "modules")}
        self.assertEqual(set(modules), {"a", "b", "root"})
        first = report_object(modules["a"])
        self.assertEqual(first["size"], {"status": "measured", "files": 1, "text_files": 1, "lines": 4})
        self.assertEqual(first["fan_in"], {"status": "measured", "modules": ["b"]})
        self.assertEqual(first["public_definitions"],
                         {"status": "measured", "names": ["public_one"], "count": 1})
        edges = {(row["from"], row["to"]) for row in report_rows(snapshot, "module_graph_edges")}
        self.assertEqual(edges, {("a/one.py", "b/two.py"), ("b/two.py", "a/one.py")})
        self.assertIn("module-graph", report_array(snapshot, "failed_checks"))
        findings = report_rows(report_rows(first, "files")[0], "findings", "module-graph", "items")
        measurements = [measurement for row in findings
                        if "component" in (measurement := report_object(row, "finding", "measurement"))]
        self.assertIn(["a/one.py", "b/two.py"], [row["component"] for row in measurements])
        self.assertIn("folder-cycle", [row.get("rule") for row in measurements])
        self.assertEqual(self.git("status", "--porcelain").stdout, "")

    def test_survey_derives_modules_without_open_interface_findings(self) -> None:
        """Project folder owners without declaring module interfaces in the survey."""
        self.config_path.unlink()
        (self.repo / "a.py").unlink()
        self.add_file("a/one.py", "def one():\n    return 1\n")
        self.add_file("a/two.py", "def two():\n    return 2\n")
        self.add_file("script.sh", "#!/bin/sh\nprintf 'hello\\n'\n")
        self.commit_all()
        path = self.base / "survey.json"

        result = self.run_qg("survey", "--map", str(path), env=self.default_tool_env())
        self.assertEqual(result.returncode, 0, output(result))
        snapshot = report_object(json.loads(path.read_text(encoding="utf-8")))
        modules = {row["name"]: row for row in report_rows(snapshot, "modules")}
        self.assertEqual({
            node["name"]: [file["path"] for file in report_rows(node, "files")]
            for node in modules.values()
        }, {"a": ["a/one.py", "a/two.py"], "root": [".gitignore", "README.md", "script.sh"]})
        for name in ("a", "root"):
            self.assertEqual(modules[name]["ownership"], {"status": "derived", "rule": "top-level folder"})
        self.assertNotIn("open-interface", path.read_text(encoding="utf-8"))
        self.assertEqual(snapshot["failed_checks"], [], output(result))

    def test_survey_assigns_every_tracked_file_to_a_module(self) -> None:
        """Group files without graph support by their top-level folders."""
        self.config_path.unlink()
        for name in ("a.py", ".gitignore", "README.md"):
            (self.repo / name).unlink()
        self.add_file("go/main.go", "package main\n\nfunc main() {}\n")
        self.add_file("docs/guide.md", "# Guide\n")
        self.add_file("Makefile", "all:\n")
        self.commit_all()

        snapshot = self.survey_snapshot()
        modules = {row["name"]: row for row in report_rows(snapshot, "modules")}
        with self.subTest("ownership"):
            self.assertEqual({
                name: [file["path"] for file in report_rows(node, "files")]
                for name, node in modules.items()
            }, {"docs": ["docs/guide.md"], "go": ["go/main.go"], "root": ["Makefile"]})
        with self.subTest("measurements"):
            self.assertIn("docs", modules)
            docs = modules["docs"]
            self.assertEqual(report_object(docs, "size")["files"], 1)
            self.assertEqual(docs["public_definitions"], {"status": "measured", "names": [], "count": 0})
            self.assertEqual(docs["fan_in"], {"status": "measured", "modules": []})

    def test_survey_names_the_public_python_definitions_of_a_module(self) -> None:
        """List each public Python definition by name and leave private ones out."""
        self.config_path.unlink()
        (self.repo / "a.py").unlink()
        self.add_file("a/one.py", "def f():\n    return 1\n\n\ndef _g():\n    return 2\n")
        self.commit_all()

        snapshot = self.survey_snapshot()
        modules = {row["name"]: row for row in report_rows(snapshot, "modules")}
        self.assertEqual(modules["a"]["public_definitions"],
                         {"status": "measured", "names": ["f"], "count": 1})

    def test_survey_ignores_checkout_policy_and_untracked_sources(self) -> None:
        """Count public Python definitions and exclude untracked files."""
        self.write_config("invalid policy")
        self.add_file("odd[dir]/module.PY", "def _helper(): pass\ndef run(): pass\n")
        self.add_file("extra.rs", "fn main() {}\n")
        self.commit_all()
        self.add_file("untracked.py", "import a\n")
        path = self.repo / "survey.json"

        result = self.run_qg("survey", "--map", str(path), env={"TMPDIR": str(self.repo)})
        self.assertEqual(result.returncode, 0, output(result))
        snapshot = report_object(json.loads(path.read_text(encoding="utf-8")))
        inventory = {row["path"]: row for row in report_rows(snapshot, "inventory")}
        self.assertEqual(inventory["odd[dir]/module.PY"]["class"], "python")
        self.assertIsNone(inventory["extra.rs"]["class"])
        self.assertEqual(inventory["quality-gate.toml"]["kind"], "unmeasured")
        self.assertNotIn("untracked.py", inventory)
        self.assertEqual(self.git("status", "--porcelain").stdout, "?? survey.json\n?? untracked.py\n")
        self.assertEqual(adapters.public_definition_names(self.repo, "odd[dir]/module.PY", "python"), ["run"])

    def test_survey_reports_unclassified_file_with_no_class(self) -> None:
        """Record a tracked file outside the convention without a class."""
        self.add_file("notes.txt", "#!/usr/bin/env mystery\nplain notes\n")
        self.commit_all()

        snapshot = self.survey_snapshot()
        inventory = {row["path"]: row for row in report_rows(snapshot, "inventory")}
        self.assertIsNone(inventory["notes.txt"]["class"])
        self.assertEqual(inventory["notes.txt"]["kind"], "text")

    def test_survey_refuses_a_directory_outside_git(self) -> None:
        """Report the requested directory when it is outside Git."""
        path = self.base / "survey.json"
        directory = self.base
        result = self.run_qg_process("survey", "--map", str(path), repo=directory)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn(str(directory), result.stderr)
        self.assertIn("git work tree", result.stderr)
        self.assertFalse(path.exists())

    def test_check_map_has_survey_false(self) -> None:
        """Identify check snapshots separately from survey snapshots."""
        self.commit_all()
        path = self.base / "check.json"
        result = self.run_qg("check", "--only", "smoke", "--map", str(path))
        self.assertEqual(result.returncode, PARTIAL_EXIT, output(result))
        snapshot = report_object(json.loads(path.read_text(encoding="utf-8")))
        self.assertIs(snapshot["survey"], expr2=False)

    def test_derived_policy_assigns_each_source_to_its_language_and_module(self) -> None:
        """Select the graph check by language and leave module ownership to the map."""

        known = {
            "a/one.py": "python", "script.sh": "bash", "README.md": "doc",
        }
        for path in (*known, "extra.rs"):
            self.add_file(path, "")
        self.commit_all()
        config, inventory = survey._survey_inventory(self.repo)
        self.assertEqual({path: inventory[path] for path in known}, known)
        self.assertNotIn("extra.rs", inventory)
        self.assertNotIn(
            "classes", {field.name for field in dataclasses.fields(config.checks["module-graph"])},
        )
        self.assertEqual(
            files.selection_classes(config.checks["module-graph"], inventory),
            ["bash", "python"],
        )
        self.assertNotIn("module_contracts", vars(config))

    def test_public_definition_names_use_the_map_source(self) -> None:
        """Name recorded public functions for check maps and survey names for survey maps."""
        nodes: dict[str, MapFile] = {}
        functions: dict[str | None, list[tuple[str, JsonObject]]] = {"a": []}
        owners = {"a.py": "a"}
        gate_result._attach_function_measurements(
            nodes,
            {
                "id": "crap", "adapter": "crap", "execution": "completed", "outcome": "pass",
                "satisfied": True, "reason": None, "findings": [],
                "measurement": {"function_measurements": [{
                    "path": "a.py", "subject": "a.py:public", "start_line": 1, "end_line": 2,
                    "value": 1, "public": True, "measurement": {"cc": 1, "coverage": 1},
                }]},
            },
            owners, functions,
        )
        self.assertIn("a.py", nodes)
        self.assertEqual(
            gate_result._map_public_definitions(owners, functions, None),
            {"a": {"status": "measured", "names": ["public"], "count": 1}},
        )
        self.assertEqual(
            gate_result._map_public_definitions(owners, functions, {"a.py": ["one", "two"]}),
            {"a": {"status": "measured", "names": ["one", "two"], "count": 2}},
        )

    def test_public_definition_name_filter_skips_private_and_non_string_identities(self) -> None:
        """Keep string identities whose dotted parts are all public."""
        def private(name: str) -> bool:
            return name.startswith("_")
        identities: list[str | int] = ["a.py:run", 3, "a.py:_hidden", "a.py:Store._method", "a.py:Store"]
        self.assertEqual(
            adapters._public_definition_names(identities, "a.py:", private),
            ["run", "Store"],
        )

    def test_public_definition_names_are_unknown_without_a_rule_or_a_parsable_source(self) -> None:
        """Report no names for a language without a public-name rule or an unparsable Python source."""
        self.add_file("a/broken.py", "def f(:\n")

        self.assertIsNone(adapters.public_definition_names(self.repo, "a/broken.py", "bash"))
        self.assertIsNone(adapters.public_definition_names(self.repo, "a/broken.py", "python"))
