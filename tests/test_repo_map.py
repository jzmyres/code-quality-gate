"""Repository map integration tests using saved gate results."""
from __future__ import annotations

import json

from support import PYTHON_COMMON_RULE_LINES, PYTHON_TEST_HEADER, FixtureCase, baseline_text, output

MAP_CONFIG = """\
schema = 2

[code]
patterns = ["*.py"]
shebangs = ["python*"]

[levels]
required_tiers = [1]

[classes.python]
code = true
description = "Python source"
checks = ["tests", "crap"]

[classes.test]
code = true
description = "Python tests"
checks = ["tests"]

[classes.config]
code = false
description = "Configuration"

[classes.doc]
code = false
description = "Documentation"

[checks.tests]
adapter = "python_tests"
tier = 1
enforcement = "enforced"
run = ["{python}", "-m", "unittest", "discover", "-s", "tests"]
tests_pattern = '^Ran (\\d+) tests? in'

[checks.crap]
adapter = "python_crap"
tier = 1
enforcement = "enforced"
requires = "tests"
threshold = 2
baseline = "quality-gate-crap.toml"

[checks.tree]
adapter = "module_tree"
tier = 1
enforcement = "enforced"

[[rule]]
pattern = "tests/*.py"
class = "test"
reason = "tests"

[[rule]]
pattern = "pkg/*.py"
class = "python"
reason = "source"
""" + "\n".join(PYTHON_COMMON_RULE_LINES)

MODULE_MAP = """
[checks.module-contracts]
adapter = "module_contracts"
tier = 1
enforcement = "enforced"

[modules.application]
files = ["pkg/a:literal.py"]
entry_points = ["pkg/loader.py"]
allowed_dependencies = []

[modules.library]
files = ["pkg/loader.py"]
entry_points = []
allowed_dependencies = []
"""


class RepoMapTests(FixtureCase):
    def setUp(self) -> None:
        super().setUp()
        (self.repo / "a.py").unlink()
        self.write_config(MAP_CONFIG)
        self.add_file("quality-gate-crap.toml", baseline_text([
            {"subject": "pkg/a:literal.py:choose", "bound": 2, "reason": r"<baseline>&\nreason"},
        ], check="crap", metric_version="python-lines/1"))
        self.add_file("pkg/a:literal.py", "def choose():\n    return 1\n")
        self.add_file("pkg/loader.py", "importlib.util.spec_from_file_location('fixture', 'absent.py')\n")
        self.add_file("tests/test_sample.py", PYTHON_TEST_HEADER + "\nclass Sample(unittest.TestCase):\n"
                      "    def test_ok(self):\n        self.assertTrue(True)\n")
        self.commit_all()

    def snapshot(self, *options: str) -> tuple[dict, dict]:
        result = self.run_qg("check", "--json", *options, env=self.default_tool_env())
        document = self.parse_json(result)
        source = self.base / "result.json"
        source.write_text(result.stdout, encoding="utf-8")
        destination = self.base / "snapshot.json"
        mapped = self.run_qg(
            "map", str(source), "--output", str(destination), cwd=self.base, include_repo=False,
        )
        self.assertEqual(mapped.returncode, 0, output(mapped))
        self.assertEqual(mapped.stdout, "")
        return document, json.loads(destination.read_text(encoding="utf-8"))

    def test_full_run_preserves_measured_function_and_scope(self) -> None:
        document, snapshot = self.snapshot("--full")
        self.assertEqual(snapshot["schema"], "repo-map/1")
        self.assertEqual(snapshot["scope"], "full")
        self.assertEqual(snapshot["revision"], document["revision"])
        self.assertEqual(snapshot["policy_sha256"], document["policy_sha256"])
        self.assertEqual(snapshot["decision"], document["decision"])
        self.assertEqual(snapshot["failed_checks"], [])
        files = snapshot["modules"][0]["files"]
        source = next(file for file in files if file["path"] == "pkg/a:literal.py")
        function = next(fn for fn in source["functions"] if fn["subject"] == "pkg/a:literal.py:choose")
        score = function["crap"]["crap"]
        self.assertEqual(score["measurement"]["cc"], 1)
        self.assertEqual(score["measurement"]["coverage"], 0)
        self.assertEqual(score["value"], 2)
        baseline = source["baseline_entries"]["items"][0]
        self.assertEqual(baseline["finding"]["baseline_reason"], "<baseline>&\nreason")
        self.assertEqual(source["clone_groups"]["status"], "not measured")
        self.assertEqual(function["findings"]["crap"]["items"][0]["location"]["path"], "pkg/a:literal.py")
        self.assertEqual(snapshot["active_layer"], "detail")
        tree = self.check_by_id(document, "tree")
        self.assertEqual(tree["measurement"]["edges"], [])
        self.assertEqual(snapshot["module_graph_edges"], [])
        self.assertEqual(snapshot["unresolved_edges"], [
            {"check": "tree", "edge": tree["measurement"]["unresolved"][0]},
        ])
        self.assertEqual(source["findings"]["tree"], {"status": "measured", "items": []})
        module, = snapshot["modules"]
        self.assertEqual(module["name"], "unassigned")
        for overlay in ("ownership", "layer_debt"):
            self.assertEqual(module[overlay], {
                "status": "not measured", "reason": "module-contracts did not record ownership",
            })

    def test_modules_group_owned_files_and_count_layer_debt(self) -> None:
        self.write_config(MAP_CONFIG + "\n" + MODULE_MAP)
        self.add_file("pkg/loader.py", "def load(flag):\n    if flag:\n        return 1\n    return 0\n")
        self.commit_all()

        _, snapshot = self.snapshot("--full")
        modules = snapshot["modules"]
        self.assertEqual({
            node["name"]: [file["path"] for file in node["files"]] for node in modules
        }, {
            "application": ["pkg/a:literal.py"],
            "library": ["pkg/loader.py"],
            "unassigned": ["tests/test_sample.py"],
        })
        self.assertEqual({node["name"]: node["ownership"] for node in modules},
                         dict.fromkeys(("application", "library", "unassigned"), {"status": "measured"}))
        self.assertEqual({node["name"]: node["layer_debt"] for node in modules}, {
            "application": {"status": "measured", "counts": {"detail": 2}},
            "library": {"status": "measured", "counts": {"architecture": 1, "detail": 2}},
            "unassigned": {"status": "measured", "counts": {}},
        })

    def test_targeted_run_keeps_scope_and_lists_omissions(self) -> None:
        head = self.git("rev-parse", "HEAD").stdout.strip()
        document, snapshot = self.snapshot("--only", "tests", "--base", "main", "--diff-base", head)
        self.assertEqual(snapshot["scope"], "targeted")
        self.assertEqual(snapshot["result_scope"], document["scope"])
        self.assertEqual(snapshot["diff_base"], document["diff_base"])
        self.assertIn({"check": "crap", "reason": "not selected"}, snapshot["not_run"])
        self.assertIn({"check": "tree", "reason": "not selected"}, snapshot["not_run"])
        self.assertEqual(snapshot["module_graph_edges"], {
            "status": "not measured", "reason": "no graph checks in the saved result",
        })

    def test_failed_measurement_remains_unknown(self) -> None:
        self.add_file("tests/test_sample.py", "raise RuntimeError('coverage failed')\n")
        self.add_file("pkg/a:literal.py", "def choose():\n    return 2\n")
        _, snapshot = self.snapshot("--base", "main")
        self.assertEqual(snapshot["scope"], "targeted")
        self.assertEqual(snapshot["result_scope"], "targeted")
        unknown = next(row for row in snapshot["not_measured"] if row["check"] == "crap")
        file = next(file for file in snapshot["modules"][0]["files"] if file["path"] == "pkg/a:literal.py")
        self.assertEqual(file["crap"]["crap"], {"status": "not measured", "reason": unknown["reason"]})

    def test_partial_measurement_keeps_scores_for_measured_functions(self) -> None:
        self.add_file("pkg/excluded.py", "def excluded():  # pragma: no cover\n    pass\n")
        self.commit_all()
        document, snapshot = self.snapshot("--full")
        self.assertIn("crap", snapshot["failed_checks"])
        crap = self.check_by_id(document, "crap")
        self.assertEqual(crap["findings"], [])
        scores = {row["subject"]: row for row in crap["measurement"]["function_measurements"]}
        self.assertIn("pkg/a:literal.py:choose", scores)
        self.assertNotIn("pkg/excluded.py:excluded", scores)
        files = {node["path"]: node for node in snapshot["modules"][0]["files"]}
        self.assertEqual(files["pkg/a:literal.py"]["crap"]["crap"]["status"], "measured")
        self.assertEqual(files["pkg/excluded.py"]["crap"]["crap"]["status"], "not measured")

    def test_older_crap_and_clone_rows_are_restored_from_structured_locations(self) -> None:
        result = self.run_qg("check", "--json", "--full", env=self.default_tool_env())
        document = self.parse_json(result)
        crap = self.check_by_id(document, "crap")
        crap["measurement"].pop("function_measurements")
        clone = {
            "subject": "fixture-group",
            "locations": [{"path": "pkg/a:literal.py", "start_line": 1, "end_line": 2},
                          {"path": "pkg/loader.py", "start_line": 1, "end_line": 1}],
        }
        document["checks"].append({**crap, "adapter": "clones", "id": "clones", "findings": [clone]})
        source = self.base / "earlier.json"
        source.write_text(json.dumps(document), encoding="utf-8")
        mapped = self.run_qg("map", str(source))
        self.assertEqual(mapped.returncode, 0, output(mapped))
        snapshot = self.parse_json(mapped)
        self.assertEqual(snapshot["clone_groups"], [{"check": "clones", "finding": clone}])
        files = {node["path"]: node for node in snapshot["modules"][0]["files"]}
        node = files["pkg/a:literal.py"]["functions"][-1]
        self.assertEqual(node["crap"]["crap"]["measurement"]["coverage"], 0)
        self.assertEqual(node["clone_groups"]["items"][0]["finding"], clone)
