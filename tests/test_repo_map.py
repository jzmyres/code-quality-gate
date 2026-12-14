"""Repository map integration tests using saved gate results."""
from __future__ import annotations

import contextlib
import hashlib
import io
import json
from collections.abc import Iterator
from pathlib import Path
from unittest import TestCase, mock

from quality_gate import checks, gate_result, python_crap
from quality_gate.adapters import ADAPTERS
from quality_gate.json_input import JsonObject
from quality_gate.map_rows import build_map_rows
from quality_gate.policy import LAYER_ORDER
from support import (
    GATE,
    PYTHON_COMMON_RULE_LINES,
    PYTHON_TEST_HEADER,
    FixtureCase,
    baseline_text,
    output,
    report_array,
    report_field,
    report_object,
    report_rows,
    report_strings,
    report_text,
    report_value,
)

__all__ = ()

MAP_STRUCTURE = ("repo-map/3", "2a33fde481e0de69c10b1c75cef6748ad93a374fa374e539185bdd5ceb0de848")

MAP_CONFIG = """\
schema = 2

[code]
patterns = ["*.py"]
shebangs = ["python*"]


[classes.python]
code = true
description = "Python source"
checks = ["tests", "crap", "tree"]

[classes.test]
code = true
description = "Python tests"
checks = ["tests", "tree"]

[classes.config]
code = false
description = "Configuration"

[classes.doc]
code = false
description = "Documentation"

[checks.tests]
adapter = "tests"
enforcement = "enforced"
[checks.tests.python]
run = ["{python}", "-m", "unittest", "discover", "-s", "tests"]
tests_pattern = '^Ran (\\d+) tests? in'

[checks.crap]
adapter = "crap"
python = {}
enforcement = "enforced"
requires = "tests"
threshold = 2
reasons.threshold = "make the small coverage fixture produce a finding"

[checks.tree]
adapter = "module_graph"
classes = ["python", "test"]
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

MODULE_GRAPH_CHECK = """
[checks.module-graph]
adapter = "module_graph"
enforcement = "enforced"
classes = ["python", "test"]
"""
GRAPH_MAP_CONFIG = MAP_CONFIG.replace('"tree"]', '"tree", "module-graph"]')

MODULE_MAP = MODULE_GRAPH_CHECK + """
[modules.application]
files = ["pkg/a:literal.py"]
entry_points = ["pkg/loader.py"]
allowed_dependencies = []

[modules.library]
files = ["pkg/loader.py", "tests/*.py"]
entry_points = []
allowed_dependencies = []
"""


def _row_text(row: dict[str, object], layouts: dict[str, object]) -> str:
    parts = report_strings(row, "columns")
    roles = report_strings(layouts, report_text(row, "layout"))
    if "preview" in row:
        reason = parts.pop()
        return "  ".join(parts) + (f" — {reason}" if reason else "")
    unlayered = roles == ["name", "status", "count"] and parts[1:] == ["", ""]
    if row["kind"] == "finding" or unlayered:
        parts = [part for part in parts if part]
    return "  ".join(parts)


def _walk_rows(rows: list[dict[str, object]]) -> Iterator[dict[str, object]]:
    for row in rows:
        yield row
        if "children" in row:
            yield from _walk_rows(report_rows(row, "children"))


def function_check(check_id: str, subjects: list[tuple[str, bool]]) -> dict[str, object]:
    """Describe a Python CRAP check of pkg/a:literal.py with each subject's public flag."""
    path = "pkg/a:literal.py"
    return {
        "id": check_id, "adapter": "crap", "execution": "completed", "outcome": "pass",
        "satisfied": True, "reason": None, "findings": [],
        "measurement": {"function_measurements": [
            {"path": path, "subject": f"{path}:{name}", "start_line": line, "end_line": line,
             "value": 1, "public": public, "measurement": {"cc": 1, "coverage": 1}}
            for line, (name, public) in enumerate(subjects, start=1)
        ]},
    }


def headroom_counts(node: dict[str, object]) -> dict[str, object]:
    """Read a node's at and near counts from its headroom record."""
    return {key: report_value(node, "headroom", key) for key in ("at", "near")}


def located_span(path: str) -> list[dict[str, object]]:
    """Locate a finding on the first line of a file."""
    return [{"path": path, "start_line": 1, "end_line": 1}]


class MapRowTests(TestCase):
    def test_partly_measured_counts_say_at_least(self) -> None:
        snapshot: JsonObject = {
            "layers": [{"name": "detail", "checks": ["measured", "skipped"]}],
            "check_states": {"measured": {"state": "fail"}, "skipped": {"state": "skipped"}},
            "finding_totals": {"measured": {"blocking": 2, "baselined": 1}},
            "modules": [{
                "name": "pkg",
                "headroom": {"at": 2, "near": 1, "untested": 3},
                "files": [{"path": "pkg/a.py", "headroom": {"untested": 3}},
                          {"path": "pkg/b.py", "headroom": {"untested": {"status": "not measured"}}}],
            }],
        }
        status, *_ = build_map_rows(snapshot)
        columns = [report_strings(row, "columns") for row in report_rows(status, "children")]
        by_label = {row[0]: row[1:] for row in columns}
        with self.subTest(row="Problems by layer"):
            self.assertIn("detail at least 3 (1 not measured)", by_label["Problems by layer"])
        with self.subTest(row="Limits"):
            self.assertEqual(by_label["Limits"], [
                "at least 2 (1 not measured) at a limit",
                "at least 1 (1 not measured) near a limit",
                "at least 3 (1 not measured) untested functions",
            ])

    def test_limits_count_the_same_omissions_as_the_module_board(self) -> None:
        for check in ("inventory", "hygiene"):
            with self.subTest(check=check):
                snapshot: JsonObject = {
                    "check_states": {"measured": {"state": "pass"}, check: {"state": "skipped"}},
                    "modules": [{"name": "pkg", "headroom": {"at": 2, "near": 1}}],
                }
                status, modules, *_ = build_map_rows(snapshot)
                board, = report_rows(modules, "children")
                for column in ("at", "near"):
                    self.assertIsNone(report_value(board, "cells", column, "value"))
                    self.assertEqual(report_text(board, "cells", column, "reason"), f"{check}: skipped")
                status_columns = [report_strings(row, "columns") for row in report_rows(status, "children")]
                limits = next(columns for columns in status_columns if columns[0] == "Limits")
                self.assertEqual(limits[1:3], [
                    "at least 2 (1 not measured) at a limit",
                    "at least 1 (1 not measured) near a limit",
                ])

    def test_map_status_reads_as_sentences(self) -> None:
        snapshot: JsonObject = {
            "repository": "example", "revision": "123456789abcdef", "dirty": True,
            "scope": "targeted", "decision": "rejected", "state": "rejected",
            "check_states": {"dependencies": {"state": "fail"}},
            "layers": [{"name": name, "checks": ["dependencies"] if name == "architecture" else []}
                       for name in LAYER_ORDER],
            "plan": {"active_layer": "architecture", "layers": [{
                "name": "architecture", "status": "active", "checks": [{
                    "check": "dependencies", "top_items": [
                        {"check": "dependencies", "subject": "fourth", "churn_x_value": 2},
                        {"check": "dependencies", "subject": "first", "location": "pkg/a.py:1",
                         "churn_x_value": 8},
                        {"check": "dependencies", "subject": "second", "churn_x_value": 6},
                        {"check": "dependencies", "subject": "third", "location": "pkg/c.py:3",
                         "churn_x_value": 4},
                    ],
                }],
            }]},
        }
        status, *_ = build_map_rows(snapshot)
        rows = report_rows(status, "children")
        columns = [report_strings(row, "columns") for row in rows]
        self.assertEqual([row[0] for row in columns], [
            "Repository", "Result", "Next", "Checks by layer", "Problems by layer", "Limits",
            "Meaning", "How to read this map",
        ])
        self.assertEqual(columns[0][1:], [
            "example", "revision 123456789abc", "uncommitted changes", "changed files only",
        ])
        self.assertEqual(columns[1][1:], ["failed", "rejected", "1 of 1 checks failed"])
        self.assertEqual(columns[2][1:], [
            "fix architecture first", "dependencies at pkg/a.py:1", "dependencies at second",
            "dependencies at pkg/c.py:3",
        ])
        for row in _walk_rows(rows):
            for group in report_strings(row, "columns"):
                self.assertNotIn("tree ", group)
                self.assertNotIn("scope", group)
                self.assertNotIn("·", group)

    def test_map_board_columns_are_explained(self) -> None:
        from quality_gate import map_derived, map_rows

        labels = ["Lines", "API", "Uses", "By", "E", "A", "I", "S", "D", "At", "Near", "Unt"]
        self.assertEqual(
            [report_text(column, "label") for column in map_rows.board_column_definitions()], labels,
        )
        document = {
            "schema": 4, "scope": "full", "decision": "error", "state": "error",
            "revision": None, "policy_sha256": None, "checks": [],
        }
        projection = gate_result.project_repository_map(json.dumps(document), checks.DECISION_MESSAGES,
                                                        adapters=ADAPTERS)
        snapshot = gate_result._repository_map_with_rows(projection)
        columns = report_rows(snapshot, "board_columns")
        self.assertEqual([column["label"] for column in columns], labels)
        self.assertEqual([column["key"] for column in columns],
                         ["lines", "api", "uses", "used_by", *LAYER_ORDER, "at", "near", "untested"])
        status, *_ = report_rows(snapshot, "rows")
        *_, glossary = report_rows(status, "children")
        self.assertEqual(report_strings(glossary, "columns"), ["How to read this map"])
        self.assertIs(glossary["open"], expr2=False)
        entries = [report_strings(row, "columns")[0] for row in report_rows(glossary, "children")]
        self.assertEqual([entry.partition(": ")[0] for entry in entries],
                         [*LAYER_ORDER, *(column["label"] for column in columns), "–"])
        for column in columns:
            meaning = report_text(column, "meaning")
            self.assertTrue(meaning)
            self.assertIn(f"{column['label']}: {meaning}", entries)
        below_maximum = round((1 - map_derived.NEAR_FRACTION) * 100)
        above_minimum = round((1 / map_derived.NEAR_FRACTION - 1) * 100)
        self.assertIn(
            f"Near: Number of measurements below a maximum by at most {below_maximum}% "
            f"or above a minimum by at most {above_minimum}%.",
            entries,
        )

    def test_map_result_uses_the_decision(self) -> None:
        cases = (
            ("accepted", ["passed", "all 1 checks passed"]),
            ("accepted_with_exceptions", ["passed", "accepted with exceptions"]),
            ("rejected", ["failed", "rejected", "0 of 1 checks failed"]),
            ("blocked", ["failed", "blocked", "0 of 1 checks failed"]),
            ("error", ["failed", "error", "0 of 1 checks failed"]),
        )
        for decision, groups in cases:
            with self.subTest(decision=decision):
                status, *_ = build_map_rows({
                    "decision": decision, "check_states": {"inventory": {"state": "pass"}},
                })
                _, result, *_ = report_rows(status, "children")
                self.assertEqual(report_strings(result, "columns"), ["Result", *groups])

    def test_map_status_lines_are_groups(self) -> None:
        snapshot: JsonObject = {
            "repository": "example", "scope": "full", "dirty": False,
            "check_states": {"inventory": {"state": "pass"}},
        }
        status, *_ = build_map_rows(snapshot)
        layouts = report_object(snapshot, "row_layouts")
        *rows, _ = report_rows(status, "children")
        for row in rows:
            columns = report_strings(row, "columns")
            self.assertEqual(report_strings(layouts, report_text(row, "layout")),
                             ["name"] + ["value"] * (len(columns) - 1))
            self.assertGreaterEqual(len(columns), 2)
            self.assertTrue(all("·" not in column for column in columns))
        repository, result, next_row, checks_row, problems, limits, meaning = [
            report_strings(row, "columns") for row in rows
        ]
        self.assertEqual(repository[1:], ["example", "not measured", "clean", "whole repository"])
        self.assertEqual(result, ["Result", "not measured"])
        self.assertEqual(next_row[1:], ["nothing measured to fix"])
        self.assertEqual([group.split()[0] for group in checks_row[1:]], list(LAYER_ORDER))
        self.assertEqual(problems[1:], [f"{name} –" for name in LAYER_ORDER])
        self.assertEqual(limits[1:], ["0 at a limit", "0 near a limit", "– untested functions"])
        self.assertEqual(
            meaning[1:], ["a pass means no measured violation; it does not prove the design is good"],
        )

    def test_map_unassigned_is_a_footer_not_a_ranked_module(self) -> None:
        document = {
            "schema": 4, "scope": "targeted", "decision": "error", "state": "error",
            "revision": None, "policy_sha256": None,
            "classes": {"code": {"code": True, "checks": [], "description": "Code files"}},
            "checks": [{
                "id": "inventory", "adapter": "inventory", "execution": "completed", "outcome": "pass",
                "satisfied": True, "reason": None, "findings": [], "measurement": {"inventory": [
                    {"path": "pkg/a.py", "class": "code", "kind": "text", "lines": 2},
                    {"path": "README.md", "class": "doc", "kind": "text", "lines": 100},
                ]},
            }],
        }
        projection = gate_result.project_repository_map(json.dumps(document), checks.DECISION_MESSAGES,
                                                        adapters=ADAPTERS)
        snapshot = gate_result._repository_map_with_rows(projection)
        module, unassigned = report_rows(snapshot, "modules")
        self.assertGreater(report_field(unassigned, int, "size", "lines"),
                           report_field(module, int, "size", "lines"))
        ranked, footer = report_rows(report_rows(snapshot, "rows")[1], "children")
        self.assertEqual(report_value(ranked, "node", "module"), "pkg")
        self.assertTrue(report_text(footer, "label").startswith("Not in a module"))
        self.assertEqual(report_strings(footer, "columns"), ["Not in a module (1 file, 100 lines)"])
        self.assertNotIn("cells", footer)
        self.assertIn({"file": "README.md"},
                      [row.get("node") for row in _walk_rows(report_rows(footer, "children"))])
        self.assertEqual(report_value(footer, "node", "module"), unassigned["name"])
        self.assertIs(unassigned["assigned"], expr2=False)
        self.assertIs(module["assigned"], expr2=True)


class RepoMapTests(FixtureCase):
    def setUp(self) -> None:
        super().setUp()
        (self.repo / "a.py").unlink()
        self.write_config(MAP_CONFIG)
        self.add_file("quality-gate-crap.toml", '[settings]\nname = "fixture"\n')
        self.add_file("pkg/a:literal.py", "def choose():\n    return 1\n")
        self.add_file("pkg/loader.py", "importlib.util.spec_from_file_location('fixture', 'absent.py')\n")
        self.add_file("tests/test_sample.py", PYTHON_TEST_HEADER + "\nclass Sample(unittest.TestCase):\n"
                      "    def test_ok(self):\n        self.assertTrue(True)\n")
        self.commit_all()

    def store_crap_baseline(self) -> None:
        self.write_config(MAP_CONFIG.replace(
            'reasons.threshold = "make the small coverage fixture produce a finding"\n',
            'reasons.threshold = "make the small coverage fixture produce a finding"\n'
            'baseline = "quality-gate-crap.toml"\n',
        ))
        self.add_file("quality-gate-crap.toml", baseline_text([
            {"subject": "pkg/a:literal.py:choose", "bound": 2, "reason": r"<baseline>&\nreason"},
        ], check="crap", metric_version="python-lines/1"))
        self.commit_all()

    def snapshot(self, *options: str) -> tuple[dict[str, object], dict[str, object]]:
        result = self.run_qg("check", "--json", *options, env=self.default_tool_env())
        document = self.parse_json(result)
        source = self.base / "result.json"
        source.write_text(result.stdout, encoding="utf-8")
        return document, self._map_saved(source)

    def outline_snapshot(self, *options: str) -> tuple[Path, dict[str, object]]:
        path = self.base / "outline.json"
        result = self.run_qg("check", "--map", str(path), *options)
        self.assertTrue(path.is_file(), output(result))
        return path, report_object(json.loads(path.read_text(encoding="utf-8")))

    def outline_lines(self, path: Path, *options: str) -> list[str]:
        result = self.run_qg("outline", str(path), *options, cwd=self.base, include_repo=False)
        self.assertEqual(result.returncode, 0, output(result))
        return result.stdout.splitlines()

    def test_map_schema_names_its_structure(self) -> None:
        document = self.parse_json(self.run_qg("check", "--json", "--only", "tree"))
        document.update(decision="rejected", state="rejected")
        tree = self.check_by_id(document, "tree")
        tree.update(outcome="fail", satisfied=False, findings=[{
            "subject": "fixture finding", "blocking": True, "locations": located_span("pkg/loader.py"),
        }])
        snapshot = self._map_document(document)
        sections = report_rows(snapshot, "rows")
        structure = {
            "keys": sorted(snapshot),
            "kinds": sorted({report_text(row, "kind") for row in _walk_rows(sections)}),
            "row_layouts": report_object(snapshot, "row_layouts"),
            "section_titles": [report_strings(section, "columns")[0] for section in sections],
        }
        schema = report_text(snapshot, "schema")
        digest = hashlib.sha256(json.dumps(structure, sort_keys=True).encode("utf-8")).hexdigest()
        self.assertEqual(
            (schema, digest),
            MAP_STRUCTURE,
            "the map structure changed: bump the map schema in gate_result.py and record the new fingerprint"
            f" (computed digest: {digest})",
        )

    def test_snapshot_rows_are_what_outline_prints(self) -> None:
        path, snapshot = self.outline_snapshot("--only", "tree")
        self.assertIn("rows", snapshot)
        sections = report_rows(snapshot, "rows")
        layouts = report_object(snapshot, "row_layouts")
        lines: list[str] = []
        nodes: list[dict[str, object]] = []

        def collect(rows: list[dict[str, object]], indent: int) -> None:
            for row in rows:
                if row["kind"] == "graph":
                    self.assertNotIn("text", row)
                    continue
                lines.append("  " * indent + _row_text(row, layouts))
                if "node" in row:
                    nodes.append(report_object(row, "node"))
                if "children" in row:
                    collect(report_rows(row, "children"), indent + 1)

        collect(sections, 0)
        self.assertEqual(lines, self.outline_lines(path, "--depth", "99"))
        self.assertEqual([row["node"] for row in sections],
                         [{"section": number} for number in range(1, 6)])
        for module in report_rows(snapshot, "modules"):
            self.assertIn({"module": module["name"]}, nodes)
            for source in report_rows(module, "files"):
                self.assertIn({"file": source["path"]}, nodes)

    def test_node_rows_carry_their_label(self) -> None:
        _, snapshot = self.outline_snapshot("--only", "tree")
        rows = report_rows(snapshot, "rows")
        layouts = report_object(snapshot, "row_layouts")
        modules = report_rows(rows[1], "children")
        module = next(row for row in modules if row.get("node") == {"module": "pkg"})
        folder = next(row for row in report_rows(module, "children")
                      if _row_text(row, layouts).startswith("pkg/  CRAP "))

        def check_labels(rows: list[dict[str, object]]) -> None:
            for row in rows:
                if "cells" in row or row is folder:
                    self.assertIn("label", row.keys())
                    self.assertTrue(_row_text(row, layouts).startswith(report_text(row, "label")))
                if "children" in row:
                    check_labels(report_rows(row, "children"))

        check_labels(rows)
        self.assertEqual(report_text(module, "label"), "pkg  (2 files)")
        self.assertEqual(report_text(folder, "label"), "pkg/")

    def test_folder_rows_carry_cells(self) -> None:
        _, snapshot = self.outline_snapshot("--only", "tree")
        rows = list(_walk_rows(report_rows(snapshot, "rows")))
        file = next(row for row in rows if row.get("node") == {"file": "pkg/loader.py"})
        file_keys = report_object(file, "cells").keys()
        folders = [row for row in rows if str(row.get("label", "")).endswith("/")]
        self.assertTrue(folders)
        for folder in folders:
            self.assertIn("cells", folder.keys(), report_text(folder, "label"))
            self.assertEqual(report_object(folder, "cells").keys(), file_keys)

    def test_unavailable_cells_carry_status_and_reason(self) -> None:
        _, snapshot = self.outline_snapshot("--only", "tree")
        for row in _walk_rows(report_rows(snapshot, "rows")):
            if "cells" not in row:
                continue
            for cell in report_object(row, "cells").values():
                if report_value(cell, "value") is None:
                    self.assertNotIn(": ", report_text(cell, "text"))
                    self.assertTrue(report_text(cell, "reason"))
                else:
                    self.assertNotIn("reason", report_object(cell))

    def test_rows_carry_columns_that_rebuild_their_text(self) -> None:
        path, snapshot = self.outline_snapshot("--only", "tree")
        self.assertIn("row_layouts", snapshot.keys())
        layouts = report_object(snapshot, "row_layouts")
        lines: list[str] = []

        def check_columns(rows: list[dict[str, object]], indent: int) -> None:
            for row in rows:
                if row["kind"] == "graph":
                    self.assertNotIn("columns", row)
                    self.assertNotIn("layout", row)
                    continue
                self.assertIn("columns", row.keys())
                self.assertNotIn("text", row.keys())
                columns = report_strings(row, "columns")
                layout = report_text(row, "layout")
                self.assertIn(layout, layouts)
                roles = report_strings(layouts, layout)
                self.assertTrue(roles)
                self.assertEqual(len(roles), len(columns))
                self.assertLessEqual(set(roles), {"status", "name", "count", "value", "detail"})
                self.assertEqual(roles.count("detail"), int(roles[-1] == "detail"))
                lines.append("  " * indent + _row_text(row, layouts))
                if "children" in row:
                    check_columns(report_rows(row, "children"), indent + 1)

        check_columns(report_rows(snapshot, "rows"), 0)
        self.assertEqual(lines, self.outline_lines(path, "--depth", "99"))

    def test_sibling_rows_share_a_column_layout(self) -> None:
        document = self.parse_json(self.run_qg("check", "--json", "--only", "tree"))
        hygiene = self.check_by_id(document, "hygiene")
        hygiene.update(satisfied=False, reason="fixture failure", findings=[
            {"subject": "located", "blocking": True, "value": 3, "locations": [
                {"path": "pkg/loader.py", "start_line": 1, "end_line": 1},
            ]},
            {"subject": "unlocated", "blocking": True},
        ])
        snapshot = self._map_document(document)
        _, modules, _, checks_section, _ = report_rows(snapshot, "rows")
        group = next(row for row in report_rows(checks_section, "children")
                     if "hygiene" in str(row.get("folded_suffix", "")))
        checks = [row for row in report_rows(group, "children") if "preview" in row]
        self.assertGreater(len(checks), 1)
        self.assertIn("layout", checks[0].keys())
        layouts = report_object(snapshot, "row_layouts")
        check = next(row for row in checks if "  hygiene  " in _row_text(row, layouts))
        findings = [row for row in report_rows(check, "children") if row["kind"] == "finding"]
        self.assertIn(" — fixture failure", _row_text(check, layouts))

        *board, footer = report_rows(modules, "children")
        self.assertEqual(report_strings(layouts, report_text(footer, "layout")), ["name"])
        for siblings in (checks, findings, board):
            self.assertGreater(len(siblings), 1)
            names = {report_text(row, "layout") for row in siblings}
            self.assertEqual(len(names), 1, names)

        self.assert_survey_row_size()

    def assert_survey_row_size(self) -> None:
        checkout = self.base / "gate"
        clone = self.git("clone", "--quiet", "--shared", str(GATE), str(checkout))
        self.assertEqual(clone.returncode, 0, output(clone))
        path = self.base / "gate-survey.json"
        with mock.patch.object(python_crap, "_function_complexity", new=lambda node, module_tables: 1):
            result = self.run_qg("survey", "--map", str(path), repo=checkout, env={"TMPDIR": str(self.base)})
        self.assertEqual(result.returncode, 0, output(result))
        survey = report_object(json.loads(path.read_text(encoding="utf-8")))
        layouts = report_object(survey, "row_layouts")
        del survey["row_layouts"]

        def restore_text(rows: list[dict[str, object]]) -> None:
            for row in rows:
                if row["kind"] != "graph":
                    row["text"] = _row_text(row, layouts)
                    del row["columns"], row["layout"]
                if "children" in row:
                    restore_text(report_rows(row, "children"))

        restore_text(report_rows(survey, "rows"))
        text_path = self.base / "gate-survey-text.json"
        with text_path.open("w", encoding="utf-8") as stream:
            gate_result._write_repository_map_document(survey, stream)
        self.assertLessEqual(path.stat().st_size * 10, text_path.stat().st_size * 11)

    def test_rows_carry_link_targets(self) -> None:
        source, target = "tests/test_sample.py", "pkg/loader.py"
        document = self.parse_json(self.run_qg("check", "--json", "--only", "tree"))
        tree = self.check_by_id(document, "tree")
        report_object(tree, "measurement")["edges"] = [
            {"source": source, "target": target, "line": 2, "kind": "import"},
        ]
        tree["findings"] = [{"subject": "fixture finding", "blocking": True, "locations": [
            {"path": source, "start_line": 2, "end_line": 3},
        ]}]
        report_array(document, "checks").append({
            **tree, "id": "file-finding", "adapter": "lint", "measurement": {},
            "findings": [{"subject": "fixture file finding", "blocking": True, "path": source}],
        })
        self.add_guidance(document)
        snapshot = self._map_document(document)
        layouts = report_object(snapshot, "row_layouts")
        modules = report_rows(snapshot, "rows")[1]
        module = next(row for row in report_rows(modules, "children")
                      if row.get("node") == {"module": "tests"})
        children = report_rows(module, "children")

        for check, node in (("tree", {"file": source, "line": 2}), ("file-finding", {"file": source})):
            with self.subTest(row="finding", check=check):
                group = next(row for row in children if _row_text(row, layouts).startswith(f"{check}  "))
                finding = next(row for row in report_rows(group, "children") if row["kind"] == "finding")
                self.assertEqual(finding.get("node"), node)

        with self.subTest(row="uses"):
            uses = next(row for row in children if _row_text(row, layouts).startswith("Uses  "))
            self.assertIn("links", uses)
            link, = report_rows(uses, "links")
            start, end = report_field(link, int, "start"), report_field(link, int, "end")
            self.assertEqual(_row_text(uses, layouts)[start:end], "pkg")
            self.assertEqual(link["node"], {"module": "pkg"})

    def test_outline_reads_saved_rows(self) -> None:
        head = self.git("rev-parse", "HEAD").stdout.strip()
        path, snapshot = self.outline_snapshot("--only", "tree", "--diff-base", head)
        self.assertIn("rows", snapshot)
        from quality_gate.json_input import mapping
        from quality_gate.map_rows import build_map_rows

        heading = report_rows(snapshot, "rows")[0]
        original = report_strings(heading, "columns")
        heading["columns"] = ["Edited saved heading"]
        rebuilt = build_map_rows(mapping(snapshot, "snapshot"))
        self.assertEqual(report_strings(rebuilt[0], "columns"), original)
        path.write_text(json.dumps(snapshot), encoding="utf-8")
        self.assertEqual(self.outline_lines(path)[0], "Edited saved heading")
        self.assertIn(f"    Diff base  {head}", self.outline_lines(path, "--section", "5", "--depth", "2"))

    def test_outline_prints_no_graph_line_and_counts_one_file(self) -> None:
        path, _ = self.outline_snapshot("--only", "tree")
        lines = self.outline_lines(path)

        with self.subTest(section="Design"):
            self.assertEqual([line for line in lines if "graphical frame" in line], [])
            self.assertEqual(lines[lines.index("3 Design") + 1], "  Rows")
        with self.subTest(module="tests"):
            row = next(line for line in lines if line.startswith("  tests  ("))
            self.assertIn("(1 file)", row)

    def test_outline_prints_the_open_map_and_opens_nodes_to_a_depth(self) -> None:
        self.store_crap_baseline()
        path = self.base / "outline.json"
        result = self.run_qg(
            "check", "--full", "--map", str(path), env=self.default_tool_env(),
        )
        self.assertTrue(path.is_file(), output(result))
        snapshot = report_object(json.loads(path.read_text(encoding="utf-8")))
        report = next(row for row in report_rows(snapshot, "checks") if row["id"] == "crap")
        check = report_text(report, "id")
        report_object(snapshot, "check_states", check)["state"] = "fail"
        guidance = report_object(snapshot, "guidance", "adapters", report_text(report, "adapter"))
        module = next(row for row in report_rows(snapshot, "modules") if row["name"] == "pkg")
        source = next(row for row in report_rows(module, "files") if row["path"] == "pkg/a:literal.py")
        function = next(row for row in report_rows(source, "functions") if row["name"] == "choose")
        file_path = report_text(source, "path")
        loader = next(row for row in report_rows(module, "files") if row["path"] == "pkg/loader.py")
        other_path = report_text(loader, "path")
        pair = {"left": file_path, "right": other_path, "degree": 25, "shared_revisions": 2}
        snapshot["coupling"] = {"status": "measured", "pairs": [pair]}
        source["changes_with"] = {"status": "measured", "files": [
            {"path": other_path, "degree": pair["degree"], "shared_revisions": pair["shared_revisions"]},
        ]}
        active = next(layer for layer in report_rows(snapshot, "plan", "layers")
                      if layer["name"] == report_value(snapshot, "plan", "active_layer"))
        plan_check = next(row for row in report_rows(active, "checks") if row["check"] == check)
        score = report_field(function, float, "crap", check, "value")
        ranked = {"check": check, "subject": function["subject"], "location": file_path,
                  "churn": 2, "value": score, "churn_x_value": 2 * score, "bound": None}
        plan_check["top_items"] = [ranked]
        gate_result.write_repository_map(str(path), snapshot)

        lines = self.outline_lines(path)
        from quality_gate.outline import command_outline

        with contextlib.redirect_stdout(io.StringIO()) as stdout:
            self.assertEqual(command_outline(str(path), None, None, None, None), 0)
        self.assertEqual(stdout.getvalue().splitlines(), lines)
        self.assertEqual([line for line in lines if not line.startswith(" ")], [
            "1 Status", "2 Modules", "3 Design", "4 Checks", "5 Records",
        ])
        dirty = "uncommitted changes" if snapshot["dirty"] else "clean"
        revision = report_text(snapshot, "revision")[:12]
        extent = "whole repository" if snapshot["scope"] == "full" else "changed files only"
        self.assertIn(f"  Repository  {self.repo.name}  revision {revision}  {dirty}  {extent}", lines)
        checks_lines = self.outline_lines(path, "--section", "4")
        for group in report_rows(snapshot, "check_groups"):
            heading = "Not layered"
            if group["layer"] is not None:
                heading = f"{group['layer']}  {group['status']}  debt {group['debt']}"
            checks = report_array(group, "checks")
            if group["clean"] and checks:
                heading += "  ·  " + ", ".join(map(str, checks))
            self.assertIn(f"  {heading}", checks_lines)
        failed = next(index for index, line in enumerate(checks_lines)
                      if line.startswith(f"    fail  {check}  "))
        fixes = " · ".join(f"{index}. {fix}" for index, fix in enumerate(report_array(guidance, "fixes"), 1))
        refused = " · ".join(map(str, report_array(guidance, "refused")))
        self.assertEqual(checks_lines[failed + 1:failed + 4], [
            f"      Why: {guidance['principle']}", f"      Fix: {fixes}", f"      Do not: {refused}",
        ])
        first = checks_lines.index("    Fix first:")
        self.assertEqual(checks_lines[first + 1],
                         f"       1  {ranked['check']:16} {ranked['churn_x_value']:8}  {ranked['location']}")
        structure = self.outline_lines(path, "--section", "3", "--depth", "2")
        degree = f"{pair['degree']:.1f}%"
        shared = pair["shared_revisions"]
        self.assertIn(f"    {degree:>6}  {shared:4} shared  {pair['left']} ↔ {pair['right']}", structure)
        *assigned_modules, fallback = report_rows(snapshot, "modules")
        for listed_module in assigned_modules:
            file_count = len(report_rows(listed_module, "files"))
            files = "file" if file_count == 1 else "files"
            prefix = f"  {listed_module['name']}  ({file_count} {files})"
            row, = [line for line in lines if line.startswith(prefix)]
            for label in ("CRAP", "Complexity", "Coverage", "Churn", "Hotspot", "Find", "Lines"):
                self.assertIn(f"  {label} ", row)
        fallback_files = report_field(fallback, int, "size", "files")
        fallback_lines = report_field(fallback, int, "size", "lines")
        self.assertIn(f"  Not in a module ({fallback_files} files, {fallback_lines} lines)", lines)
        self.assertEqual(lines[-1], "5 Records")

        module_lines = self.outline_lines(path, "--module", report_text(module, "name"))
        self.assertTrue(module_lines[0].startswith(f"{module['name']}  ("))
        self.assertTrue(any(line.startswith("  Uses  ") for line in module_lines))
        self.assertTrue(any(line.startswith("  Used by  ") for line in module_lines))
        for child in report_rows(module, "tree"):
            self.assertTrue(any(line.startswith(f"  {child['name']}  CRAP ") for line in module_lines))
        self.assertFalse(any(line.startswith("    Imports  ") for line in module_lines))
        shallow = self.outline_lines(path, "--file", file_path, "--depth", "1")
        deep = self.outline_lines(path, "--file", file_path, "--depth", "2")
        self.assertTrue(deep[0].startswith(f"{file_path}  CRAP "))
        self.assertIn(f"  Changes with  {other_path} {degree}, {shared} shared revisions", deep)
        tree_file = next(
            child for folder in report_rows(module, "tree") if folder["kind"] == "folder"
            for child in report_rows(folder, "children") if child["path"] == file_path
        )
        expanded = self.outline_lines(path, "--module", report_text(module, "name"), "--depth", "2")
        self.assertIn(f"    {tree_file['name']}  CRAP {deep[0].split('  CRAP ', 1)[1]}", expanded)
        self.assertTrue(any(line.startswith(f"  {function['name']}  CRAP ") for line in shallow))
        for check_id, overlay in report_object(function, "findings").items():
            if report_rows(overlay, "items"):
                prefix = f"    {check_id}  "
                self.assertTrue(any(line.startswith(prefix) for line in deep))
                self.assertFalse(any(line.startswith(prefix) for line in shallow))
        records = self.outline_lines(path, "--section", "5")
        self.assertEqual(records[0], "5 Records")
        self.assertEqual([line.strip().split("  ", 1)[0] for line in records[1:]], [
            "Module graph edges", "Unresolved edges", "Inventory", "Baseline entries", "Unlocated findings",
            "Fix guidance", "Classes", "Run details", "Layer ledger", "Clean-up plan",
        ])

    def test_outline_opens_a_failing_check_and_its_ranked_item(self) -> None:
        self.add_file(
            "pkg/a:literal.py",
            "def choose(flag):\n    if flag:\n        return 1\n    return 0\n",
        )
        note_block = (
            '\n[checks.note]\nadapter = "command"\n'
            + 'enforcement = "advisory"\nlayer = "detail"\n'
            + 'run = ["python3", "-c", "from pathlib import Path\\n'
            + "raise SystemExit(Path('README.md').read_text().startswith('Existing'))\"]\n"
        )
        self.write_config(
            MAP_CONFIG.replace(
                'checks = ["tests", "crap", "tree"]', 'checks = ["tests", "crap", "tree", "note"]',
            ) + note_block
        )
        self.add_file("README.md", "Existing finding\n")
        self.commit_all("make the coverage subject branchy")
        path = self.base / "opened-map.json"
        completed = self.run_qg(
            "check", "--full", "--map", str(path), env=self.default_tool_env(),
        )
        self.assertTrue(path.is_file(), output(completed))
        snapshot = report_object(json.loads(path.read_text(encoding="utf-8")))
        package = next(row for row in report_rows(snapshot, "modules") if row["name"] == "pkg")
        literal = next(
            row for row in report_rows(package, "files") if row["path"] == "pkg/a:literal.py"
        )
        neighbour = next(
            row for row in report_rows(package, "files") if row["path"] == "pkg/loader.py"
        )
        pair = {
            "left": report_text(literal, "path"), "right": report_text(neighbour, "path"),
            "degree": 40, "shared_revisions": 3,
        }
        snapshot["coupling"] = {"status": "measured", "pairs": [pair]}
        literal["changes_with"] = {"status": "measured", "files": [
            {"path": pair["right"], "degree": 40, "shared_revisions": 3},
        ]}
        gate_result.write_repository_map(str(path), snapshot)

        lines = self.outline_lines(path)
        from quality_gate.outline import command_outline

        with contextlib.redirect_stdout(io.StringIO()) as rendered:
            exit_code = command_outline(str(path), None, None, None, None)
        self.assertEqual((exit_code, rendered.getvalue().splitlines()), (0, lines))
        headings = [line for line in lines if not line.startswith(" ")]
        self.assertEqual(headings, ["1 Status", "2 Modules", "3 Design", "4 Checks", "5 Records"])
        revision = report_text(snapshot, "revision")[:12]
        state = "uncommitted changes" if snapshot["dirty"] else "clean"
        status = f"  Repository  {self.repo.name}  revision {revision}  {state}  whole repository"
        self.assertIn(status, lines)

        checks_section = self.outline_lines(path, "--section", "4")
        group_headers = [line.strip() for line in checks_section if line.startswith("  ")
                         and not line.startswith("    ")]
        expected_headers = []
        for group in report_rows(snapshot, "check_groups"):
            label = "Not layered" if group["layer"] is None else (
                f"{group['layer']}  {group['status']}  debt {group['debt']}"
            )
            identifiers = report_array(group, "checks")
            if group["clean"] and identifiers:
                label += "  ·  " + ", ".join(map(str, identifiers))
            expected_headers.append(label)
        self.assertEqual(group_headers[:len(expected_headers)], expected_headers)
        failure_at = next(
            index for index, line in enumerate(checks_section) if line.startswith("    fail  crap  ")
        )
        crap_row = next(row for row in report_rows(snapshot, "checks") if row["id"] == "crap")
        advice = report_object(snapshot, "guidance", "adapters", report_text(crap_row, "adapter"))
        fixes = " · ".join(f"{number}. {fix}" for number, fix in enumerate(report_array(advice, "fixes"), 1))
        refusals = " · ".join(map(str, report_array(advice, "refused")))
        self.assertEqual(checks_section[failure_at + 1:failure_at + 4], [
            f"      Why: {advice['principle']}",
            f"      Fix: {fixes}",
            f"      Do not: {refusals}",
        ])
        ranked_at = checks_section.index("    Fix first:")
        active_name = report_text(snapshot, "plan", "active_layer")
        active_layer = next(
            layer for layer in report_rows(snapshot, "plan", "layers") if layer["name"] == active_name
        )
        top_check = next(
            row for row in report_rows(active_layer, "checks") if row["check"] == "crap"
        )
        top_item, = report_rows(top_check, "top_items")
        expected_ranked = (
            f"       1  {top_item['check']:16} "
            f"{top_item['churn_x_value']:8}  {top_item['location']}"
        )
        self.assertEqual(checks_section[ranked_at + 1], expected_ranked)

        design = self.outline_lines(path, "--section", "3", "--depth", "2")
        degree = f"{pair['degree']:.1f}%"
        self.assertIn(
            f"    {degree:>6}  {pair['shared_revisions']:4} shared  {pair['left']} ↔ {pair['right']}",
            design,
        )

        module_lines = self.outline_lines(path, "--module", "pkg")
        self.assertTrue(module_lines[0].startswith("pkg  ("))
        self.assertTrue(any(line.startswith("  Uses  ") for line in module_lines), module_lines)
        self.assertTrue(any(line.startswith("  Used by  ") for line in module_lines), module_lines)
        children = report_rows(package, "tree")
        self.assertTrue(children)
        for child in children:
            self.assertTrue(
                any(line.startswith(f"  {child['name']}  CRAP ") for line in module_lines),
                child["name"],
            )
        self.assertFalse(any(line.startswith("    Imports  ") for line in module_lines))

        *assigned, fallback = report_rows(snapshot, "modules")
        for node in assigned:
            count = len(report_rows(node, "files"))
            noun = "file" if count == 1 else "files"
            title = f"  {node['name']}  ({count} {noun})"
            row, = [line for line in lines if line.startswith(title)]
            self.assertTrue(all(f"  {label} " in row for label in (
                "CRAP", "Complexity", "Coverage", "Churn", "Hotspot", "Find", "Lines",
            )), row)
        size = report_object(fallback, "size")
        self.assertIn(f"  Not in a module ({size['files']} files, {size['lines']} lines)", lines)

        file_path = report_text(literal, "path")
        shallow = self.outline_lines(path, "--file", file_path, "--depth", "1")
        deep = self.outline_lines(path, "--file", file_path, "--depth", "2")
        self.assertTrue(deep[0].startswith(f"{file_path}  CRAP "))
        self.assertIn(
            f"  Changes with  {pair['right']} {pair['degree']:.1f}%, 3 shared revisions", deep,
        )
        function = next(
            row for row in report_rows(literal, "functions") if row["name"] == "choose"
        )
        for opened in (shallow, deep):
            self.assertTrue(any(line.startswith("  choose  CRAP ") for line in opened), opened)
        overlays = report_object(function, "findings")
        self.assertTrue(report_rows(report_object(overlays, "crap"), "items"))
        for check_id, overlay in overlays.items():
            if report_rows(overlay, "items"):
                self.assertTrue(any(line.startswith(f"    {check_id}  ") for line in deep))
                self.assertFalse(any(line.startswith(f"    {check_id}  ") for line in shallow))
        expanded = self.outline_lines(path, "--module", "pkg", "--depth", "2")
        tree_name = next(
            child["name"]
            for folder in report_rows(package, "tree") if folder["kind"] == "folder"
            for child in report_rows(folder, "children") if child["path"] == file_path
        )
        suffix = deep[0].split("  CRAP ", 1)[1]
        self.assertIn(f"    {tree_name}  CRAP {suffix}", expanded)
        title, *records = self.outline_lines(path, "--section", "5")
        self.assertEqual(title, "5 Records")
        expected_records = [
            "Module graph edges", "Unresolved edges", "Inventory", "Unlocated findings",
            "Fix guidance", "Classes", "Run details", "Layer ledger", "Clean-up plan",
        ]
        self.assertEqual(
            [name for line in records if (name := line.strip().split("  ", 1)[0]) in expected_records],
            expected_records,
        )
        self.assertEqual(lines[-1], "5 Records")

    def test_outline_rows_render_module_rows(self) -> None:
        self.add_file("leaf/target.py", "pass\n")
        self.add_file("other/source.py", "pass\n")
        self.add_file("quiet/isolated.py", "pass\n")
        rules = [
            f'\n[[rule]]\npattern = "{folder}/*.py"\nclass = "python"\nreason = "module row fixtures"\n'
            for folder in ("leaf", "other", "quiet")
        ]
        self.write_config(MAP_CONFIG + "".join(rules))
        self.commit_all()
        path, snapshot = self.outline_snapshot("--only", "tree")
        modules = report_rows(snapshot, "modules")
        names = [report_text(module, "name") for module in modules]
        high, middle, low, *isolated = names
        rows = [
            {"row": len(names), "components": [[high]]},
            {"row": 0, "components": [[middle, low]]},
        ]
        snapshot["module_rows"] = {"status": "measured", "rows": rows, "isolated": isolated}
        gate_result.write_repository_map(str(path), snapshot)

        lines = self.outline_lines(path)
        start = lines.index("  Rows")
        self.assertTrue(lines[start + 1].startswith(f"    {rows[0]['row']}  {high} ("))
        self.assertIn(f"    {rows[1]['row']}  cycle  {middle} (", lines[start + 2])
        self.assertIn(f"  |  {low} (", lines[start + 2])
        self.assertEqual(lines[start + 3:start + 4 + len(isolated)],
                         ["    No recorded dependencies:", *(f"      {name}" for name in isolated)])

        overlay = {"status": "not measured", "reason": "no graph evidence in this snapshot"}
        snapshot["module_rows"] = overlay
        gate_result.write_repository_map(str(path), snapshot)
        self.assertIn(f"    Not measured  {overlay['reason']}", self.outline_lines(path))

    def test_outline_prints_not_measured_for_absent_fields(self) -> None:
        path, snapshot = self.outline_snapshot("--only", "tree")
        for key in ("state", "revision", "check_states", "guidance"):
            del snapshot[key]
        module, other, *_ = report_rows(snapshot, "modules")
        del module["metrics"]
        del report_object(other, "metrics", "lines")["value"]
        churn = report_object(other, "metrics", "churn")
        gate_result.write_repository_map(str(path), snapshot)

        lines = self.outline_lines(path)
        _, repository, *_ = self.outline_lines(path, "--section", "1")
        groups = repository.removeprefix("  ").split("  ")
        self.assertEqual(groups[0], "Repository")
        self.assertEqual(groups[2], "not measured")
        checks_lines = self.outline_lines(path, "--section", "4")
        self.assertTrue(any(line.startswith("    not measured  ") for line in checks_lines))
        self.assertIn("  Order: not measured", checks_lines)
        for label in ("CRAP", "Complexity", "Coverage", "Churn", "Hotspot", "Find", "Lines"):
            self.assertIn(f"{label} not measured", next(
                line for line in lines if line.startswith(f"  {module['name']}  (")
            ))
        other_line = next(line for line in lines if line.startswith(f"  {other['name']}  ("))
        self.assertIn(f"Churn {churn['status']}: {churn['reason']}", other_line)
        self.assertIn("Lines not measured", other_line)

    def test_outline_refuses_unknown_nodes_and_invalid_snapshots(self) -> None:
        path, snapshot = self.outline_snapshot("--only", "tree")
        missing = path.with_name("missing.json")
        invalid = path.with_name("invalid.json")
        invalid.write_text("invalid", encoding="utf-8")
        wrong_schema = path.with_name("wrong-schema.json")
        wrong_schema.write_text(json.dumps({**snapshot, "schema": "repo-map/0"}), encoding="utf-8")
        wrong_type = path.with_name("wrong-type.json")
        wrong_type.write_text(json.dumps({**snapshot, "modules": False}), encoding="utf-8")
        modules = [report_text(row, "name") for row in report_rows(snapshot, "modules")]
        cases = [
            (missing, (), (str(missing), "No such file")),
            (invalid, (), (str(invalid), "Expecting value")),
            (wrong_schema, (), (str(wrong_schema), report_text(snapshot, "schema"), "repo-map/0")),
            (wrong_type, (), (str(wrong_type), "modules")),
            (path, ("--module", "absent-module"), ("absent-module", *modules)),
            (path, ("--file", "absent-file"), ("absent-file", "2 Modules")),
            (path, ("--depth", "0"), ("--depth", "0")),
        ]
        for source, options, parts in cases:
            with self.subTest(source=source.name, options=options):
                result = self.run_qg("outline", str(source), *options)
                self.assertEqual(result.returncode, 2, output(result))
                self.assertEqual(result.stdout, "")
                self.assertTrue(result.stderr.startswith("outline:"), result.stderr)
                for part in parts:
                    self.assertIn(part, result.stderr)

    def layered_outline(self) -> tuple[Path, dict[str, object]]:
        path, snapshot = self.outline_snapshot("--only", "tree")
        span = {"path": "pkg/a:literal.py", "start_line": 1, "end_line": 1}

        def blocking(check: str, count: int) -> dict[str, object]:
            return {"status": "measured", "items": [
                {"kind": "blocking", "location": span, "locations": [span],
                 "finding": {"subject": f"{check} {index}", "value": 6.0, "threshold": 6.0}}
                for index in range(count)
            ]}

        modules = {report_text(module, "name"): module for module in report_rows(snapshot, "modules")}
        modules["tests"]["findings"] = {"arch": blocking("arch", 1)}
        modules["pkg"]["findings"] = {"crap": blocking("crap", 10)}
        modules["tests"]["headroom"] = {"at": 0, "near": 0, "untested": 0}
        modules["pkg"]["headroom"] = {"at": 10, "near": 0, "untested": 0}
        for module in modules.values():
            for file in report_rows(module, "files"):
                report_object(file, "headroom")["untested"] = 0
        snapshot["layers"] = [
            {"name": name, "checks": checks, "debt": 0}
            for name, checks in (("elimination", []), ("architecture", ["arch"]), ("interface", []),
                                 ("shape", []), ("detail", ["crap"]))
        ]
        snapshot["finding_totals"] = {
            "arch": {"total": 1, "blocking": 1, "baselined": 0, "measurement": 0},
            "crap": {"total": 10, "blocking": 10, "baselined": 0, "measurement": 0},
        }
        states = report_object(snapshot, "check_states")
        states["arch"] = {"state": "pass"}
        states["crap"] = {"state": "fail"}
        snapshot["decision"] = "rejected"
        snapshot["active_layer"] = "detail"
        snapshot["plan"] = {
            "active_layer": "detail",
            "layers": [{"name": "detail", "status": "active", "checks": [{
                "check": "crap", "top_items": [{
                    "check": "crap", "subject": "crap 0", "location": "pkg/a:literal.py:1",
                }],
            }]}],
        }
        gate_result.write_repository_map(str(path), snapshot)
        return path, snapshot

    def test_map_ranks_modules_by_layer_before_headroom(self) -> None:
        path, _ = self.layered_outline()
        lines = self.outline_lines(path)
        self.assertEqual([line for line in lines if not line.startswith(" ")],
                         ["1 Status", "2 Modules", "3 Design", "4 Checks", "5 Records"])
        board = lines[lines.index("2 Modules") + 1:lines.index("3 Design")]
        self.assertEqual([line[2:].split("  ", 1)[0] for line in board[:2]], ["tests", "pkg"])
        self.assertEqual(len(board), 3)
        self.assertTrue(board[-1].startswith("  Not in a module ("))
        self.assertIn("architecture 1 problem", board[0])
        self.assertIn("detail 10 problems", board[1])
        self.assertIn("at 10", board[1])
        design = self.outline_lines(path, "--section", "3")
        names = [line[2:].split("  ", 1)[0] for line in design[1:]]
        self.assertEqual(names[-2:], ["tests", "pkg"])
        self.assertNotIn("unassigned", names)

    def test_map_of_a_poor_repository_leads_with_design_debt(self) -> None:
        self.write_config(MAP_CONFIG.replace("[checks.tree]", "[checks.module-graph]").replace(
            '"tree"]', '"module-graph"]',
        ) + """
[modules.application]
files = ["pkg/application.py", "tests/test_sample.py"]
entry_points = ["pkg/application.py"]
allowed_dependencies = []

[modules.library]
files = ["pkg/loader.py"]
entry_points = ["pkg/loader.py"]
allowed_dependencies = []

[modules.api]
files = ["pkg/a:literal.py"]
entry_points = ["pkg/a:literal.py"]
allowed_dependencies = []
""")
        self.add_file("pkg/application.py", "import pkg.loader\n")
        self.add_file("pkg/loader.py", "import pkg.application\n")
        self.add_file("pkg/a:literal.py", """\
def choose(value):
    if value > 0:
        return 1
    return 0


def default():
    return 0
""")
        self.add_file("notes.md", "# Fixture notes\n")
        self.commit_all()

        destination = self.base / "poor-map.json"
        result = self.run_qg("check", "--full", "--map", str(destination), env=self.default_tool_env())
        self.assertEqual(result.returncode, 1, output(result))
        snapshot = report_object(json.loads(destination.read_text(encoding="utf-8")))
        status, modules, *_ = report_rows(snapshot, "rows")

        first, second, api, footer = report_rows(modules, "children")
        self.assertCountEqual([row["node"] for row in (first, second)],
                              [{"module": "application"}, {"module": "library"}])
        for row in (first, second):
            self.assertGreater(report_field(row, int, "cells", "architecture", "value"), 0)
        self.assertEqual(api["node"], {"module": "api"})
        self.assertEqual(report_value(api, "cells", "architecture", "value"), 0)
        self.assertEqual(report_value(api, "cells", "detail", "value"), 2)
        self.assertTrue(report_text(footer, "label").startswith("Not in a module ("))
        self.assertIn({"file": "notes.md"},
                      [row.get("node") for row in _walk_rows(report_rows(footer, "children"))])

        rows = {report_strings(row, "columns")[0]: row for row in report_rows(status, "children")}
        self.assertIn("elimination –", report_strings(rows["Problems by layer"], "columns"))
        untested = report_strings(rows["Limits"], "columns")[-1]
        self.assertRegex(untested, r"^at least [1-9]\d* \([1-9]\d* not measured\) untested functions$")

    def test_map_status_names_the_repository(self) -> None:
        path, snapshot = self.outline_snapshot("--only", "tree")
        _, repository, *_ = self.outline_lines(path, "--section", "1")
        self.assertEqual(repository.split("  ")[1:3], ["Repository", self.repo.name])
        self.assertEqual(snapshot["repository"], self.repo.name)

    def test_map_skipped_checks_are_not_measured(self) -> None:
        layer_checks = (("arch-extra", "architecture"), ("interface", "interface"), ("shape", "shape"))
        self.write_config(MAP_CONFIG + "".join(f"""
[checks.{check}]
adapter = "command"
enforcement = "enforced"
layer = "{layer}"
run = ["true"]
""" for check, layer in layer_checks))
        self.add_file("unclassified.txt", "No inventory rule matches this file.\n")
        _, snapshot = self.outline_snapshot("--only", "tree", "crap", *(check for check, _ in layer_checks))
        status, modules, *_ = report_rows(snapshot, "rows")
        rows = {report_strings(row, "columns")[0]: row for row in report_rows(status, "children")}
        problems = report_strings(rows["Problems by layer"], "columns")
        self.assertEqual(problems[1:], [f"{name} –" for name in LAYER_ORDER])
        self.assertEqual(report_strings(rows["Limits"], "columns")[1:3], [
            "at least 0 (6 not measured) at a limit",
            "at least 0 (6 not measured) near a limit",
        ])
        self.assertIn("architecture 0 of 2 passed, 2 not measured",
                      report_strings(rows["Checks by layer"], "columns"))
        self.assertEqual(list(rows), ["Repository", "Result", "Next", "Not measured", "Checks by layer",
                                      "Problems by layer", "Limits", "Meaning", "How to read this map"])
        self.assertEqual(report_strings(rows["Result"], "columns"),
                         ["Result", "failed", "rejected", "1 of 8 checks failed", "6 not measured"])
        self.assertEqual(rows["Not measured"]["layout"], "nv")
        _, summary = report_strings(rows["Not measured"], "columns")
        self.assertEqual(summary, "6 of 8 checks, most often: skipped because inventory failed")

        states = report_object(snapshot, "check_states")
        assigned = [row for row in report_rows(modules, "children") if "cells" in row]
        self.assertTrue(assigned)
        for module in assigned:
            for layer in report_rows(snapshot, "layers"):
                name = report_text(layer, "name")
                cell = report_object(module, "cells", name)
                self.assertIsNone(cell["value"])
                members = report_strings(layer, "checks")
                if members:
                    first = members[0]
                    self.assertEqual(cell["text"], f"{name} –")
                    self.assertEqual(cell["reason"], f"{first}: {report_text(states, first, 'reason')}")
            for key, label in (("at", "at"), ("near", "near"), ("untested", "untested"),
                               ("api", "API"), ("uses", "uses"), ("used_by", "used by")):
                cell = report_object(module, "cells", key)
                self.assertIsNone(cell["value"])
                self.assertEqual(cell["text"], f"{label} –")
                self.assertIn("inventory failed", report_text(cell, "reason"))

    def test_map_layer_without_checks_is_no_check(self) -> None:
        path, _ = self.layered_outline()
        _, _, _, _, checks_line, problems, *_ = self.outline_lines(path, "--section", "1")
        self.assertTrue(problems.startswith("  Problems by layer  elimination –  "), problems)
        self.assertIn("elimination no checks", checks_line)
        snapshot = report_object(json.loads(path.read_text(encoding="utf-8")))
        module, *_ = report_rows(report_rows(snapshot, "rows")[1], "children")
        cell = report_object(module, "cells", "elimination")
        self.assertEqual(cell["text"], "elimination no check")
        self.assertIsNone(cell["value"])
        self.assertTrue(report_text(cell, "reason"))

    def test_map_board_values_are_cells(self) -> None:
        _, snapshot = self.outline_snapshot("--only", "tree")
        keys = ("lines", "api", "uses", "used_by", *LAYER_ORDER, "at", "near", "untested")
        *modules, footer = report_rows(report_rows(snapshot, "rows")[1], "children")
        self.assertNotIn("cells", footer)
        self.assertTrue(modules)
        for module in modules:
            cells = report_object(module, "cells")
            self.assertEqual(set(keys) - cells.keys(), set(), module["label"])
            board_texts = []
            for key in keys:
                cell = report_object(cells, key)
                board_texts.append(report_text(cell, "text"))
                self.assertIn("value", cell)
            self.assertEqual(report_strings(module, "columns")[2:2 + len(keys)], board_texts)
            self.assertIn("public", report_object(cells, "api"))
            self.assertIn("functions", report_object(cells, "api"))

    def test_map_status_names_repository_and_problems_by_layer(self) -> None:
        path, snapshot = self.layered_outline()
        lines = self.outline_lines(path)
        self.assertIn("1 Status", lines)
        status = lines[lines.index("1 Status") + 1:lines.index("2 Modules")]
        revision = report_text(snapshot, "revision")[:12]
        dirty = "uncommitted changes" if snapshot["dirty"] else "clean"
        self.assertEqual(status[0], f"  Repository  {self.repo.name}  revision {revision}  "
                         f"{dirty}  changed files only")
        self.assertTrue(status[1].startswith("  Result  failed  rejected  1 of "), status[1])
        self.assertEqual(status[2:], [
            "  Next  fix detail first  crap at pkg/a:literal.py:1",
            "  Checks by layer  elimination no checks  architecture 1 of 1 passed  interface no checks"
            "  shape no checks  detail 0 of 1 passed",
            "  Problems by layer  elimination –  architecture 1  interface –  shape –  detail 10",
            "  Limits  10 at a limit  0 near a limit  0 untested functions",
            "  Meaning  a pass means no measured violation; it does not prove the design is good",
            "  How to read this map",
        ])
        with self.subTest(layers="absent"):
            del snapshot["layers"]
            gate_result.write_repository_map(str(path), snapshot)
            lines = self.outline_lines(path)
            status = lines[lines.index("1 Status") + 1:lines.index("2 Modules")]
            missing_checks = "  ".join(f"{name} not measured" for name in LAYER_ORDER)
            missing_problems = "  ".join(f"{name} –" for name in LAYER_ORDER)
            self.assertEqual(status[3], f"  Checks by layer  {missing_checks}")
            self.assertEqual(status[4], f"  Problems by layer  {missing_problems}")

    def test_layer_check_texts_count_passes_and_mark_layers_without_checks(self) -> None:
        from quality_gate.map_rows import _Data, _layer_check_texts
        states = _Data({"arch": {"state": "pass"}, "crap": {"state": "fail"}, "lint": {"state": "pass"}},
                       "check_states")
        self.assertEqual(
            _layer_check_texts(states, {"architecture": ["arch", "crap"], "detail": [], "shape": ["lint"]}),
            ["elimination not measured", "architecture 1 of 2 passed", "interface not measured",
             "shape 1 of 1 passed", "detail no checks"],
        )

    def test_layer_check_texts_mark_a_layer_with_an_unmeasured_check_not_measured(self) -> None:
        from quality_gate.map_rows import _Data, _layer_check_texts
        self.assertEqual(_layer_check_texts(_Data({}, "check_states"), {"architecture": ["arch"]}),
                         ["elimination not measured", "architecture 0 of 1 passed, 1 not measured",
                          "interface not measured", "shape not measured", "detail not measured"])
        states = _Data({"arch": {"state": "pass"}, "crap": {"reason": "no state recorded"}}, "check_states")
        self.assertEqual(
            _layer_check_texts(states, {"architecture": ["arch", "crap"], "shape": ["arch"]}),
            ["elimination not measured", "architecture 1 of 2 passed, 1 not measured",
             "interface not measured", "shape 1 of 1 passed", "detail not measured"],
        )

    def test_headroom_texts_total_known_values_and_mark_unmeasured_totals(self) -> None:
        from quality_gate.map_rows import _Board, _headroom_texts

        def board(at: int | None, near: int | None, untested: int | None) -> _Board:
            return _Board(lines=None, public=None, functions=0, uses=None, used_by=None, problems=(),
                          unchecked_layers=frozenset(), at=at, near=near, untested=untested, unmeasured={})

        self.assertEqual(_headroom_texts([board(1, 2, 3), board(4, 5, None)], {}),
                         ["5 at a limit", "7 near a limit", "3 untested functions"])
        self.assertEqual(_headroom_texts([board(1, None, None)], {}),
                         ["1 at a limit", "– near a limit", "– untested functions"])

    def _map_saved(self, source: Path) -> dict[str, object]:
        destination = self.base / "snapshot.json"
        projection = gate_result.project_repository_map(
            source.read_text(encoding="utf-8"), checks.DECISION_MESSAGES, adapters=ADAPTERS,
        )
        gate_result.write_repository_map(str(destination), projection)
        return report_object(json.loads(destination.read_text(encoding="utf-8")))

    def _map_document(self, document: dict[str, object]) -> dict[str, object]:
        source = self.base / "saved.json"
        source.write_text(json.dumps(document), encoding="utf-8")
        return self._map_saved(source)

    def projection_error(self, document: dict[str, object]) -> str:
        with self.assertRaises(ValueError) as raised:
            gate_result.project_repository_map(
                json.dumps(document), checks.DECISION_MESSAGES, adapters=ADAPTERS,
            )
        return str(raised.exception)

    def add_guidance(self, document: dict[str, object]) -> None:
        """Attach guidance for the adapter rows supplied by the fixture."""
        from quality_gate.guidance import load_guidance, run_guidance

        document["guidance"] = run_guidance(
            load_guidance(ADAPTERS), (report_text(row, "adapter") for row in report_rows(document, "checks")),
        )

    def shape_plan(
        self, document: dict[str, object],
    ) -> tuple[dict[str, object], dict[str, object]]:
        shape = {
            "id": "shape", "adapter": "shape", "execution": "not_run", "outcome": "unsupported",
            "satisfied": False, "findings": [], "reason": "pass --diff-base",
        }
        violation = {
            **shape, "id": "shape-limits", "execution": "completed", "outcome": "fail",
            "reason": "shape limit exceeded", "findings": [{
                "subject": "shape debt", "value": 3, "blocking": True,
                "locations": [{"path": "pkg/a:literal.py", "start_line": 1, "end_line": 1}],
            }],
        }
        report_array(document, "checks").extend([shape, violation, {**shape, "id": "fails-first"}])
        self.add_guidance(document)
        ledger = report_rows(document, "layers")
        ledger[-2]["checks"] = ["shape", "shape-limits"]
        ledger[-1]["checks"] = ["crap"]
        document["active_layer"] = "architecture"
        return report_object(self._map_document(document), "plan"), shape

    def test_real_comment_finding_counts_once_on_its_file(self) -> None:
        source = GATE / "tests" / "fixtures" / "repo-map-comments-19eec1b.md"
        document = report_object(json.loads(source.read_text(encoding="utf-8")))
        finding, = report_rows(self.check_by_id(document, "comments"), "findings")
        self.add_guidance(document)
        snapshot = self._map_document(document)
        file, = report_rows(report_rows(snapshot, "modules")[0], "files")
        rows = report_rows(file, "findings", "comments", "items")
        self.assertEqual([row["finding"] for row in rows], [finding])
        self.assertEqual(rows[0]["locations"], finding["locations"])
        self.assertEqual(report_value(snapshot, "finding_totals", "comments", "total"), 1)

    def test_finding_kinds_count_once_per_file_module_and_function(self) -> None:
        document, _ = self.snapshot("--full")
        crap = self.check_by_id(document, "crap")
        source = "pkg/a:literal.py"
        other = "pkg/loader.py"
        locations = [
            {"path": source, "start_line": 1, "end_line": 1},
            {"path": source, "start_line": 2, "end_line": 2},
            {"path": other, "start_line": 1, "end_line": 1},
        ]
        crap["findings"] = [
            {"subject": "violation", "blocking": True, "baseline_reason": "expired", "locations": locations},
            {"subject": "accepted", "blocking": False, "covered_by_baseline": True, "locations": locations},
            {"subject": "within threshold", "blocking": False, "covered_by_baseline": False,
             "locations": locations[1:]},
            {"subject": "no source span", "blocking": False, "locations": []},
        ]
        snapshot = self._map_document(document)
        totals = {"blocking": 1, "baselined": 1, "measurement": 1}
        module = next(row for row in report_rows(snapshot, "modules") if row["name"] == "pkg")
        self.assertEqual(module["ownership"], {"status": "derived", "rule": "top-level folder"})
        self.assertEqual(module["finding_counts"], totals)
        file = next(row for row in report_rows(module, "files") if row["path"] == source)
        self.assertEqual(file["finding_counts"], totals)
        function = next(row for row in report_rows(file, "functions") if row["subject"] == source + ":choose")
        rows = report_rows(function, "findings", "crap", "items")
        self.assertEqual([row["kind"] for row in rows], list(totals))
        self.assertEqual(rows[0]["locations"], locations[:2])
        self.assertEqual(report_value(snapshot, "finding_totals", "crap"), {
            "total": 4, **totals, "measurement": 2,
        })
        unlocated, = report_rows(snapshot, "unlocated_findings")
        self.assertEqual(unlocated["kind"], "measurement")
        self.assertEqual(report_value(unlocated, "finding", "subject"), "no source span")

    def test_repeated_spans_count_once_per_node_and_keep_each_location(self) -> None:
        run, _saved = self.snapshot("--full")
        source, neighbour = "pkg/a:literal.py", "pkg/loader.py"
        spans = [{"path": path, "start_line": line, "end_line": line}
                 for path, line in ((source, 1), (source, 2), (neighbour, 1))]
        observed = self.check_by_id(run, "crap")
        observed["findings"] = [
            {"subject": "violation", "blocking": True, "locations": spans},
            {"subject": "ordinary", "blocking": False, "locations": spans[1:]},
            {"subject": "unlocated", "blocking": False, "locations": []},
        ]
        snapshot = self._map_document(run)
        package = next(node for node in report_rows(snapshot, "modules") if node["name"] == "pkg")
        file = next(node for node in report_rows(package, "files") if node["path"] == source)
        for node in (package, file):
            counts = report_object(node, "finding_counts")
            self.assertEqual((counts["blocking"], counts["measurement"]), (1, 1))
        function = report_rows(file, "functions")[0]
        violation, ordinary = report_rows(function, "findings", "crap", "items")
        self.assertEqual((violation["kind"], ordinary["kind"]), ("blocking", "measurement"))
        self.assertEqual(violation["locations"], spans[:2])
        totals = report_object(snapshot, "finding_totals", "crap")
        self.assertEqual((totals["total"], totals["blocking"], totals["measurement"]), (3, 1, 2))
        unlocated, = report_rows(snapshot, "unlocated_findings")
        self.assertEqual(unlocated["kind"], "measurement")
        self.assertEqual(report_value(unlocated, "finding", "subject"), "unlocated")

    def test_headroom_counts_findings_at_or_near_their_limit_once_per_node(self) -> None:
        document, _ = self.snapshot("--full")
        crap = self.check_by_id(document, "crap")
        source, loader = "pkg/a:literal.py", "pkg/loader.py"
        crap["findings"] = [
            {"subject": "max at", "value": 6.0, "threshold": 6.0, "blocking": True,
             "locations": located_span(source)},
            {"subject": "max near", "value": 5.0, "threshold": 6.0, "locations": located_span(source)},
            {"subject": "max far", "value": 4.0, "threshold": 6.0, "locations": located_span(source)},
            {"subject": "no threshold", "value": 6.0, "locations": located_span(source)},
            {"subject": "shared at", "value": 6.0, "threshold": 6.0,
             "locations": located_span(source) + located_span(loader)},
            {"subject": "min at", "value": 0.8, "threshold": 0.8, "direction": "min",
             "locations": located_span(loader)},
            {"subject": "min near", "value": 0.9, "threshold": 0.8, "direction": "min",
             "locations": located_span(loader)},
            {"subject": "min far", "value": 1.1, "threshold": 0.8, "direction": "min",
             "locations": located_span(loader)},
        ]
        snapshot = self._map_document(document)
        pkg = next(row for row in report_rows(snapshot, "modules") if row["name"] == "pkg")
        files = {row["path"]: row for row in report_rows(pkg, "files")}
        self.assertEqual(headroom_counts(files[source]), {"at": 2, "near": 1})
        self.assertEqual(headroom_counts(files[loader]), {"at": 2, "near": 1})
        function = next(row for row in report_rows(files[source], "functions")
                        if report_text(row, "subject").endswith(":choose"))
        self.assertEqual(headroom_counts(function), {"at": 2, "near": 1})
        self.assertEqual(headroom_counts(pkg), {"at": 3, "near": 2})
        folder, = report_rows(pkg, "tree")
        self.assertEqual((folder["kind"], folder["path"]), ("folder", "pkg/"))
        self.assertEqual(headroom_counts(folder), {"at": 3, "near": 2})

    def test_untested_counts_zero_coverage_functions_and_sums_each_module(self) -> None:
        self.add_file("pkg/a:literal.py", "def choose():\n    return 1\n\n\n"
                      "def second():\n    return 2\n\n\ndef third():\n    return 3\n")
        self.add_file("pkg/loader.py", "def load():\n    return 0\n")
        self.commit_all()
        document, _ = self.snapshot("--full")
        coverage = {"choose": 0, "second": 0.5, "third": 1, "load": 0, "<module>": 1}
        rows = report_rows(self.check_by_id(document, "crap"), "measurement", "function_measurements")
        self.assertEqual({row["subject"] for row in rows}, {
            "pkg/a:literal.py:choose", "pkg/a:literal.py:second", "pkg/a:literal.py:third",
            "pkg/a:literal.py:<module>", "pkg/loader.py:load", "pkg/loader.py:<module>",
        })
        for row in rows:
            name = report_text(row, "subject").rpartition(":")[2]
            report_object(row, "measurement")["coverage"] = coverage[name]
        snapshot = self._map_document(document)
        modules = {row["name"]: row for row in report_rows(snapshot, "modules")}
        pkg = modules["pkg"]
        files = {row["path"]: row for row in report_rows(pkg, "files")}
        functions = {row["subject"]: row for row in report_rows(files["pkg/a:literal.py"], "functions")}
        self.assertEqual(report_value(functions["pkg/a:literal.py:choose"], "headroom", "untested"), 1)
        self.assertEqual(report_value(functions["pkg/a:literal.py:second"], "headroom", "untested"), 0)
        self.assertEqual(report_value(files["pkg/a:literal.py"], "headroom", "untested"), 1)
        self.assertEqual(report_value(files["pkg/loader.py"], "headroom", "untested"), 1)
        self.assertEqual(report_value(pkg, "headroom", "untested"), 2)
        sample = next(row for row in report_rows(modules["tests"], "files")
                      if row["path"] == "tests/test_sample.py")
        self.assertEqual(report_value(sample, "headroom", "untested", "status"), "not measured")
        self.assertIn("coverage", report_text(sample, "headroom", "untested", "reason"))
        self.assertEqual(report_value(modules["tests"], "headroom", "untested", "status"), "not measured")

    def test_headroom_rejects_an_unknown_finding_direction(self) -> None:
        document, _ = self.snapshot("--full")
        for measured in ({"value": 1.0, "threshold": 2.0}, {"value": 1.0}):
            with self.subTest(finding=measured):
                self.check_by_id(document, "crap")["findings"] = [
                    {"subject": "odd", **measured, "direction": "up",
                     "locations": located_span("pkg/a:literal.py")},
                ]
                error = self.projection_error(document)
                self.assertIn("checks.findings.direction", error)
                self.assertIn("'odd'", error)
                self.assertIn("'up'", error)

    def test_map_carries_check_states_and_groups(self) -> None:
        result = self.run_qg("check", "--json", "--only", "tree")
        self.assertEqual(result.returncode, 0, output(result))
        document = self.parse_json(result)
        hygiene = self.check_by_id(document, "hygiene")
        tree = self.check_by_id(document, "tree")
        locations = [
            {"path": "pkg/a:literal.py", "start_line": 1, "end_line": 1},
            {"path": "pkg/loader.py", "start_line": 1, "end_line": 1},
        ]
        reported = [
            {"subject": "both files", "blocking": True, "locations": locations},
            {"subject": "first file", "blocking": False, "locations": locations[:1]},
            {"subject": "no location", "blocking": False, "locations": []},
        ]
        hygiene.update(satisfied=False, reason="fixture failure", findings=reported)
        tree.update(execution="not_run", outcome="unsupported", satisfied=False, reason="fixture unavailable")
        report_array(document, "checks").append({
            **hygiene, "id": "unlayered", "outcome": "pass", "satisfied": True, "reason": "", "findings": [],
        })
        snapshot = self._map_document(document)

        states = report_object(snapshot["check_states"])
        self.assertIn(hygiene["id"], report_array(snapshot, "failed_checks"))
        self.assertEqual(states["hygiene"], {"state": "fail", "reason": hygiene["reason"]})
        omissions = {row["check"]: row["reason"] for row in report_rows(snapshot, "not_measured")}
        self.assertIn(tree["id"], [row["check"] for row in report_rows(snapshot, "not_run")])
        self.assertEqual(states["tree"], {"state": "not measured", "reason": omissions["tree"]})
        self.assertEqual(states["unlayered"], {"state": "pass"})

        ledger = {row["name"]: row for row in report_rows(snapshot, "layers")}
        groups = report_rows(snapshot, "check_groups")
        plan_layers = report_rows(snapshot, "plan", "layers")
        self.assertEqual([group["layer"] for group in groups], [row["name"] for row in plan_layers] + [None])
        assigned = []
        for group, layer in zip(groups[:-1], plan_layers, strict=True):
            debt = ledger[layer["name"]]["debt"]
            identifiers = report_array(ledger[layer["name"]], "checks")
            assigned.extend(identifiers)
            self.assertEqual(group, {
                "layer": layer["name"], "status": layer["status"], "debt": debt, "checks": identifiers,
                "clean": debt == 0 and all(report_value(states, str(check), "state") == "pass"
                                           for check in identifiers),
            })
        unlayered = [row["id"] for row in report_rows(snapshot, "checks") if row["id"] not in assigned]
        self.assertIn("unlayered", unlayered)
        self.assertEqual(groups[-1], {
            "layer": None, "checks": unlayered,
            "clean": all(report_value(states, str(check), "state") == "pass" for check in unlayered),
        })
        self.assertEqual(report_value(snapshot, "check_findings", "hygiene"), [
            {"kind": kind, "finding": finding, "locations": finding["locations"]}
            for kind, finding in zip(("blocking", "measurement"), reported[:-1], strict=True)
        ])
        unlocated, = report_rows(snapshot, "unlocated_findings")
        self.assertEqual(unlocated["finding"], reported[-1])

        from quality_gate import map_derived

        legacy_plan: list[map_derived.PlanLayer] = [
            {"name": "shape", "status": "done", "checks": []},
            {"name": "detail", "status": "waiting", "checks": []},
        ]
        legacy = map_derived.derive_map(
            {"checks": [], "failed_checks": [], "not_run": [], "not_measured": []},
            [{"name": "detail", "checks": ["unreported"]}, {"name": "shape", "checks": [], "debt": 0}],
            legacy_plan, {}, map_derived.MapRelationInput(
                [], {"edges": [], "module_graph_edges": []},
                {"status": "not measured", "reason": "no history measurement in result"},
            ),
        )
        self.assertEqual(legacy["check_states"]["unreported"], {
            "state": "not measured", "reason": "no check report in result",
        })
        unavailable = {"status": "not measured", "reason": "no layer debt in result"}
        self.assertEqual(legacy["check_groups"], [
            {"layer": "shape", "status": "done", "checks": [], "debt": 0, "clean": True},
            {"layer": "detail", "status": "waiting", "checks": ["unreported"],
             "debt": unavailable, "clean": unavailable},
        ])

    def test_change_check_state_names_its_judged_commit(self) -> None:
        head = self.git("rev-parse", "HEAD").stdout.strip()
        result = self.run_qg("check", "--json", "--only", "tree", "--diff-base", head)
        self.assertEqual(result.returncode, 0, output(result))
        document = self.parse_json(result)
        reason = "fixture failure"
        report_array(document, "checks").append({
            "id": "fails-first", "adapter": "fails_first", "execution": "completed", "outcome": "fail",
            "satisfied": False, "reason": reason, "findings": [{"subject": "fixture", "blocking": True}],
        })
        self.add_guidance(document)
        snapshot = self._map_document(document)

        states = report_object(snapshot, "check_states")
        self.assertEqual(report_object(states, "fails-first").get("judged_from"), head)
        self.assertNotIn("judged_from", report_object(states, "tree"))
        checks = report_rows(snapshot, "rows")[3]
        row = next(row for row in _walk_rows([checks])
                   if "preview" in row and "fails-first" in report_strings(row, "columns"))
        line = _row_text(row, report_object(snapshot, "row_layouts"))
        self.assertTrue(line.endswith(f" — {reason} · judged from {head}"), line)
        lines = self.outline_lines(self.base / "snapshot.json", "--section", "4", "--depth", "3")
        self.assertIn(line, [entry.strip() for entry in lines])

        del document["diff_base"]
        snapshot = self._map_document(document)
        self.assertNotIn("judged_from", report_object(snapshot, "check_states", "fails-first"))

    def test_map_matches_ranked_rows_to_their_findings(self) -> None:
        result = self.run_qg("check", "--json", "--only", "tree")
        self.assertEqual(result.returncode, 0, output(result))
        document = self.parse_json(result)
        tree = self.check_by_id(document, "tree")
        path = "pkg/loader.py"
        span = {"path": path, "start_line": 1, "end_line": 1}
        other_span = {**span, "path": "pkg/a:literal.py"}
        tree["findings"] = [
            {"subject": "located", "value": 3, "blocking": True, "locations": [span, span, other_span]},
            {"subject": "located", "value": 3, "blocking": False, "locations": [other_span]},
            {"subject": "located", "value": 4, "blocking": False, "locations": [span]},
            {"subject": "unlocated", "value": 3, "blocking": True, "location": path, "locations": []},
        ]
        document["worklist_churn"] = {"files": {path: 2}, "errors": {}}
        document["active_layer"] = next(
            row["name"] for row in report_rows(document, "layers") if "tree" in report_array(row, "checks")
        )
        snapshot = self._map_document(document)
        active = next(row for row in report_rows(snapshot, "plan", "layers") if row["status"] == "active")
        matched, unmatched = report_rows(active, "worklist")
        self.assertEqual([matched["subject"], unmatched["subject"]], ["located", "unlocated"])
        self.assertEqual(matched["location"], path)
        matches = matched["findings"]
        expected = [item for item in report_rows(snapshot, "check_findings", report_text(matched, "check"))
                    if report_value(item, "finding", "subject") == matched["subject"]
                    and report_value(item, "finding", "value") == matched["value"]
                    and matched["location"] in [span["path"] for span in report_rows(item, "locations")]]
        self.assertEqual(len(expected), 1)
        self.assertEqual(matches, expected)
        self.assertEqual(unmatched["findings"], [])

    def test_map_matches_top_items_to_their_findings(self) -> None:
        document = self.parse_json(self.run_qg("check", "--json", "--only", "tree"))
        path = "pkg/loader.py"
        document["worklist_churn"] = {"files": {path: 2}, "errors": {}}
        span = {"path": path, "start_line": 1, "end_line": 1}
        self.check_by_id(document, "tree")["findings"] = [
            {"subject": "located", "value": 4, "blocking": True, "locations": [span, span]},
            {"subject": "unlocated", "value": 3, "blocking": True, "location": path, "locations": []},
        ]
        snapshot = self._map_document(document)

        entry = next(check for layer in report_rows(snapshot, "plan", "layers")
                     for check in report_rows(layer, "checks") if check["check"] == "tree")
        matched, unmatched = report_rows(entry, "top_items")
        self.assertEqual([matched["subject"], unmatched["subject"]], ["located", "unlocated"])
        expected, = report_rows(snapshot, "check_findings", "tree")
        self.assertEqual(matched["findings"], [expected])
        self.assertEqual(unmatched["findings"], [])

    def test_plan_keeps_layer_order_failures_and_ranked_debt(self) -> None:
        self.store_crap_baseline()
        source = "def choose(flag):\n    if flag:\n        return 1\n    return 0\n"
        self.add_file("pkg/a:literal.py", source)
        self.add_file("pkg/loader.py", source.replace("choose", "load"))
        self.add_file("quality-gate-crap.toml", baseline_text([
            {"subject": "pkg/a:literal.py:choose", "bound": 8, "reason": "existing coverage debt"},
            {"subject": "pkg/loader.py:load", "bound": 8, "reason": "existing coverage debt"},
        ], check="crap", metric_version="python-lines/1"))
        self.commit_all()
        self.add_file("pkg/a:literal.py", source.replace("return 1", "return 3"))
        self.commit_all()
        document, snapshot = self.snapshot("--full")
        worklist = self.parse_json(self.run_qg("worklist", "--json", env=self.default_tool_env()))
        layers = report_rows(snapshot, "plan", "layers")
        self.assertEqual([layer["name"] for layer in layers],
                         [layer["name"] for layer in report_rows(document, "layers")])
        self.assertEqual([layer["status"] for layer in layers], ["done"] * 4 + ["active"])
        self.assertEqual([row["churn"] for row in report_rows(worklist, "rows")], [3, 2])
        for row in report_rows(layers[-1], "worklist"):
            row.pop("findings", None)
        self.assertEqual(layers[-1]["worklist"], worklist["rows"])

        plan, shape = self.shape_plan(document)
        layers = report_rows(plan, "layers")
        self.assertEqual([layer["status"] for layer in layers], ["done", "active"] + ["waiting"] * 3)
        missing, blocked = report_rows(layers[-2], "checks")
        self.assertEqual(missing["reasons"], [
            {"kind": "not measured", "count": 0, "reason": shape["reason"]},
        ])
        self.assertEqual(blocked["reasons"], [
            {"kind": "blocking", "count": 1, "reason": "blocking findings"},
        ])
        top, = report_rows(blocked, "top_items")
        self.assertEqual(top["churn_x_value"], 9)
        unlayered, = report_rows(plan, "unlayered_checks")
        self.assertEqual(unlayered["check"], "fails-first")
        baseline, = report_rows(layers[-1], "checks")
        self.assertEqual(baseline["count"], 2)
        reason, = report_rows(baseline, "reasons")
        self.assertEqual(reason["kind"], "baseline")
        top_items = [{key: value for key, value in row.items() if key != "findings"}
                     for row in report_rows(baseline, "top_items")]
        self.assertEqual(top_items, worklist["rows"])

    def test_plan_marks_waiting_layers_and_unlayered_checks(self) -> None:
        run_document, _saved = self.snapshot("--full")
        run_document["worklist_churn"] = {"files": {"pkg/a:literal.py": 3}, "errors": {}}
        plan, shape = self.shape_plan(run_document)
        layers = report_rows(plan, "layers")
        self.assertEqual([layer["status"] for layer in layers], ["done", "active"] + ["waiting"] * 3)
        checks = report_rows(layers[-2], "checks")
        self.assertEqual(
            {row["check"]: row["reasons"] for row in checks},
            {
                "shape": [{"kind": "not measured", "count": 0, "reason": shape["reason"]}],
                "shape-limits": [{"kind": "blocking", "count": 1, "reason": "blocking findings"}],
            },
        )
        top, = report_rows(checks[1], "top_items")
        self.assertEqual(top["subject"], "shape debt")
        self.assertEqual(top["churn_x_value"], 9)
        unlayered, = report_rows(plan, "unlayered_checks")
        self.assertEqual(unlayered["check"], "fails-first")

    def test_plan_orders_top_items_by_exact_product(self) -> None:
        document = self.parse_json(self.run_qg("check", "--json", "--only", "tree"))
        target = "pkg/loader.py"
        document["worklist_churn"] = {"files": {target: 2}, "errors": {}}
        span = {"path": target, "start_line": 1, "end_line": 1}
        self.check_by_id(document, "tree")["findings"] = [
            {"subject": "lower", "value": 2.01, "blocking": True, "locations": [span]},
            {"subject": "higher", "value": 2.02, "blocking": True, "locations": [span]},
        ]
        snapshot = self._map_document(document)
        entry = next(
            check for layer in report_rows(snapshot, "plan", "layers")
            for check in report_rows(layer, "checks") if check["check"] == "tree"
        )
        items = report_rows(entry, "top_items")
        self.assertEqual([row["subject"] for row in items], ["higher", "lower"])
        self.assertEqual([row["churn_x_value"] for row in items], [2 * 2.02, 2 * 2.01])
        self.assertGreater(f"{items[0]['churn_x_value']:.6f}", f"{items[1]['churn_x_value']:.6f}")
        self.assertEqual(f"{items[0]['churn_x_value']:.1f}", f"{items[1]['churn_x_value']:.1f}")

    def test_plan_ranks_located_findings_by_churn_times_current_value(self) -> None:
        run = self.parse_json(self.run_qg("check", "--json", "--only", "tree"))
        first, second = "pkg/a:literal.py", "pkg/loader.py"
        run["worklist_churn"] = {"files": {first: 3, second: 2}, "errors": {}}
        evidence = self.check_by_id(run, "tree")
        evidence["findings"] = [
            {"subject": path, "value": value, "blocking": True, "locations": located_span(path)}
            for path, value in ((second, 4.0), (first, 3.0))
        ]
        entries = (entry for layer in report_rows(self._map_document(run), "plan", "layers")
                   for entry in report_rows(layer, "checks"))
        tree = next(entry for entry in entries if entry["check"] == "tree")
        rows = report_rows(tree, "top_items")
        self.assertEqual(
            [(row["check"], row["subject"], row["churn"], row["value"], row["churn_x_value"])
             for row in rows],
            [("tree", first, 3, 3.0, 9.0), ("tree", second, 2, 4.0, 8.0)],
        )
        for row in rows:
            self.assertTrue(report_text(row, "location").startswith(report_text(row, "subject")))

    def test_saved_result_rejects_an_unknown_decision(self) -> None:
        source = self.base / "result.json"
        source.write_text('{"decision": "unknown"}', encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "invalid decision"):
            gate_result.project_repository_map(
                source.read_text(encoding="utf-8"), checks.DECISION_MESSAGES, adapters={},
            )

    def test_run_and_snapshot_carry_policy_classes(self) -> None:
        document, snapshot = self.snapshot("--only", "tree")
        classes = {
            "python": {"code": True, "checks": ["tests", "crap", "tree"], "description": "Python source"},
            "test": {"code": True, "checks": ["tests", "tree"], "description": "Python tests"},
            "config": {"code": False, "checks": [], "description": "Configuration"},
            "doc": {"code": False, "checks": [], "description": "Documentation"},
        }
        with self.subTest(output="run document"):
            self.assertEqual(document.get("classes"), classes)
        with self.subTest(output="repository map"):
            self.assertEqual(snapshot.get("classes"), {"status": "measured", "items": classes})

    def test_crap_distinguishes_unchecked_classes_from_unmeasured_files(self) -> None:
        self.add_file("pkg/empty.py", "")
        self.commit_all()

        _, snapshot = self.snapshot("--full")
        files = {
            report_text(file, "path"): file
            for module in report_rows(snapshot, "modules") for file in report_rows(module, "files")
        }
        self.assertEqual(report_value(files["tests/test_sample.py"], "crap", "crap"), {
            "status": "not applicable", "reason": "class test does not take check crap",
        })
        self.assertEqual(report_value(files["pkg/empty.py"], "crap", "crap"), {
            "status": "not measured", "reason": "no function measurement in result for this node",
        })

    def test_saved_map_matches_the_run_it_came_from(self) -> None:
        path = self.base / "full-map.json"
        _completed, run_document = self.run_json("--full", "--map", str(path), env=self.default_tool_env())
        saved_map = report_object(json.loads(path.read_text(encoding="utf-8")))
        self.assertEqual(saved_map["schema"], "repo-map/3")
        self.assertEqual(saved_map["scope"], "full")
        for field in ("revision", "policy_sha256", "decision"):
            with self.subTest(field=field):
                self.assertEqual(saved_map[field], run_document[field])
        self.assertEqual(saved_map["failed_checks"], ["crap"])
        self.assertEqual(
            [layer["name"] for layer in report_rows(saved_map, "plan", "layers")],
            [layer["name"] for layer in report_rows(run_document, "layers")],
        )
        first_module = report_rows(saved_map, "modules")[0]
        measured_file = next(
            file for file in report_rows(first_module, "files") if file["path"] == "pkg/a:literal.py"
        )
        measured_function = next(
            fn for fn in report_rows(measured_file, "functions")
            if fn["subject"] == "pkg/a:literal.py:choose"
        )
        score = report_object(measured_function, "crap", "crap")
        self.assertEqual(report_value(score, "measurement", "cc"), 1)
        self.assertEqual(report_value(score, "measurement", "coverage"), 0)
        self.assertEqual(score["value"], 2)
        self.assertEqual(report_value(measured_file, "clone_groups", "status"), "not measured")
        finding_rows = report_rows(measured_function, "findings", "crap", "items")
        self.assertEqual(report_value(finding_rows[0], "location", "path"), "pkg/a:literal.py")
        self.assertEqual(saved_map["active_layer"], run_document["active_layer"])
        tree_check = self.check_by_id(run_document, "tree")
        self.assertEqual(report_value(tree_check, "measurement", "edges"), [])
        self.assertEqual(saved_map["module_graph_edges"], [])
        self.assertEqual(saved_map["unresolved_edges"], [
            {"check": "tree", "edge": report_array(tree_check, "measurement", "unresolved")[0]},
        ])
        self.assertEqual(
            report_value(measured_file, "findings", "tree"), {"status": "measured", "items": []},
        )
        package_module = next(
            row for row in report_rows(saved_map, "modules") if row["name"] == "pkg"
        )
        self.assertEqual(package_module["ownership"], {"status": "derived", "rule": "top-level folder"})
        self.assertEqual(
            package_module["public_definitions"],
            {"status": "measured", "names": ["choose"], "count": 1},
        )

    def test_full_run_preserves_measured_function_and_scope(self) -> None:
        self.store_crap_baseline()
        document, snapshot = self.snapshot("--full")
        self.assertEqual(snapshot["schema"], "repo-map/3")
        self.assertEqual(snapshot["scope"], "full")
        self.assertEqual(snapshot["revision"], document["revision"])
        self.assertEqual(snapshot["policy_sha256"], document["policy_sha256"])
        self.assertEqual(snapshot["decision"], document["decision"])
        self.assertEqual(snapshot["failed_checks"], [])
        files = report_rows(report_rows(snapshot, "modules")[0], "files")
        source = next(file for file in files if file["path"] == "pkg/a:literal.py")
        function = next(
            fn for fn in report_rows(source, "functions") if fn["subject"] == "pkg/a:literal.py:choose"
        )
        score = report_object(function, "crap", "crap")
        self.assertEqual(report_value(score, "measurement", "cc"), 1)
        self.assertEqual(report_value(score, "measurement", "coverage"), 0)
        self.assertEqual(score["value"], 2)
        baseline = report_rows(source, "baseline_entries", "items")[0]
        self.assertEqual(report_value(baseline, "finding", "baseline_reason"), "<baseline>&\nreason")
        self.assertEqual(report_value(source, "clone_groups", "status"), "not measured")
        self.assertEqual(
            report_value(report_rows(function, "findings", "crap", "items")[0], "location", "path"),
            "pkg/a:literal.py",
        )
        self.assertEqual(snapshot["active_layer"], "detail")
        tree = self.check_by_id(document, "tree")
        self.assertEqual(report_value(tree, "measurement", "edges"), [])
        self.assertEqual(snapshot["module_graph_edges"], [])
        self.assertEqual(snapshot["unresolved_edges"], [
            {"check": "tree", "edge": report_array(tree, "measurement", "unresolved")[0]},
        ])
        self.assertEqual(report_value(source, "findings", "tree"), {"status": "measured", "items": []})
        module = next(row for row in report_rows(snapshot, "modules") if row["name"] == "pkg")
        self.assertEqual(module["ownership"], {"status": "derived", "rule": "top-level folder"})
        self.assertEqual(module["public_definitions"],
                         {"status": "measured", "names": ["choose"], "count": 1})

    def test_modules_group_owned_files(self) -> None:
        self.write_config(GRAPH_MAP_CONFIG + "\n" + MODULE_MAP)
        self.add_file("pkg/loader.py", "def load(flag):\n    if flag:\n        return 1\n    return 0\n")
        self.commit_all()

        _, snapshot = self.snapshot("--full")
        modules = report_rows(snapshot, "modules")
        self.assertEqual({
            node["name"]: [file["path"] for file in report_rows(node, "files")] for node in modules
        }, {
            "application": ["pkg/a:literal.py"],
            "library": ["pkg/loader.py", "tests/test_sample.py"],
            "unassigned": [".gitignore", "README.md", "quality-gate-crap.toml", "quality-gate.toml"],
        })
        self.assertEqual({node["name"]: node["ownership"] for node in modules},
                         dict.fromkeys(("application", "library", "unassigned"), {"status": "measured"}))

    def test_targeted_run_keeps_scope_and_lists_omissions(self) -> None:
        head = self.git("rev-parse", "HEAD").stdout.strip()
        document, snapshot = self.snapshot("--only", "tests", "--base", "main", "--diff-base", head)
        self.assertEqual(snapshot["scope"], "targeted")
        self.assertEqual(snapshot["result_scope"], document["scope"])
        self.assertEqual(snapshot["diff_base"], document["diff_base"])
        self.assertIn({"check": "crap", "reason": "not selected"}, report_rows(snapshot, "not_run"))
        self.assertIn({"check": "tree", "reason": "not selected"}, report_rows(snapshot, "not_run"))
        self.assertEqual(snapshot["module_graph_edges"], {
            "status": "not measured", "reason": "no graph checks in the saved result",
        })

    def test_module_node_reports_interface_width(self) -> None:
        self.write_config(GRAPH_MAP_CONFIG + MODULE_GRAPH_CHECK + """
[modules.application]
files = ["pkg/*.py", "tests/*.py"]
entry_points = ["pkg/loader.py"]
allowed_dependencies = []
""")
        self.commit_all()

        document, snapshot = self.snapshot("--only", "module-graph")
        module = next(row for row in report_rows(snapshot, "modules") if row["name"] == "application")
        self.assertEqual(module.get("interface"), {"status": "measured", "entry_files": 1, "files": 3})
        check = self.check_by_id(document, "module-graph")
        self.assertEqual(report_value(check, "measurement", "module_interfaces", "application"),
                         {"entry_files": 1, "files": 3})

        _, targeted = self.snapshot("--only", "tests")
        self.assertTrue(report_rows(targeted, "modules"))
        for node in report_rows(targeted, "modules"):
            self.assertEqual(node["interface"], {"status": "not measured", "reason": "not selected"})

        measurement = report_object(check, "measurement")
        widths = measurement.pop("module_interfaces")
        legacy = self._map_document(document)
        module = next(row for row in report_rows(legacy, "modules") if row["name"] == "application")
        self.assertEqual(module["interface"], {
            "status": "not measured", "reason": "no interface width in the saved result",
        })

        measurement["module_interfaces"] = widths
        check.update(execution="not_run", reason="inventory failed")
        skipped = self._map_document(document)
        module = next(row for row in report_rows(skipped, "modules") if row["name"] == "application")
        self.assertEqual(module["interface"], {"status": "not measured", "reason": "inventory failed"})

        destination = self.base / "invalid-map.json"
        del module["interface"]
        with self.assertRaisesRegex(ValueError, "module interface"):
            gate_result.write_repository_map(str(destination), skipped)
        module["interface"] = {"status": "measured", "entry_files": 4, "files": 3}
        with self.assertRaisesRegex(ValueError, "module interface counts"):
            gate_result.write_repository_map(str(destination), skipped)

    def test_survey_module_interface_is_not_measured(self) -> None:
        self.write_config(GRAPH_MAP_CONFIG + MODULE_GRAPH_CHECK)
        self.commit_all()
        _, check_map = self.snapshot("--only", "module-graph")

        path = self.base / "survey.json"
        result = self.run_qg("survey", "--map", str(path), env=self.default_tool_env())
        self.assertEqual(result.returncode, 0, output(result))
        survey_map = report_object(json.loads(path.read_text(encoding="utf-8")))
        for snapshot in (survey_map, check_map):
            module = next(row for row in report_rows(snapshot, "modules") if row["name"] == "pkg")
            self.assertEqual(module.get("interface"), {
                "status": "not measured", "reason": "no declared entry points",
            })

    def assert_map_relations(self, snapshot: dict[str, object]) -> None:
        """Check dependencies and coupling against the fixture's projected edges."""
        modules = {row["name"]: row for row in report_rows(snapshot, "modules")}
        files = {row["path"]: row for module in modules.values() for row in report_rows(module, "files")}
        source, target = "tests/test_sample.py", "pkg/loader.py"
        edges = report_rows(snapshot, "module_graph_edges")
        imports = [
            {"path": edge["to"], "count": edge["count"]}
            for edge in edges if edge["from"] == source and edge["to"] in files
        ]
        imports.sort(key=lambda row: (-report_field(row, int, "count"), report_text(row, "path")))
        self.assertTrue(imports)
        count = sum(report_field(row, int, "count") for row in imports)
        self.assertEqual(modules["tests"].get("uses"), {
            "status": "measured", "modules": [{"module": "pkg", "count": count}],
        })
        self.assertEqual(modules["pkg"].get("used_by"), {
            "status": "measured", "modules": [{"module": "tests", "count": count}],
        })
        self.assertEqual(files[source].get("imports"), {"status": "measured", "files": imports})
        self.assertEqual(files[target].get("imported_by"), {
            "status": "measured", "files": [
                {"path": source, "count": edge["count"]}
                for edge in edges if (edge["from"], edge["to"]) == (source, target)
            ],
        })
        pairs = [edge for edge in report_rows(snapshot, "edges") if edge["source"] == "history"]
        pairs.sort(key=lambda row: (-report_field(row, int, "degree"),
                                    -report_field(row, int, "shared_revisions")))
        self.assertEqual(snapshot.get("coupling"), {"status": "measured", "pairs": pairs})
        changes = []
        for pair in pairs:
            left, right = report_text(pair, "left"), report_text(pair, "right")
            if source in (left, right) and left in files and right in files:
                changes.append({"path": right if left == source else left, "degree": pair["degree"],
                                "shared_revisions": pair["shared_revisions"]})
        self.assertEqual(files[source].get("changes_with"), {"status": "measured", "files": changes})

    def test_map_carries_module_rows_relations_and_coupling(self) -> None:
        source, target = "tests/test_sample.py", "pkg/loader.py"
        self.add_file(source, "import pkg.loader\n")
        self.commit_all()
        document, _ = self.snapshot("--only", "tree")
        graph = report_object(self.check_by_id(document, "tree"), "measurement")
        edge = {"source": source, "target": target, "line": 1, "kind": "import"}
        graph["edges"] = [
            edge, {**edge, "line": 2}, {**edge, "target": "pkg/a:literal.py"},
            {**edge, "target": "absent.py"}, {**edge, "source": target, "target": "pkg/a:literal.py"},
        ]
        document["history"] = {"status": "measured", "files": {}, "functions": [], "coupling": [
            {"left": source, "right": path, "degree": degree, "shared_revisions": shared}
            for path, degree, shared in (
                (target, 50, 5), ("absent.py", 100, 1), ("pkg/a:literal.py", 50, 7),
            )
        ]}

        snapshot = self._map_document(document)
        rows = [{"row": 1, "components": [["tests"]]}, {"row": 0, "components": [["pkg"]]}]
        self.assertEqual(snapshot.get("module_rows"), {
            "status": "measured", "rows": rows, "isolated": ["unassigned"],
        })
        self.assert_map_relations(snapshot)

        report_array(graph, "edges").append({**edge, "source": target, "target": source})
        cycle = self._map_document(document)
        self.assertEqual(cycle.get("module_rows"), {
            "status": "measured", "rows": [{"row": 0, "components": [["pkg", "tests"]]}],
            "isolated": ["unassigned"],
        })

        path = self.base / "survey.json"
        result = self.run_qg_process("survey", "--map", str(path), env=self.default_tool_env())
        self.assertEqual(result.returncode, 0, output(result))
        survey = report_object(json.loads(path.read_text(encoding="utf-8")))
        self.assertEqual(survey.get("module_rows"), {
            "status": "measured", "rows": rows, "isolated": ["root"],
        })
        self.assert_map_relations(survey)

    def test_map_derived_values_are_not_measured_without_inputs(self) -> None:
        document, _ = self.snapshot("--only", "tests")
        history = {"status": "not measured", "reason": "fixture history unavailable"}
        document["history"] = history
        snapshot = self._map_document(document)
        missing_graph = report_object(snapshot, "module_graph_edges")
        self.assertEqual(missing_graph["status"], "not measured")
        self.assertEqual(snapshot.get("module_rows"), missing_graph)
        self.assertEqual(snapshot.get("coupling"), history)
        for module in report_rows(snapshot, "modules"):
            self.assertEqual(module.get("uses"), missing_graph)
            self.assertEqual(module.get("used_by"), missing_graph)
            for file in report_rows(module, "files"):
                self.assertEqual(file.get("imports"), missing_graph)
                self.assertEqual(file.get("imported_by"), missing_graph)
                self.assertEqual(file.get("changes_with"), report_object(file, "churn"))
                self.assertEqual(file.get("changes_with"), history)

    def test_map_rolls_up_node_metrics_and_folders(self) -> None:
        self.write_config(GRAPH_MAP_CONFIG + "\n" + MODULE_MAP)
        self.add_file("pkg/a:literal.py", "def choose():\n    return 1\n\n"
                      "def decide(flag):\n    return 2 if flag else 3\n")
        self.commit_all()
        document, _ = self.snapshot("--full")
        first_path, second_path = "deep/chain/first.txt", "deep/chain/second.txt"
        graph = self.check_by_id(document, "module-graph")
        owners = report_object(graph, "measurement", "owners")
        inventory = report_array(self.check_by_id(document, "inventory"), "measurement", "inventory")
        for path in (first_path, second_path):
            owners[path] = "application"
            inventory.append({"path": path, "class": "doc", "kind": "text", "lines": 3})
        owners["pkg/loader.py"] = "application"
        locations = [{"path": path, "start_line": 1, "end_line": 1}
                     for path in (first_path, second_path, "tests/test_sample.py")]
        finding = {"subject": "shared finding", "blocking": True, "locations": locations}
        report_array(graph, "findings").append(finding)

        snapshot = self._map_document(document)
        application, library, _ = report_rows(snapshot, "modules")
        files = report_rows(application, "files")
        file = next(row for row in files if row["path"] == "pkg/a:literal.py")
        functions = report_rows(file, "functions")
        function = next(row for row in functions if report_text(row, "subject").endswith(":choose"))
        with self.subTest(node="function"):
            self.assertEqual(function.get("name"), report_text(function, "subject").removeprefix(
                report_text(file, "path") + ":",
            ))
            length = report_field(function, int, "end_line") - report_field(function, int, "start_line") + 1
            self.assertEqual(report_value(function, "metrics", "lines"),
                             {"status": "measured", "value": length})
            self.assertEqual(report_value(function, "metrics", "crap", "value"),
                             report_value(function, "crap", "crap", "value"))
        with self.subTest(node="file"):
            self.assertIsNotNone(file.get("metrics"), "file metrics are missing")
            scores = [report_object(row, "crap", "crap") for row in functions]
            for metric, expected in (
                ("crap", max(report_field(row, float, "value") for row in scores)),
                ("complexity", sum(report_field(row, int, "measurement", "cc") for row in scores)),
                ("coverage", min(report_field(row, float, "measurement", "coverage") for row in scores)),
            ):
                self.assertEqual(report_value(file, "metrics", metric),
                                 {"status": "measured", "value": expected})
        with self.subTest(node="module"):
            self.assertIsNotNone(application.get("metrics"), "module metrics are missing")
            counts = report_object(application, "finding_counts")
            count = report_field(counts, int, "blocking") + report_field(counts, int, "baselined")
            self.assertEqual(report_value(application, "metrics", "findings", "value"), count)
            self.assertEqual(report_value(application, "metrics", "lines", "value"),
                             report_value(application, "size", "lines"))
            self.assertEqual(report_value(library, "metrics", "crap", "status"), "not applicable")
            for module, spans in ((application, locations[:2]), (library, locations[2:])):
                rows = report_rows(module, "findings", "module-graph", "items")
                shared = [row for row in rows if row["finding"] == finding]
                self.assertEqual(shared, [{"kind": "blocking", "finding": finding,
                                          "locations": spans, "location": spans[0]}])
        with self.subTest(node="folder"):
            self.assertIsNotNone(application.get("tree"), "module tree is missing")
            folder = report_rows(application, "tree")[0]
            self.assertEqual((folder["kind"], folder["path"], folder["name"]),
                             ("folder", "deep/chain/", "deep/chain/"))
            self.assertEqual(report_rows(folder, "children"), [
                {"kind": "file", "path": path, "name": path.rsplit("/", 1)[-1]}
                for path in (first_path, second_path)
            ])
            self.assertEqual(report_value(folder, "finding_counts", "blocking"), 1)
            self.assertEqual(report_value(folder, "metrics", "lines", "value"),
                             sum(report_field(row, int, "lines") for row in files
                                 if row["path"] in (first_path, second_path)))

    def test_module_size_and_fan_in_use_inventory_and_graph_edges(self) -> None:
        self.write_config(GRAPH_MAP_CONFIG + "\n" + MODULE_MAP)
        self.commit_all()
        document, _ = self.snapshot("--only", "module-graph")
        inventory = report_array(self.check_by_id(document, "inventory"), "measurement", "inventory")
        inventory.append({"path": "pkg/data.bin", "class": None, "kind": "binary", "lines": None})
        contracts = report_object(self.check_by_id(document, "module-graph"), "measurement")
        owners = report_object(contracts, "owners")
        del owners["tests/test_sample.py"]
        owners["pkg/data.bin"] = "application"
        edge = {"source": "pkg/a:literal.py", "target": "pkg/loader.py", "line": 1, "kind": "import"}
        contracts["edges"] = [edge, {**edge, "line": 2}, {**edge, "target": "pkg/a:literal.py"}]
        document["history"] = {"status": "measured", "files": {}, "functions": [], "coupling": [
            {"left": "pkg/loader.py", "right": "pkg/a:literal.py", "shared_revisions": 1, "degree": 100},
        ]}

        snapshot = self._map_document(document)
        application, library, unassigned = report_rows(snapshot, "modules")
        with self.subTest(overlay="size"):
            self.assertEqual(application.get("size"), {
                "status": "measured", "files": 2, "text_files": 1, "lines": 2,
            })
            self.assertEqual(library.get("size"), {
                "status": "measured", "files": 1, "text_files": 1, "lines": 1,
            })
            self.assertEqual(report_value(unassigned, "size", "files"), 5)
        with self.subTest(overlay="fan_in"):
            self.assertEqual(application.get("fan_in"), {"status": "measured", "modules": []})
            self.assertEqual(library.get("fan_in"), {"status": "measured", "modules": ["application"]})
            self.assertEqual(unassigned.get("fan_in"), {"status": "measured", "modules": []})

    def test_module_fan_in_reuses_the_missing_graph_reason(self) -> None:
        _, snapshot = self.snapshot("--only", "tests")
        modules = report_rows(snapshot, "modules")
        module = next(row for row in modules if row["name"] == "pkg")
        self.assertEqual(module.get("fan_in"), {
            "status": "not measured", "reason": "no graph checks in the saved result",
        })
        self.assertEqual(module["fan_in"], snapshot["module_graph_edges"])
        self.assertEqual(report_value(module, "size", "files"), 2)
        destination = self.base / "invalid-map.json"
        for field, malformed, invalid_key in (
            ("ownership", {"status": "derived", "rule": "directory"}, "module ownership"),
            ("ownership", {"status": "derived", "rule": "top-level folder", "extra": True},
             "module ownership"),
            ("size", {"status": "measured", "files": True, "text_files": 0, "lines": 0}, "files"),
            ("fan_in", {"status": "not measured", "reason": 1}, "reason"),
        ):
            with self.subTest(field=field):
                original = module.pop(field)
                with self.assertRaisesRegex(ValueError, f"module {field}"):
                    gate_result.write_repository_map(str(destination), snapshot)
                module[field] = malformed
                with self.assertRaisesRegex(ValueError, f"invalid or missing {invalid_key}"):
                    gate_result.write_repository_map(str(destination), snapshot)
                module[field] = original

    def test_module_public_definitions_use_the_file_languages(self) -> None:
        self.write_config(GRAPH_MAP_CONFIG + "\n" + MODULE_MAP)
        self.commit_all()
        document, _ = self.snapshot("--only", "module-graph")
        owners = report_object(self.check_by_id(document, "module-graph"), "measurement", "owners")
        fixtures = (
            ("application", "pkg/a:literal.py", "python-score",
             (("run", True), ("_helper", False), ("Api.call", True), ("_Hidden.call", False)),
             {"status": "measured", "names": ["Api.call", "run"], "count": 2}),
            ("library", "pkg/my-mod.el", "lisp-score", (("my-mod-open", True), ("my-mod--parse", False)),
             {"status": "measured", "names": ["my-mod-open"], "count": 1}),
            ("scripts", "bin/run.sh", "bash-score", (("run", None),),
             {"status": "not measured", "reason": "no public-name rule for bash-score, legacy-scores"}),
        )
        checks = report_array(document, "checks")
        for module, path, check_id, subjects, _ in fixtures:
            owners[path] = module
            checks.append({
                "id": check_id, "adapter": "crap", "execution": "completed", "outcome": "pass",
                "satisfied": True, "reason": None, "findings": [],
                "measurement": {"function_measurements": [
                    {"path": path, "subject": f"{path}:{subject}", "start_line": line,
                     "end_line": line, "value": 1, "measurement": {"cc": 1, "coverage": 1},
                     **({"public": public} if public is not None else {})}
                    for line, (subject, public) in enumerate(subjects, start=1)
                ]},
            })
        checks.append({**report_object(checks[-1]), "id": "legacy-scores", "adapter": "crap"})
        self.add_guidance(document)

        snapshot = self._map_document(document)
        modules = {row["name"]: row for row in report_rows(snapshot, "modules")}
        for module, _, check_id, _, expected in fixtures:
            with self.subTest(check=check_id):
                self.assertEqual(modules[module].get("public_definitions"), expected)
        self.assertEqual(modules["unassigned"].get("public_definitions"),
                         {"status": "measured", "names": [], "count": 0})
        modules["unassigned"].pop("public_definitions")
        with self.assertRaisesRegex(ValueError, "module public_definitions"):
            gate_result.write_repository_map(str(self.base / "invalid-map.json"), snapshot)

    def application_snapshot(self, *checks: dict[str, object]) -> dict[str, object]:
        """Map the application module from the given function checks."""
        self.write_config(GRAPH_MAP_CONFIG + "\n" + MODULE_MAP)
        self.commit_all()
        document, _ = self.snapshot("--only", "module-graph")
        owners = report_object(self.check_by_id(document, "module-graph"), "measurement", "owners")
        owners["pkg/a:literal.py"] = "application"
        report_array(document, "checks").extend(checks)
        self.add_guidance(document)
        return self._map_document(document)

    def test_module_public_definitions_name_each_public_function(self) -> None:
        snapshot = self.application_snapshot(
            function_check("python-crap", [("a", True), ("b", True), ("c", False)]),
        )
        module, = (row for row in report_rows(snapshot, "modules") if row["name"] == "application")
        self.assertEqual(module["public_definitions"],
                         {"status": "measured", "names": ["a", "b"], "count": 2})

    def test_design_lists_public_names_and_board_api_share(self) -> None:
        snapshot = self.application_snapshot(
            function_check("python-crap", [("a", True), ("b", True), ("c", False)]),
        )
        path = self.base / "snapshot.json"
        application = next(row for row in report_rows(snapshot, "modules") if row["name"] == "application")
        board = self.outline_lines(path, "--section", "2")
        self.assertTrue(any(line.startswith("  application  ") and "API 2/3" in line for line in board))
        self.assertIn("  application  2 public names  a, b", self.outline_lines(path, "--section", "3"))
        application["public_definitions"] = {
            "status": "not measured", "reason": "no public-name rule for crap",
        }
        gate_result.write_repository_map(str(path), snapshot)
        self.assertIn("  application  not measured: no public-name rule for crap",
                      self.outline_lines(path, "--section", "3"))

    def test_function_measured_by_two_checks_is_named_once(self) -> None:
        snapshot = self.application_snapshot(
            function_check("python-crap", [("run", True)]),
            function_check("python-crap-again", [("run", True)]),
        )
        module, = (row for row in report_rows(snapshot, "modules") if row["name"] == "application")
        self.assertEqual(module["public_definitions"],
                         {"status": "measured", "names": ["run"], "count": 1})

    def test_module_public_definitions_refuse_names_that_disagree_with_count(self) -> None:
        snapshot = self.application_snapshot(
            function_check("python-crap", [("run", True)]),
        )
        module, = (row for row in report_rows(snapshot, "modules") if row["name"] == "application")
        destination = self.base / "invalid-map.json"
        for malformed, invalid in (
            ({"status": "measured", "names": ["run"], "count": 2}, "module public_definitions count"),
            ({"status": "measured", "names": ["run", "run"], "count": 2}, "module public_definitions names"),
            ({"status": "measured", "names": ["run", "a"], "count": 2}, "module public_definitions names"),
            ({"status": "measured", "count": 1}, "module public_definitions fields"),
        ):
            with self.subTest(malformed=malformed):
                module["public_definitions"] = malformed
                with self.assertRaisesRegex(ValueError, invalid):
                    gate_result.write_repository_map(str(destination), snapshot)

    def test_inventory_only_files_record_their_kind_in_the_result_and_map(self) -> None:
        self.write_config(MAP_CONFIG + '''
[classes.fixture]
code = false
description = "Test data"

[[rule]]
pattern = "tests/data/*"
class = "fixture"
reason = "Test data"
''')
        self.add_file("README.md", "# Fixture\nUnterminated last line")
        self.add_file("settings.toml", "[fixture]\nenabled = true\n")
        self.add_file("tests/data/example.txt", "first\nsecond\nthird\n")
        self.add_file("tests/data/binary.dat", b"first\n\x00second\n")
        (self.repo / "tests/data/link.txt").symlink_to("example.txt")
        head = self.git("rev-parse", "HEAD").stdout.strip()
        self.git("add", "-A")
        self.git("update-index", "--add", "--cacheinfo", f"160000,{head},tests/data/submodule")
        self.git("commit", "-qm", "inventory fixture")

        document, snapshot = self.snapshot("--only", "tree")
        inventory = report_rows(self.check_by_id(document, "inventory"), "measurement", "inventory")
        self.assertEqual(snapshot["inventory"], inventory)
        self.assertCountEqual([row["path"] for row in inventory], self.git("ls-files").stdout.splitlines())
        nodes = {row["path"]: row for module in report_rows(snapshot, "modules")
                 for row in report_rows(module, "files")}
        by_path = {row["path"]: row for row in inventory}
        for path, fields in (
            ("README.md", {"class": "doc", "lines": 1, "kind": "text"}),
            ("settings.toml", {"class": "config", "lines": 2, "kind": "text"}),
            ("tests/data/example.txt", {"class": "fixture", "lines": 3, "kind": "text"}),
            ("tests/data/binary.dat", {"class": "fixture", "lines": None, "kind": "binary"}),
            ("tests/data/link.txt", {"class": "fixture", "lines": None, "kind": "not_regular"}),
            ("tests/data/submodule", {"class": "fixture", "lines": None, "kind": "gitlink"}),
        ):
            with self.subTest(path=path):
                self.assertEqual(by_path[path], {"path": path, **fields})
                self.assertEqual({key: nodes[path][key] for key in fields}, fields)

    def test_saved_result_rejects_invalid_inventory_kind_and_lines(self) -> None:
        checked = self.run_qg("check", "--only", "tree", "--json")
        self.assertEqual(checked.returncode, 0, output(checked))
        document = self.parse_json(checked)
        measurement = report_object(self.check_by_id(document, "inventory"), "measurement")
        path = "quality-gate.toml"
        for fields, field in (
            ({"kind": "text", "lines": None}, "lines"),
            ({"kind": "binary", "lines": 1}, "lines"),
            ({"kind": "text", "lines": True}, "lines"),
            ({"kind": "text", "lines": -1}, "lines"),
            ({"kind": "text"}, "lines"),
            ({"kind": "unknown", "lines": None}, "kind"),
            ({"kind": [], "lines": None}, "kind"),
            ({"lines": 1}, "kind"),
        ):
            with self.subTest(fields=fields):
                measurement["inventory"] = [{"path": path, "class": "config", **fields}]
                error = self.projection_error(document)
                self.assertIn(path, error)
                self.assertIn(f"inventory.{field}", error)

    def test_check_writes_the_map_of_its_json_result(self) -> None:
        destination = self.base / "live-map.json"
        source = self.base / "result.json"
        saved = self.base / "saved-map.json"
        result = self.run_qg("check", "--only", "tree", "--json", "--map", str(destination))
        self.assertEqual(result.returncode, 0, output(result))
        self.assertEqual(result.stderr.count("check: inventory\n"), 1)
        source.write_text(result.stdout, encoding="utf-8")
        projection = gate_result.project_repository_map(
            source.read_text(encoding="utf-8"), checks.DECISION_MESSAGES, adapters=ADAPTERS,
        )
        gate_result.write_repository_map(str(saved), projection)
        self.assertEqual(destination.read_bytes(), saved.read_bytes())

        unwritable = self.run_qg("check", "--only", "tree", "--map", str(self.base))
        self.assertEqual(unwritable.returncode, 2, output(unwritable))
        self.assertIn(f"map: cannot write {self.base}", unwritable.stderr)

    def test_check_map_derives_modules_without_policy_modules(self) -> None:
        self.add_file(
            "tests/test_sample.py",
            PYTHON_TEST_HEADER
            + "import runpy\n\nclass Sample(unittest.TestCase):\n"
            "    def test_ok(self):\n"
            "        choose = runpy.run_path('pkg/a:literal.py')['choose']\n"
            "        self.assertEqual(choose(), 1)\n",
        )
        destination = self.base / "live-map.json"
        result = self.run_qg("check", "--full", "--map", str(destination), env=self.default_tool_env())
        self.assertEqual(result.returncode, 0, output(result))
        snapshot = report_object(json.loads(destination.read_text(encoding="utf-8")))
        modules = {node["name"]: node for node in report_rows(snapshot, "modules")}
        self.assertEqual(set(modules), {"pkg", "tests", "unassigned"})
        for name in ("pkg", "tests"):
            self.assertEqual(modules[name]["ownership"], {"status": "derived", "rule": "top-level folder"})
        self.assertEqual([row["path"] for row in report_rows(modules["pkg"], "files")],
                         ["pkg/a:literal.py", "pkg/loader.py"])
        self.assertEqual([row["path"] for row in report_rows(modules["tests"], "files")],
                         ["tests/test_sample.py"])
        self.assertEqual(modules["pkg"]["public_definitions"],
                         {"status": "measured", "names": ["choose"], "count": 1})

    def test_failed_measurement_remains_unknown(self) -> None:
        self.add_file("tests/test_sample.py", "raise RuntimeError('coverage failed')\n")
        self.add_file("pkg/a:literal.py", "def choose():\n    return 2\n")
        _, snapshot = self.snapshot("--base", "main")
        self.assertEqual(snapshot["scope"], "targeted")
        self.assertEqual(snapshot["result_scope"], "targeted")
        unknown = next(row for row in report_rows(snapshot, "not_measured") if row["check"] == "crap")
        file = next(
            file
            for file in report_rows(report_rows(snapshot, "modules")[0], "files")
            if file["path"] == "pkg/a:literal.py"
        )
        self.assertEqual(
            report_value(file, "crap", "crap"), {"status": "not measured", "reason": unknown["reason"]}
        )

    def test_partial_measurement_keeps_scores_for_measured_functions(self) -> None:
        self.add_file("pkg/excluded.py", "def excluded():  # pragma: no cover\n    pass\n")
        self.commit_all()
        document, snapshot = self.snapshot("--full")
        self.assertIn("crap", report_array(snapshot, "failed_checks"))
        crap = self.check_by_id(document, "crap")
        self.assertEqual(crap["findings"], [])
        scores = {row["subject"]: row for row in report_rows(crap, "measurement", "function_measurements")}
        self.assertIn("pkg/a:literal.py:choose", scores)
        self.assertIs(scores["pkg/a:literal.py:choose"].get("public"), expr2=True)
        self.assertNotIn("pkg/excluded.py:excluded", scores)
        files = {
            report_text(node, "path"): node
            for node in report_rows(report_rows(snapshot, "modules")[0], "files")
        }
        self.assertEqual(report_value(files["pkg/a:literal.py"], "crap", "crap", "status"), "measured")
        self.assertEqual(report_value(files["pkg/excluded.py"], "crap", "crap", "status"), "not measured")

    def test_crap_and_clone_rows_attach_to_functions_by_structured_location(self) -> None:
        result = self.run_qg("check", "--json", "--full", env=self.default_tool_env())
        document = self.parse_json(result)
        crap = self.check_by_id(document, "crap")
        clone = {
            "subject": "fixture-group",
            "locations": [{"path": "pkg/a:literal.py", "start_line": 1, "end_line": 2},
                          {"path": "pkg/loader.py", "start_line": 1, "end_line": 1}],
        }
        report_array(document, "checks").append(
            {**crap, "adapter": "clones", "id": "clones", "outcome": "pass", "findings": [clone]}
        )
        self.add_guidance(document)
        source = self.base / "earlier.json"
        source.write_text(json.dumps(document), encoding="utf-8")
        snapshot = self._map_saved(source)
        self.assertEqual(snapshot["clone_groups"], [
            {"check": "clones", "finding": clone, "kind": "measurement"},
        ])
        files = {
            report_text(node, "path"): node
            for node in report_rows(report_rows(snapshot, "modules")[0], "files")
        }
        node = report_rows(files["pkg/a:literal.py"], "functions")[-1]
        self.assertEqual(report_value(node, "crap", "crap", "measurement", "coverage"), 0)
        self.assertEqual(report_rows(node, "clone_groups", "items")[0]["finding"], clone)

    def test_saved_result_requires_inventory_and_function_measurements(self) -> None:
        document, _ = self.snapshot("--full")
        for identifier, field in (("crap", "function_measurements"), ("inventory", "inventory")):
            with self.subTest(field=field):
                measurement = report_object(self.check_by_id(document, identifier), "measurement")
                prior = measurement.pop(field)
                error = self.projection_error(document)
                self.assertIn(f"invalid or missing measurement.{field}", error)
                measurement[field] = prior
