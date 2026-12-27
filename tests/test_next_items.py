"""Exercise the shared next-item ranking on saved result documents."""
from __future__ import annotations

import unittest
from collections.abc import Callable
from functools import wraps

from quality_gate.json_input import JsonObject, JsonValue, array, mapping

__all__ = ()


def _implemented[Test: unittest.TestCase](method: Callable[[Test], None]) -> Callable[[Test], None]:
    @wraps(method)
    def checked(test: Test) -> None:
        try:
            method(test)
        except (NotImplementedError, AttributeError) as error:
            raise AssertionError(f"next-item ranking is missing: {error}") from error

    return checked


def _check(
    identifier: str, adapter: str, *findings: JsonObject, outcome: str = "fail",
    satisfied: bool | None = False,
) -> JsonObject:
    return {
        "id": identifier,
        "adapter": adapter,
        "kind": "check",
        "outcome": outcome,
        "execution": "completed",
        "satisfied": satisfied,
        "caused_by": None,
        "reason": None,
        "diagnostics": None,
        "findings": list(findings),
    }


def _with(record: JsonObject, extra: JsonObject) -> JsonObject:
    return {**record, **extra}


def _finding(
    subject: str, location: str, value: int | float, threshold: int | float,
    rule: str = "source_chars/character",
) -> JsonObject:
    return {
        "subject": subject,
        "location": location,
        "value": value,
        "threshold": threshold,
        "rule": rule,
        "blocking": True,
    }


def _layers(*members: tuple[str, list[str]]) -> list[JsonObject]:
    return [{"name": name, "checks": checks} for name, checks in members]


def _layers_five(checks: dict[str, list[str]]) -> list[JsonObject]:
    return _layers(*((name, checks.get(name, [])) for name in (
        "elimination", "architecture", "interface", "shape", "detail",
    )))


class NextItemsUnitTests(unittest.TestCase):
    @_implemented
    def test_location_path_reads_spans_then_display_and_display_location_formats_spans(self) -> None:
        from quality_gate import guidance as next_items

        self.assertEqual(
            next_items.location_path({}, [{"path": "a.py", "start_line": 1, "end_line": 1}]),
            "a.py",
        )
        self.assertEqual(
            next_items.location_path({"location": "a.py:2; b.py:3"}, []), "a.py",
        )
        self.assertEqual(next_items.location_path({"location": "a.py"}, []), "a.py")
        self.assertIsNone(next_items.location_path({}, []))
        self.assertIsNone(next_items.location_path({"location": ""}, []))

        def item_location(finding: JsonObject) -> JsonValue:
            document: JsonObject = {
                "checks": [_check("check", "smoke", finding)],
                "layers": _layers_five({"detail": ["check"]}),
                "active_layer": "detail",
            }
            computed = next_items.ranked_items(document)
            item, = array(computed["items"], "items")
            return mapping(item, "item")["location"]

        self.assertEqual(
            item_location({"subject": "s", "locations": [
                {"path": "a.py", "start_line": 2, "end_line": 4},
            ]}),
            "a.py:2-4",
        )
        self.assertEqual(
            item_location({"subject": "s", "locations": [
                {"path": "a.py", "start_line": 2},
            ]}),
            "a.py:2",
        )
        self.assertEqual(
            item_location({"subject": "s", "locations": [{"path": "a.py"}]}), "a.py",
        )
        self.assertEqual(
            item_location({"subject": "s", "location": "unittest", "locations": [
                {"path": "a.py", "start_line": 2, "end_line": 2},
            ]}),
            "a.py:2",
        )
        self.assertEqual(item_location({"subject": "test_a", "file": "tests/test_a.py"}), "tests/test_a.py")
        self.assertIsNone(item_location({"subject": ""}))

    @_implemented
    def test_ranked_items_orders_by_value_when_churn_is_missing(self) -> None:
        from quality_gate import guidance as next_items

        document: JsonObject = {
            "checks": [
                _check("check", "smoke", _finding("low", "one.py:1", 1, 0),
                       _finding("high", "two.py:1", 3, 0)),
            ],
            "layers": _layers_five({"detail": ["check"]}),
            "active_layer": "detail",
        }
        computed = next_items.ranked_items(document)
        items = [mapping(row, "item") for row in array(computed["items"], "items")]
        self.assertEqual([item["subject"] for item in items], ["high", "low"])
        self.assertEqual([item["churn"] for item in items], [None, None])
        self.assertEqual([item["churn_x_value"] for item in items], [None, None])
        self.assertEqual(computed["value_only"], ["detail"])
        self.assertEqual((computed["ranked"], computed["ordered"]), ({}, []))
        self.assertEqual(computed["churn_report"], {
            "source": None, "reason": "no history measurement in result",
        })

    @_implemented
    def test_churn_reads_worklist_and_history_reports(self) -> None:
        from quality_gate import guidance as next_items

        base: JsonObject = {
            "checks": [_check("check", "smoke", _finding("one", "a.py:1", 1, 0))],
            "layers": _layers_five({"detail": ["check"]}),
            "active_layer": "detail",
        }
        worklist: JsonObject = {
            **base,
            "worklist_churn": {
                "files": {"a.py": 4, "b.py": None}, "errors": {"b.py": "no history"},
            },
        }
        computed = next_items.ranked_items(worklist)
        self.assertEqual(computed["churn_report"], {
            "source": "worklist", "errors": {"b.py": "no history"},
        })
        item = mapping(array(computed["items"], "items")[0], "item")
        self.assertEqual((item["churn"], item["churn_x_value"]), (4, 4))
        self.assertEqual(computed["value_only"], [])

        measured: JsonObject = {
            **base,
            "history": {
                "status": "measured", "range": {"commits": 2},
                "files": {"a.py": {"revisions": 3}, "b.py": 4},
            },
        }
        computed = next_items.ranked_items(measured)
        self.assertEqual(computed["churn_report"], {
            "source": "history", "range": {"commits": 2},
        })
        item = mapping(array(computed["items"], "items")[0], "item")
        self.assertEqual(item["churn"], 3)

        unmeasured: JsonObject = {
            **base, "history": {"status": "not measured", "reason": "unborn"},
        }
        computed = next_items.ranked_items(unmeasured)
        self.assertEqual(computed["churn_report"], {
            "source": None, "reason": "unborn",
        })

    @_implemented
    def test_one_file_without_churn_orders_its_whole_layer_by_value(self) -> None:
        from quality_gate import guidance as next_items

        document: JsonObject = {
            "checks": [
                _check("secrets", "secrets", {"subject": "a.py:1:1", "blocking": True}),
                _check(
                    "check", "smoke",
                    _finding("old", "old.py:1", 2, 0), _finding("new", "new.py:1", 3, 0),
                ),
            ],
            "layers": _layers_five({"detail": ["check"]}),
            "active_layer": "detail",
            "worklist_churn": {"files": {"old.py": 9, "new.py": None}, "errors": {}},
        }
        computed = next_items.ranked_items(document)
        self.assertEqual(
            [mapping(row, "item")["subject"] for row in array(computed["items"], "items")],
            ["a.py:1:1", "new", "old"],
        )
        self.assertEqual(computed["value_only"], ["detail"])
        self.assertEqual(
            [mapping(row, "row")["subject"] for row in array(computed["ordered"], "ordered")], ["old"],
        )

    @_implemented
    def test_different_diagnostics_in_one_file_are_different_items(self) -> None:
        from quality_gate import guidance as next_items

        def diagnostic(key: str, code: str, message: str) -> JsonObject:
            return _with(_finding(key, "a.py:1", 1, 0, rule="lint/ruff"), {"measurement": {
                "path": "a.py", "line": 1, "rule": code, "message": message,
            }})

        document: JsonObject = {
            "checks": [
                _check(
                    "lint", "lint", diagnostic("a", "D103", "Missing docstring"),
                    diagnostic("b", "F401", "`os` unused"), diagnostic("c", "F401", "`re` unused"),
                ),
                _check(
                    "tests", "tests", _finding("test_one", "unittest", 1, 0, rule="tests/failure"),
                    _finding("test_two", "unittest", 1, 0, rule="tests/failure"),
                ),
            ],
            "layers": _layers_five({"detail": ["lint"]}),
            "active_layer": "detail",
        }

        def described() -> list[tuple[JsonValue, JsonValue]]:
            items = array(next_items.ranked_items(document)["items"], "items")
            return [(row["message"], row["count"]) for row in (mapping(item, "item") for item in items)]

        self.assertEqual(
            described(), [("test_one", 1), ("test_two", 1), ("D103: Missing docstring", 1)],
        )
        document["checks"] = array(document["checks"], "checks")[:1]
        self.assertEqual(described(), [("D103: Missing docstring", 1), ("F401: `os` unused", 2)])

    @_implemented
    def test_a_consequence_yields_its_place_to_its_root(self) -> None:
        from quality_gate import guidance as next_items

        document: JsonObject = {
            "checks": [
                _check("tests", "tests", _finding("test_one", "unittest", 1, 0, rule="tests/failure")),
                _with(
                    _check("test-cost", "test_cost", outcome="unsupported"),
                    {"execution": "not_run", "caused_by": ["tests"], "reason": "no test evidence"},
                ),
                _check("comments", "comments", _finding("note", "a.py:1", 1, 0)),
            ],
            "layers": _layers_five({"detail": ["comments"]}),
            "active_layer": "detail",
        }
        self.assertEqual(
            [mapping(row, "item")["check"] for row in array(
                next_items.ranked_items(document)["items"], "items",
            )],
            ["tests", "comments"],
        )

    @_implemented
    def test_a_failure_without_findings_is_one_waiting_finding_with_one_line(self) -> None:
        from quality_gate import guidance as next_items

        opaque = _with(_check("types", "types"), {"reason": "first line\n\nsecond line\nthird line\n"})
        document: JsonObject = {
            "checks": [_check("comments", "comments", _finding("note", "a.py:1", 1, 0)), opaque],
            "layers": _layers_five({"elimination": ["comments"], "interface": ["types"]}),
            "active_layer": "elimination",
        }
        computed = next_items.ranked_items(document)
        self.assertEqual(computed["remaining"], [{"layer": "interface", "findings": 1}])
        document["active_layer"] = "interface"
        computed = next_items.ranked_items(document)
        item, = array(computed["items"], "items")
        self.assertEqual(mapping(item, "item")["message"], "first line (and 2 more lines)")

    @_implemented
    def test_unlayered_failures_rank_first_and_findings_in_one_file_are_one_item(self) -> None:
        from quality_gate import guidance as next_items

        broken = _check(
            "tests", "tests",
            _finding("test-a", "tests/test_a.py:3", 1, 0, rule="tests/failure"),
            _finding("test-b", "tests/test_a.py:8", 2, 0, rule="tests/failure"),
        )
        active = _check(
            "comments", "comments",
            _finding("note-1", "notes.py:1", 1, 0, rule="comments/comment"),
            _finding("note-2", "notes.py:2", 1, 0, rule="comments/comment"),
        )
        later = _check(
            "arch", "module_graph",
            _finding("cycle", "left.py:1", 1, 0, rule="module_graph/cycle"),
        )
        consequence = _with(
            _check(
                "crap", "crap",
                _finding("score", "app.py:1", 9, 6, rule="crap/score"),
            ),
            {"caused_by": ["comments"]},
        )
        document: JsonObject = {
            "checks": [broken, active, later, consequence],
            "layers": _layers_five({
                "architecture": ["arch"], "detail": ["comments", "crap"],
            }),
            "active_layer": "detail",
        }
        computed = next_items.ranked_items(document)
        items = [mapping(row, "item") for row in array(computed["items"], "items")]
        self.assertEqual([item["check"] for item in items], ["tests", "comments"])
        self.assertEqual(items[0]["count"], 2)
        self.assertEqual(items[1]["count"], 2)
        self.assertEqual(computed["remaining"], [
            {"layer": "architecture", "findings": 1},
            {"layer": "detail", "findings": 1},
        ])

    @_implemented
    def test_check_failures_carry_reason_standing_and_command_only_where_needed(self) -> None:
        from quality_gate import guidance as next_items

        error = _with(
            _check("lint", "lint", outcome="error"),
            {"execution": "error", "diagnostics": {"error": "cannot start"}},
        )
        missing_tool = _with(
            _check("tool", "lint", outcome="unsupported"),
            {
                "execution": "not_run",
                "reason": "ruff is not installed; run 'python3 -I qg.py tools fetch'",
            },
        )
        opaque = _check("opaque", "source_chars")
        unmeasured = _with(
            _check("later", "source_chars", outcome="unsupported", satisfied=None),
            {"execution": "not_run", "reason": "not run"},
        )
        document: JsonObject = {
            "checks": [error, missing_tool, opaque, unmeasured],
            "layers": _layers_five({"detail": ["later"]}),
            "active_layer": "detail",
        }
        computed = next_items.ranked_items(document)
        items = [mapping(row, "item") for row in array(computed["items"], "items")]
        self.assertEqual(
            [(item["check"], item["standing"]) for item in items],
            [("lint", "error"), ("tool", "not measured"), ("opaque", "fail")],
        )
        self.assertEqual(items[0]["reason"], "cannot start")
        self.assertEqual(
            items[0]["command"], "python3 -I qg.py check --only lint",
        )
        self.assertEqual(items[1]["command"], "python3 -I qg.py tools fetch")
        self.assertIsNone(items[2]["command"])

        detail_error = _with(
            _check("detail-error", "lint", outcome="error"), {"reason": "boom"},
        )
        hidden: JsonObject = {
            "checks": [detail_error],
            "layers": _layers_five({"interface": ["detail-error"]}),
            "active_layer": "architecture",
        }
        computed = next_items.ranked_items(hidden)
        self.assertEqual(computed["items"], [])

        full: JsonObject = {
            "checks": [_with(
                _check("inventory", "inventory", outcome="unsupported"),
                {"kind": "inventory", "reason": "bad"},
            )],
            "layers": _layers_five({}),
        }
        computed = next_items.ranked_items(full)
        item = mapping(array(computed["items"], "items")[0], "item")
        self.assertEqual(item["command"], "python3 -I qg.py check --full")

    @_implemented
    def test_map_input_helpers_and_report_helpers_keep_their_contracts(self) -> None:
        import importlib.util

        from quality_gate import checks, gate_result
        from support import fixture_check, fixture_config, stub_check_result
        if importlib.util.find_spec("quality_gate.report") is None:
            self.fail("quality_gate.report is missing")
        from quality_gate import report

        classes = gate_result._map_classes({
            "classes": {"python": {"code": True, "checks": ["smoke"], "description": "Python"}},
        })
        self.assertEqual(classes, {"python": {
            "code": True, "checks": ["smoke"], "description": "Python",
        }})
        self.assertIsNone(gate_result._map_classes({}))
        inventory_check = gate_result._MapCheck(
            id="inventory", adapter="inventory", execution="completed", outcome="pass",
            satisfied=True, findings=[], reason=None,
            measurement={"inventory": [{"path": "a.py"}]},
        )
        inventory = gate_result._map_inventory([inventory_check])
        self.assertEqual(inventory, [{"path": "a.py"}])
        self.assertEqual(gate_result._map_inventory([]), [])
        run_fields = gate_result._map_run_fields({
            "scope": "full", "repository": "repo", "decision": "accepted",
        })
        self.assertEqual((run_fields["result_scope"], run_fields["scope"]), ("full", "full"))
        self.assertEqual(gate_result._history_measurement({})["status"], "not measured")
        history: JsonObject = {"status": "not measured", "reason": "unborn"}
        self.assertEqual(gate_result._history_measurement({"history": history}), history)
        measured: JsonObject = {"status": "measured", "files": {}}
        self.assertEqual(gate_result._history_measurement({"history": measured}), measured)

        failing = stub_check_result(fixture_check("smoke", "source_chars"), 1, satisfied=False)
        consequence = stub_check_result(fixture_check("later", "source_chars"), 1, satisfied=False)
        consequence.caused_by = ["smoke"]
        builtin = stub_check_result(fixture_check("inventory", "inventory"), 1, satisfied=False)
        builtin.kind = "inventory"
        builtin.id = "inventory"
        self.assertEqual(report._builtin_failures([builtin, failing]), ["inventory"])
        self.assertEqual(report._check_failures([builtin, failing, consequence]), ["smoke", "later"])
        self.assertEqual(report._nonempty_text("text"), "text")
        self.assertIsNone(report._nonempty_text(""))
        self.assertEqual(report._first_text({"a": "one"}, ("a",), "none"), "one")
        self.assertEqual(
            report._item_lines(1, {
                "check": "smoke", "kind": "finding", "location": "a.py:1", "rule": "crap/score",
                "message": "choose", "count": 2, "detail": "value 2 exceeds bound 1",
            }),
            ["  1. smoke a.py:1 (2 findings): crap/score: choose: value 2 exceeds bound 1"],
        )
        self.assertEqual(
            report._item_lines(2, {
                "check": "tests", "kind": "check", "standing": "error", "reason": "boom",
                "command": "python3 -I qg.py check --only tests",
            }),
            ["  2. tests: error: boom", "  Command: python3 -I qg.py check --only tests"],
        )
        self.assertEqual(report._remaining_part({"layer": "detail", "findings": 1}), "detail 1 finding")
        self.assertEqual(report._remaining_part({"layer": "detail", "findings": 2}), "detail 2 findings")
        self.assertIsNone(report._remaining_part({"layer": None, "findings": 1}))
        model: JsonObject = {
            "remaining": [{"layer": "detail", "findings": 2}],
            "value_only": ["detail"],
            "items": [],
        }
        self.assertEqual(
            report._later_line(model),
            "check: later work waits: detail 2 findings; "
            "run the check again before working on it",
        )
        self.assertIsNone(report._later_line({"remaining": []}))
        self.assertIsNone(report._later_line({}))
        roots, consequences = report._failure_summary([builtin, failing, consequence])
        self.assertEqual(roots, ["inventory", "smoke"])
        self.assertEqual(consequences, ["later because smoke"])
        headers = report._header_lines(model, report._later_line(model), consequences)
        self.assertIn("check: standard: python3 -I qg.py standard", headers)
        self.assertIn("check: churn not measured; detail ordered by value alone", headers)
        self.assertIn("check: consequences (later because smoke)", headers)
        lines = report._rejection_lines({}, model, roots, headers)
        self.assertEqual(lines[-1], "check: failed (inventory, smoke)")
        self.assertIn("check: standard: python3 -I qg.py standard", lines)
        error_document = gate_result.RunDocument(
            schema=3, gate_version="unknown", revision=None, dirty=None,
            policy_sha256=None, decision="error", state="error", checks=[],
            error="boom",
        )
        self.assertEqual(report._error_lines(error_document, []), ["check: error: boom"])
        evidence = gate_result._PlanEvidence(
            checks={}, counts={}, ranked={},
            ordered=[{"check": "check", "subject": "item", "churn": 1, "value": 2,
                      "churn_x_value": 2, "location": "a.py:1"}],
        )
        self.assertEqual(
            gate_result._layer_worklist({"check"}, evidence),
            [{"check": "check", "subject": "item", "churn": 1, "value": 2,
              "churn_x_value": 2, "location": "a.py:1"}],
        )
        self.assertEqual(gate_result._layer_worklist({"other"}, evidence), [])
        ranked, ordered, churn = gate_result._plan_ranking_evidence({
            "ranked": {"check": [{"check": "check", "subject": "item"}]},
            "ordered": [{"check": "check", "subject": "item"}],
            "churn_report": {"source": "worklist", "errors": {}},
        })
        self.assertEqual(ranked, {"check": [{"check": "check", "subject": "item"}]})
        self.assertEqual(ordered, [{"check": "check", "subject": "item"}])
        self.assertEqual(churn, {"source": "worklist", "errors": {}})
        self.assertEqual(checks._configuration_inputs(fixture_config(checks={})), set())
        rejected = gate_result.RunDocument(
            schema=3, gate_version="unknown", revision=None, dirty=None,
            policy_sha256=None, decision="rejected", state="rejected", checks=[],
            error=None,
        )
        checks._record_next_items(rejected)
        self.assertEqual(rejected.get("next_items"), [])
        source = gate_result._MapInput(
            survey=False, run={}, classes=None, checks=[], owners={}, ownership={},
            inventory=[], layers=[{"name": "detail", "checks": ["check"]}],
            history={"status": "not measured", "reason": "unborn"},
            changed_paths=[], active_layer="detail",
        )
        plan_evidence = gate_result._PlanEvidence(checks={}, counts={}, ranked={}, ordered=[])
        plan_layers, assigned = gate_result._plan_layers(source, plan_evidence)
        self.assertEqual([layer["name"] for layer in plan_layers], ["detail"])
        self.assertEqual(assigned, {"check"})

    @_implemented
    def test_parsing_and_ranking_helpers_own_their_contracts(self) -> None:
        from quality_gate import guidance as next_items

        self.assertEqual(next_items._display_path("a.py:2; b.py:3"), "a.py")
        self.assertEqual(next_items._display_path("a.py"), "a.py")
        self.assertIsNone(next_items._display_path(""))
        self.assertEqual(next_items._string_value("value"), "value")
        self.assertIsNone(next_items._string_value(3))
        self.assertIsNone(next_items._string_value(""))
        finding = _finding("item", "a.py:2", 4, 1)
        self.assertEqual(next_items._optional_text(finding, "subject"), "item")
        self.assertEqual(next_items._optional_number(finding, "value"), 4)
        self.assertIsNone(next_items._optional_number({"value": True}, "value"))
        self.assertEqual(next_items._first_text(None, "subject", "fallback"), "subject")
        self.assertEqual(next_items._first_text(None, None, "fallback"), "fallback")

        self.assertEqual(next_items._subject_words({}, "a.py"), ["a.py"])
        self.assertEqual(next_items._subject_words({"message": "a.py: too big"}, "a.py"), ["a.py: too big"])
        self.assertEqual(next_items._subject_words({"message": "too big"}, "a.py"), ["a.py", "too big"])
        opaque_base = next_items._check_base("types", "types", {}, 0)
        opaque, = next_items._opaque_rows("fail", "boom", opaque_base)
        self.assertEqual((opaque["subject"], opaque["message"]), ("types", "boom"))
        self.assertEqual(next_items._opaque_rows("not measured", "boom", opaque_base), ())

        self.assertEqual(next_items._check_reason({"reason": "why"},), "why")
        self.assertEqual(
            next_items._check_reason({"diagnostics": {"error": "boom"}}), "boom",
        )
        self.assertEqual(
            next_items._check_reason({"execution": "error", "outcome": "error"}),
            "execution error, outcome error",
        )
        self.assertEqual(next_items._standing({"outcome": "error"}), "error")
        self.assertEqual(next_items._standing({"outcome": "fail", "execution": "completed"}), "fail")
        self.assertEqual(next_items._standing({"outcome": "pass", "execution": "completed"}), "not measured")
        self.assertIsNone(next_items._command("check", "check", "fail", "boom"))
        self.assertEqual(
            next_items._command("check", "check", "error", "run 'python3 -I qg.py tools fetch'"),
            "python3 -I qg.py tools fetch",
        )
        self.assertEqual(
            next_items._command("check", "check", "error", "boom"),
            "python3 -I qg.py check --only check",
        )
        self.assertEqual(
            next_items._command("inventory", "inventory", "not measured", "boom"),
            "python3 -I qg.py check --full",
        )
        self.assertFalse(next_items._check_unsatisfied({"satisfied": True}, "pass"))
        self.assertTrue(next_items._check_unsatisfied({"satisfied": False}, "pass"))
        self.assertTrue(next_items._check_unsatisfied({}, "fail"))
        self.assertTrue(next_items._consequence({"caused_by": ["root"]}))
        self.assertFalse(next_items._consequence({"caused_by": None}))

        self.assertIsNone(next_items._worklist_churn({"history": {}}))
        worklist = {"worklist_churn": {"files": {"a.py": 2, "b.py": None}, "errors": {}}}
        self.assertEqual(
            next_items._worklist_churn(worklist),
            ({"a.py": 2}, {"source": "worklist", "errors": {}}),
        )
        self.assertEqual(next_items._history_count({"revisions": 3}), 3)
        self.assertIsNone(next_items._history_count(4))
        self.assertIsNone(next_items._history_count({"revisions": "3"}))
        self.assertEqual(
            next_items._history_reason({"reason": "unborn"}),
            ({}, {"source": None, "reason": "unborn"}),
        )
        self.assertEqual(
            next_items._history_counts({"files": {"a.py": {"revisions": 2}, "b.py": 3}}),
            {"a.py": 2},
        )
        history: JsonObject = {
            "history": {"status": "measured", "range": None, "files": {"a.py": {"revisions": 2}}},
        }
        self.assertEqual(
            next_items._history_churn(history),
            ({"a.py": 2}, {"source": "history", "range": None}),
        )
        self.assertEqual(
            next_items._history_churn({"history": {"status": "not measured", "reason": "x"}}),
            ({}, {"source": None, "reason": "x"}),
        )
        self.assertEqual(
            next_items._history_churn({}),
            ({}, {"source": None, "reason": "no history measurement in result"}),
        )
        self.assertEqual(
            next_items._churn_map(worklist),
            ({"a.py": 2}, {"source": "worklist", "errors": {}}),
        )
        self.assertEqual(next_items._layers({"layers": _layers_five({"detail": ["check"]})}),
                         (["elimination", "architecture", "interface", "shape", "detail"],
                          {"check": "detail"}))
        self.assertEqual(next_items._locations({"locations": [{"path": "a.py"}]}), [{"path": "a.py"}])
        self.assertEqual(next_items._locations({}), [])
        base = next_items._check_base("check", "smoke", {"check": "detail"}, 0)
        row = next_items._finding_row(base, finding, {"a.py": 2})
        self.assertEqual((row["churn"], row["churn_x_value"], row["rankable"]), (2, 8, True))
        self.assertEqual(next_items._rankable_finding(finding, 4, "item"), True)
        self.assertFalse(next_items._rankable_finding({"error": "boom"}, 4, "item"))
        self.assertFalse(next_items._rankable_finding(finding, None, "item"))
        self.assertEqual(next_items._finding_score(4, 2, rankable=True), 8)
        self.assertIsNone(next_items._finding_score(4, None, rankable=True))
        self.assertIsNone(next_items._finding_score(None, None, rankable=True))
        self.assertEqual(next_items._finding_detail(row), "value 4 exceeds bound 1")
        self.assertEqual(
            next_items._finding_detail({**row, "value": 4, "threshold": None}), "value 4",
        )
        self.assertIsNone(next_items._finding_detail({**row, "value": None}))

        check = _check("check", "smoke", finding)
        rows = next_items._check_rows(check, 0, "fail", {"a.py": 2}, base)
        self.assertEqual(rows[0]["subject"], "item")
        info = next_items._check_info(check, 0, {"a.py": 2}, {"check": "detail"})
        self.assertEqual((info.identifier, info.layer, info.unsatisfied), ("check", "detail", True))
        document: JsonObject = {
            "checks": [check, _check("tests", "tests", _finding("bad", "t.py:1", 1, 0),
                                     outcome="fail")],
            "layers": _layers_five({"detail": ["check"]}),
            "active_layer": "detail",
        }
        infos = next_items._read_checks(document, {"a.py": 2}, {"check": "detail"})
        self.assertEqual([part.identifier for part in infos], ["check", "tests"])
        checks = {part.identifier: part for part in infos}
        unlayered = next_items._unlayered_items(infos, checks)
        self.assertEqual([item.check.identifier for item in unlayered], ["tests"])
        self.assertFalse(next_items._failure_candidate(infos[1], 4, ["elimination", "detail"]))
        self.assertFalse(next_items._failure_candidate(infos[0], 4, ["elimination", "detail"]))
        error_info = next_items._check_info(
            _check("opaque", "smoke", outcome="error"), 0, {}, {"opaque": "detail"},
        )
        self.assertTrue(next_items._failure_candidate(error_info, 4, ["elimination", "detail"]))
        self.assertEqual(
            [item.check.identifier for item in next_items._failure_items(
                [error_info], ["elimination", "detail"], "detail",
            )],
            ["opaque"],
        )
        selected = next_items._selected_items(infos, ["elimination", "detail"], "detail")
        self.assertEqual([item.check.identifier for item in selected], ["tests", "check"])
        self.assertEqual(next_items._covered_keys(selected), {
            ("check", "source_chars/character", "", "a.py"),
            ("tests", "source_chars/character", "", "t.py"),
        })
        self.assertEqual(
            [row["subject"] for row in next_items._remaining_rows(
                infos, {("check", "source_chars/character", "", "a.py")},
            )],
            ["bad"],
        )
        self.assertEqual(
            next_items._remaining_counts(infos, selected[:1], ["elimination", "detail"]),
            [{"layer": "detail", "findings": 1}],
        )
        self.assertEqual(
            [row["subject"] for row in next_items._rankable_rows(infos[0].rows)], ["item"],
        )
        ranked, ordered = next_items._ranked_output(infos)
        self.assertEqual(list(mapping(ranked, "ranked")), ["check"])
        self.assertEqual([row["subject"] for row in ordered], ["item"])
        self.assertTrue(next_items._active_info(infos[0], "detail"))
        self.assertFalse(next_items._active_info(infos[1], "detail"))
        self.assertEqual([row["subject"] for row in next_items._active_rows(infos, "detail")], ["item"])

    @_implemented
    def test_ranked_rows_require_a_blocking_numeric_finding_without_an_error(self) -> None:
        from quality_gate import guidance as next_items

        document: JsonObject = {
            "checks": [
                _check(
                    "smoke", "source_chars",
                    {
                        "subject": "nonnumeric", "blocking": True, "message": "not numeric",
                        "location": "b.py:1",
                    },
                    {
                        "subject": "error", "blocking": True, "value": 4, "error": "boom",
                        "location": "c.py:1",
                    },
                    _finding("ok", "a.py:1", 2, 0),
                    _with(_finding("accepted", "b.py:1", 1, 0), {"blocking": False}),
                ),
            ],
            "layers": _layers_five({"detail": ["smoke"]}),
            "active_layer": "detail",
            "worklist_churn": {"files": {"a.py": 2}, "errors": {}},
        }
        computed = next_items.ranked_items(document)
        self.assertEqual(
            [mapping(row, "row")["subject"] for row in array(
                computed["ordered"], "ordered",
            )],
            ["ok"],
        )
        self.assertEqual(
            [mapping(row, "row")["subject"] for row in array(
                computed["items"], "items",
            )],
            ["ok", "error", "nonnumeric"],
        )


if __name__ == "__main__":
    unittest.main()
