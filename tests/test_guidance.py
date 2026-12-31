"""Exercise fix guidance through the check command and its repository map."""
from __future__ import annotations

import contextlib
import io
import json
import re
import subprocess
from collections.abc import Mapping
from unittest import mock

from support import (
    BASE_CONFIG, FixtureCase, fixture_check, output, report_object, report_rows, suite_block, with_clones,
)

from quality_gate import adapters, checks, gate_result, module_depth
from quality_gate.adapters import ADAPTERS
from quality_gate.json_input import JsonObject, load_json, mapping

__all__ = ()

ADDED_PRINCIPLES = [
    "If two fixes fail the same check, write down their shared assumption and run a test that could "
    "disprove it.",
    "On retry, verify which effects of the same request already occurred and apply only the missing ones.",
    "Give workers separate outputs where possible and use one writer or atomic updates for shared state.",
    "Before claiming a measured gain, verify comparable work ran, compare the gain with variation across "
    "trials and measure any suspected bottleneck.",
    "Check the promised effect directly against the requirement and write tests that still pass when only "
    "the implementation changes.",
]

class GuidanceTests(FixtureCase):
    def item_lines(self, text: str) -> list[str]:
        """List the numbered item lines after the fix-first heading and before guidance."""
        lines = text.splitlines()
        self.assertIn("check: fix first:", lines)
        start = lines.index("check: fix first:") + 1
        block: list[str] = []
        for line in lines[start:]:
            if not line.startswith("  "):
                break
            if line.startswith(("  1. ", "  2. ", "  3. ")):
                block.append(line)
        return block

    def reject_smoke(self) -> None:
        """Make the fixture's configured check fail."""
        self.add_file("bad.py", "\x00\n")

    def test_rejected_check_prints_fix_guidance(self) -> None:
        """List the first fix item, its value and bound, and only its check guidance before the verdict."""
        self.reject_smoke()
        result = self.run_qg("check")
        self.assertEqual(result.returncode, 1, output(result))
        lines = result.stderr.splitlines()
        self.assertEqual(lines[-2], "check: failed (smoke)")
        self.assertEqual(lines[-1], "check: --json holds every detail this log leaves out")
        self.assertIn("check: standard: python3 -I qg.py standard", lines)
        self.assertNotIn("Fix order:", lines)
        self.assertNotIn("Principles:", lines)
        self.assertNotIn(
            "Fix the highest failing layer first: elimination, then architecture, interface, shape, "
            "and detail last. A fix in a higher layer often removes findings below it.", lines,
        )
        self.assertIn("check: fix first:", lines)
        first = lines.index("check: fix first:") + 1
        self.assertEqual(
            lines[first],
            "  1. smoke bad.py:1:1: source_chars/character: U+0000: value 1 exceeds bound 0",
        )
        self.assertIn(
            "smoke: Keep source text readable and use visible, deliberate representations "
            "of special characters.",
            lines,
        )
        self.assertEqual(
            lines.count(
                "smoke: Keep source text readable and use visible, deliberate representations "
                "of special characters."
            ),
            1,
        )
        self.assertIn(
            "  1. Remove unintended invisible, control or deceptive characters.", lines,
        )
        self.assertIn("  Never:", lines)
        self.assertNotIn("  Never:", lines[0:first])
        self.assertFalse(any("later work" in line for line in lines))
        self.assertNotIn("Difference in", result.stderr)

    def test_report_lists_a_failed_unlayered_check_before_layer_items(self) -> None:
        """Exclude a suite stopped by the first stage so the check that failed it leads fix first."""
        self.write_config(BASE_CONFIG + suite_block("tests"))
        self.add_file(
            "tests/test_fail.py",
            "import unittest\n\nclass Fail(unittest.TestCase):\n"
            "    def test_fail(self):\n        self.assertTrue(False)\n",
        )
        self.add_file("bad.py", "\x00\n")
        result = self.run_qg("check", env=self.default_tool_env())
        self.assertEqual(result.returncode, 1, output(result))
        lines = result.stderr.splitlines()
        items = self.item_lines(result.stderr)
        self.assertEqual([line.split()[1].rstrip(":") for line in items], ["smoke"])
        self.assertEqual(items[0], lines[lines.index("check: fix first:") + 1])
        self.assertIn(
            "check: not run (tests): not started because the first stage failed (smoke)",
            lines,
        )
        self.assertNotIn(adapters.ADAPTERS["tests"].guidance["principle"], result.stderr)

    def _run_three_stopped_suites(
        self,
    ) -> tuple[subprocess.CompletedProcess[str], dict[str, dict[str, object]]]:
        self.write_config(
            BASE_CONFIG + "".join(suite_block(name) for name in ("suite-a", "suite-b", "suite-c"))
        )
        self.add_file("bad.py", "\x00\n")
        result, document = self.run_json("--full")
        self.assertEqual(result.returncode, 1, output(result))
        return result, {str(row["id"]): row for row in report_rows(document, "checks")}

    def test_stopped_suites_name_stage_one_cause_and_leave_advice_to_it(self) -> None:
        """Point stopped suites at the stage-one failure so only that failure is an item with guidance."""
        result, rows = self._run_three_stopped_suites()
        for name in ("suite-a", "suite-b", "suite-c"):
            self.assertEqual(rows[name]["caused_by"], ["smoke"])
        self.assertEqual([line.split()[1].rstrip(":") for line in self.item_lines(result.stderr)], ["smoke"])
        self.assertEqual(
            result.stderr.count(adapters.ADAPTERS["source_chars"].guidance["principle"]), 1,
        )
        self.assertNotIn(adapters.ADAPTERS["tests"].guidance["principle"], result.stderr)

    def test_stopped_checks_print_one_line_with_names_and_reason_once(self) -> None:
        """Collapse checks stopped by the first stage to one stderr line while keeping each JSON entry."""
        result, rows = self._run_three_stopped_suites()
        reason = "not started because the first stage failed (smoke)"
        lines = result.stderr.splitlines()
        self.assertEqual(
            lines.count(f"check: not run (suite-a, suite-b, suite-c): {reason}"), 1, result.stderr,
        )
        self.assertEqual(result.stderr.count(reason), 1, result.stderr)
        for name in ("suite-a", "suite-b", "suite-c"):
            self.assertNotIn(f"check: {name} (tests): not run", result.stderr)
            self.assertEqual((rows[name]["execution"], rows[name]["reason"]), ("not_run", reason))

    def test_missing_tool_stays_an_item_beside_stopped_suites(self) -> None:
        """Keep a check that could not measure for its own reason as an item with its remedy."""
        self.write_config(
            "schema = 2\n\n[checks.comments]\nadapter = \"comments\"\n\n"
            "[checks.lint]\nadapter = \"lint\"\n\n"
            + suite_block("tests")
        )
        self.add_file("notes.py", "value = 1  # note\n")
        self.commit_all()
        result, document = self.run_json("--full", tools_dir=self.base / "missing-ruff")
        self.assertEqual(result.returncode, 1, output(result))
        rows = {row["id"]: row for row in report_rows(document, "checks")}
        self.assertEqual(rows["tests"]["caused_by"], ["comments", "lint"])
        self.assertIsNone(rows["lint"]["caused_by"])
        self.assertEqual(rows["lint"]["outcome"], "unsupported")
        items = self.item_lines(result.stderr)
        self.assertEqual([line.split()[1].rstrip(":") for line in items], ["lint", "comments"])
        self.assertIn("  Command: python3 -I qg.py tools fetch", result.stderr)
        self.assertIn("check: lint (lint): unsupported", result.stderr)
        self.assertIn(
            "check: not run (tests): not started because the first stage failed (comments, lint)",
            result.stderr,
        )
        self.assertIn(adapters.ADAPTERS["lint"].guidance["principle"], result.stderr)
        self.assertNotIn(adapters.ADAPTERS["tests"].guidance["principle"], result.stderr)

    def test_print_results_groups_only_caused_not_run_checks_not_reason_text(self) -> None:
        """Group only not-run checks that carry caused_by, ignoring the wording of reason."""
        from quality_gate import report
        from support import stub_check_result

        smoke = stub_check_result(fixture_check("smoke", "source_chars"), 1, satisfied=False)
        own = stub_check_result(fixture_check("own", "lint"), 1, satisfied=False)
        own.execution = "not_run"
        own.outcome = "unsupported"
        own.reason = "not started because the first stage failed (smoke)"
        later_a = stub_check_result(fixture_check("later-a", "tests"), 1, satisfied=False)
        later_a.execution = "not_run"
        later_a.outcome = "unsupported"
        later_a.reason = "waiting on smoke"
        later_a.caused_by = ["smoke"]
        later_b = stub_check_result(fixture_check("later-b", "tests"), 1, satisfied=False)
        later_b.execution = "not_run"
        later_b.outcome = "unsupported"
        later_b.reason = "waiting on smoke"
        later_b.caused_by = ["smoke"]
        errors = io.StringIO()
        with contextlib.redirect_stderr(errors):
            report._print_results([smoke, own, later_a, later_b])
        lines = errors.getvalue().splitlines()
        self.assertIn("check: own (lint): not run (0.000s)", lines)
        self.assertIn("check: own: not started because the first stage failed (smoke)", lines)
        self.assertIn("check: not run (later-a, later-b): waiting on smoke", lines)
        self.assertNotIn("check: later-a (tests): not run (0.000s)", lines)
        self.assertNotIn("check: later-b (tests): not run (0.000s)", lines)

    def test_stopped_suite_never_displaces_the_highest_failing_layer(self) -> None:
        """Keep the highest failing layer first when unlayered suites did not start."""
        self.write_config(
            "schema = 2\n\n[checks.unused]\nadapter = \"unused\"\n\n"
            "[checks.comments]\nadapter = \"comments\"\n\n"
            + suite_block("tests")
        )
        self.add_file("app.py", "def never_used():\n    return 1\n")
        self.add_file("notes.py", "value = 1  # note\n")
        self.commit_all()
        result, document = self.run_json("--full")
        self.assertEqual(result.returncode, 1, output(result))
        rows = {row["id"]: row for row in report_rows(document, "checks")}
        self.assertEqual(rows["tests"]["caused_by"], ["unused", "comments"])
        self.assertEqual([line.split()[1].rstrip(":") for line in self.item_lines(result.stderr)], ["unused"])
        self.assertIn(
            "check: later work waits: detail 1 finding; run the check again before working on it",
            result.stderr,
        )
        self.assertEqual(
            result.stderr.count(adapters.ADAPTERS["unused"].guidance["principle"]), 1,
        )
        self.assertNotIn(adapters.ADAPTERS["comments"].guidance["principle"], result.stderr)
        self.assertNotIn(adapters.ADAPTERS["tests"].guidance["principle"], result.stderr)

    def test_findings_with_one_cause_in_one_file_share_one_item_with_their_number(self) -> None:
        """Collapse same-cause findings in one file into one item carrying their count."""
        self.write_config("""schema = 2\n\n[checks.comments]\nadapter = "comments"\n""")
        self.add_file("notes.py", "value = 1  # first note\nother = 2  # second note\n")
        self.add_file("other.py", "third = 3  # third note\n")
        self.commit_all()
        result = self.run_qg("check")
        self.assertEqual(result.returncode, 1, output(result))
        lines = result.stderr.splitlines()
        self.assertIn(
            "  1. comments notes.py:1 (2 findings): comments/comment: # first note: "
            "value 1 exceeds bound 0", lines,
        )
        self.assertIn(
            "  2. comments other.py:1: comments/comment: # third note: value 1 exceeds bound 0", lines,
        )
        block = "\n".join(lines[lines.index("check: fix first:"):])
        self.assertNotRegex(block, r"[0-9a-f]{40}")
        self.assertEqual(
            sum(line.startswith("  ") and "comments notes.py" in line for line in lines), 1,
        )
        principle = adapters.ADAPTERS["comments"].guidance["principle"]
        self.assertEqual(result.stderr.count(principle), 1)
        self.assertNotIn("later work", result.stderr)
        self.assertNotIn("run the check again", result.stderr)

    def test_later_layers_wait_with_their_counts_and_omit_their_advice(self) -> None:
        """Name all later failing layers with their finding counts and print only the first item's advice."""
        self.write_config(
            "schema = 2\n\n[checks.unused]\nadapter = \"unused\"\n\n"
            "[checks.arch]\nadapter = \"module_graph\"\n\n"
            "[checks.comments]\nadapter = \"comments\"\n"
        )
        self.add_file("app.py", "def never_used():\n    return 1\n")
        self.add_file("left.py", "import right\n")
        self.add_file("right.py", "import left\n")
        self.add_file("notes.py", "value = 1  # first note\nother = 2  # second note\n")
        self.commit_all()
        result = self.run_qg("check")
        self.assertEqual(result.returncode, 1, output(result))
        lines = result.stderr.splitlines()
        self.assertEqual(lines[-2], "check: failed (unused, arch, comments)")
        self.assertEqual(lines[-1], "check: --json holds every detail this log leaves out")
        matches = [line for line in lines if "later work" in line]
        self.assertEqual(len(matches), 1, result.stderr)
        later = matches[0]
        self.assertEqual(result.stderr.count("check: comments: comments/comment:"), 2)
        self.assertIn("check: unused: unused/definition:", result.stderr)
        self.assertIn("check: arch: module_graph/cycle:", result.stderr)
        self.assertIn("architecture 1 finding", later)
        self.assertIn("detail 2 findings", later)
        self.assertIn("run the check again before working on it", later)
        self.assertEqual(lines.count(later), 1)
        self.assertEqual(
            self.item_lines(result.stderr),
            ["  1. unused app.py:1-2: unused/definition: UNUSED app.py:never_used (nothing uses it; "
             "expected live production code to use it, or delete the definition and the tests that exist "
             "only for it): value 1 exceeds bound 0"],
        )
        unused_principle = adapters.ADAPTERS["unused"].guidance["principle"]
        comments_principle = adapters.ADAPTERS["comments"].guidance["principle"]
        arch_principle = adapters.ADAPTERS["module_graph"].guidance["principle"]
        self.assertIn(unused_principle, result.stderr)
        self.assertNotIn(comments_principle, result.stderr)
        self.assertNotIn(arch_principle, result.stderr)
        self.assertEqual(result.stderr.count(unused_principle), 1)

    def test_missing_churn_orders_items_by_value_and_says_so(self) -> None:
        """Use value alone where churn is unavailable and state that ordering in the report."""
        self.add_file("one.py", "\x00\n")
        self.add_file("two.py", "\x00\x00\n")
        result = self.run_qg("check")
        self.assertEqual(result.returncode, 1, output(result))
        lines = result.stderr.splitlines()
        self.assertIn("check: churn not measured; detail ordered by value alone", lines)
        items = self.item_lines(result.stderr)
        self.assertEqual(len(items), 2, result.stderr)
        self.assertTrue(items[0].startswith("  1. smoke two.py:"), result.stderr)
        self.assertTrue(items[1].startswith("  2. smoke one.py:"), result.stderr)

    def test_report_block_does_not_grow_with_other_checks_or_files(self) -> None:
        """Keep the fix block unchanged when the repository gains passing checks and files."""
        self.write_config("""schema = 2\n\n[checks.comments]\nadapter = "comments"\n""")
        self.add_file("notes.py", "value = 1  # first note\nother = 2  # second note\n")
        self.commit_all()
        first = self.run_qg("check")
        self.assertEqual(first.returncode, 1, output(first))

        def block(result: subprocess.CompletedProcess[str]) -> list[str]:
            lines = result.stderr.splitlines()
            self.assertIn("check: standard: python3 -I qg.py standard", lines)
            return lines[lines.index("check: standard: python3 -I qg.py standard"):]

        first_block = block(first)
        self.assertIn("check: fix first:", first_block)
        self.assertNotIn("Fix order:", first_block)
        self.write_config(
            "schema = 2\n\n[checks.smoke]\nadapter = \"source_chars\"\n\n"
            "[checks.comments]\nadapter = \"comments\"\n"
        )
        for number in range(20):
            self.add_file(f"passing/file_{number}.py", f"value = {number}\n")
        self.commit_all("many passing files")
        second = self.run_qg("check")
        self.assertEqual(second.returncode, 1, output(second))
        self.assertEqual(block(second), first_block)

    def test_report_block_does_not_grow_with_the_number_of_findings(self) -> None:
        """Keep every line of the block but its counts when the findings multiply."""
        self.write_config("""schema = 2\n\n[checks.comments]\nadapter = "comments"\n""")

        def block(notes: int, files: int) -> list[str]:
            for number in range(files):
                self.add_file(f"note_{number:02}.py", "value = 1  # same note\n" * notes)
            self.commit_all(f"{files} files")
            result = self.run_qg("check")
            self.assertEqual(result.returncode, 1, output(result))
            lines = result.stderr.splitlines()
            heading = "check: standard: python3 -I qg.py standard"
            self.assertIn(heading, lines)
            return [re.sub(r"\d+( findings?)?", "N", line) for line in lines[lines.index(heading):]]

        few = block(2, 4)
        self.assertEqual(len([line for line in few if line.startswith("  N. comments note_")]), 3)
        self.assertEqual(block(9, 24), few)

    def test_standard_keeps_general_order_without_a_plan_reference(self) -> None:
        """Print the general standard without a sentence that refers to a plan it does not show."""
        result = self.run_qg("standard")
        self.assertEqual(result.returncode, 0, output(result))
        self.assertIn("Fix order:", result.stdout)
        self.assertIn("Principles:", result.stdout)
        self.assertNotIn("plan's top items", result.stdout)

    def test_general_principles_end_with_repeat_retry_sharing_gain_and_effect(self) -> None:
        """End the principles with the five lessons in the standard and in JSON, but not in a rejection."""
        lines = self.run_qg("standard").stdout.splitlines()
        principles = lines[lines.index("Principles:") + 1:lines.index("Never:")]
        self.assertEqual(principles[-5:], ADDED_PRINCIPLES)
        self.assertTrue(principles[-6].startswith("A behaviour-preserving refactor keeps semantics"))
        self.reject_smoke()
        result, document = self.run_json()
        self.assertEqual(result.returncode, 1, output(result))
        general = report_object(self.assert_report_guidance(document), "general")
        self.assertEqual(general["principles"], principles)
        self.assertIn("check: standard: python3 -I qg.py standard", result.stderr.splitlines())
        for principle in principles:
            self.assertNotIn(principle, result.stderr)

    def test_standard_states_each_remedy_about_tests_once(self) -> None:
        """Print the shortened fails-first and verification advice before each check's limits."""
        self.write_config(
            BASE_CONFIG + '[checks.fails-first]\nadapter = "fails_first"\n'
            '[checks.verification]\nadapter = "verification"\n'
        )
        result = self.run_qg("standard")
        self.assertEqual(result.returncode, 0, output(result))
        lines = result.stdout.splitlines()
        for measures, expected in (
            ("fails-first: measures", [
                "fails-first: Every new or altered test for a behavior change must fail on the base "
                "for its defect.",
                "  1. Remove a test whose guarantee is already proved.",
                "  2. Replay on the base and confirm why each test failed.",
                "  3. Keep test files loadable on the base: reach new definitions only inside tests.",
                "  4. An existing test's setup changes only where the change makes that setup invalid "
                "input, and only as far as makes it valid again.",
                "  5. An existing assertion changes only where it states behaviour the change replaces, "
                "and the changed test then fails on the base; every other assertion stays.",
                "  6. A test whose only subject is a removed mechanism is deleted with it.",
                "  Never:",
                "    - Counting setup failures, skips or changed fixtures as red.",
            ]),
            ("verification: measures", [
                "verification: Every documented guarantee needs a test asserting its result and failure "
                "path through the real interface.",
                "  1. Delete an obsolete guarantee along with its behavior.",
                "  2. Show the test failing on the original defect.",
                "  Never:",
                "    - Searching for text or implementation details instead of executing the surface.",
            ]),
        ):
            with self.subTest(check=measures):
                start = next(index for index, line in enumerate(lines) if line.startswith(measures))
                self.assertEqual(lines[start + 1:lines.index("  Does not see:", start)], expected)

    def test_standard_prints_general_measures_bound_and_guidance(self) -> None:
        """Print each enabled check's measures, bound and failure guidance without running checks."""
        result = self.run_qg("standard")
        self.assertEqual(result.returncode, 0, output(result))
        from quality_gate.guidance import advice_lines, general_lines, load_guidance

        lines = result.stdout.splitlines()
        guidance = load_guidance(ADAPTERS)
        general = general_lines(guidance)
        self.assertEqual(lines[:len(general)], general)
        self.assertEqual(lines.count("Fix order:"), 1)
        self.assertEqual(lines.count("Principles:"), 1)
        self.assertNotIn("plan's top items", result.stdout)
        self.assertIn(
            "smoke: measures source_chars/character, source_chars/decode, "
            "source_chars/not-scanned; bound: at most 0",
            lines,
        )
        advice = advice_lines("smoke", guidance["adapters"]["source_chars"])
        start = lines.index(advice[0])
        self.assertEqual(lines[start:start + len(advice)], advice)
        self.assertNotIn("a.py", result.stdout)
        repeated = self.run_qg("standard")
        self.assertEqual(repeated.stdout, result.stdout)
        self.reject_smoke()
        after_failure = self.run_qg("standard")
        self.assertEqual(after_failure.returncode, 0, output(after_failure))
        self.assertEqual(after_failure.stdout, result.stdout)

    def test_standard_bounds_come_from_policy_threshold_and_limits(self) -> None:
        """State a lowered threshold and a configured limit as the enabled checks' bounds."""
        self.write_config(
            with_clones()
            + '\n[checks.module-depth]\nadapter = "module_depth"\n'
        )
        with mock.patch.object(module_depth, "_STANDARD_BOUND", 2):
            result = self.run_qg("standard")
        self.assertEqual(result.returncode, 0, output(result))
        lines = result.stdout.splitlines()
        self.assertIn(
            "smoke: measures source_chars/character, source_chars/decode, "
            "source_chars/not-scanned; bound: at most 0",
            lines,
        )
        self.assertIn(
            "module-depth: measures module_depth/bound, module_depth/move; bound: at most 2", lines,
        )
        self.assertIn(
            "clones: measures clones/clone; bound: at most 0; min_tokens at most 50", lines,
        )

    def test_standard_prints_each_check_limits_from_its_guidance(self) -> None:
        """Print every known limit with its check, one line each, from the guidance data."""
        self.write_config(
            BASE_CONFIG + '\n[checks.env-surface]\nadapter = "env_surface"\n'
        )
        result = self.run_qg("standard")
        self.assertEqual(result.returncode, 0, output(result))
        lines = result.stdout.splitlines()
        from quality_gate.guidance import load_guidance

        guidance = load_guidance(ADAPTERS)
        for identifier, adapter in (
            ("inventory", "inventory"), ("hygiene", "hygiene"),
            ("smoke", "source_chars"), ("env-surface", "env_surface"),
        ):
            with self.subTest(check=identifier):
                advice = guidance["adapters"][adapter]
                self.assertIn("limits", advice)
                limits = advice["limits"]
                self.assertTrue(limits)
                start = lines.index(f"{identifier}: {advice['principle']}")
                end = next(
                    (index for index in range(start + 1, len(lines)) if not lines[index].startswith(" ")),
                    len(lines),
                )
                self.assertEqual(
                    lines[end - len(limits) - 1:end],
                    ["  Does not see:", *(f"    - {limit}" for limit in limits)],
                )
        self.assertIn(
            "The shell analysis is static and does not cover eval, computed declare operands, "
            "or writes from printf -v.",
            result.stdout,
        )

    def test_command_standard_prints_the_standard_without_the_cli(self) -> None:
        """Print the standard directly, naming the command that renders it."""
        self.assertTrue("command_standard" in vars(checks))
        printed = io.StringIO()
        try:
            with contextlib.redirect_stdout(printed):
                code = checks.command_standard(self.repo)
        except NotImplementedError as error:
            self.fail(f"the gate cannot print its standard: {error}")
        self.assertEqual(code, 0)
        self.assertIn("smoke: measures source_chars/character", printed.getvalue())

    def test_measures_text_and_policy_bound_name_rules_and_bounds(self) -> None:
        """Name catalog rules and policy bounds directly from their check definitions."""
        from dataclasses import replace
        from types import SimpleNamespace

        self.assertTrue("_measures_text" in vars(checks))
        self.assertTrue("_policy_bound" in vars(checks))
        try:
            self.assertEqual(checks._measures_text(ADAPTERS["clones"]), "clones/clone")
            self.assertEqual(
                checks._measures_text(ADAPTERS["module_depth"]),
                "module_depth/bound, module_depth/move",
            )
            lowered = fixture_check("module-depth", "module_depth", threshold=2)
            self.assertEqual(checks._policy_bound(lowered, ADAPTERS["module_depth"]), "at most 2")
            clones = fixture_check("clones", "clones", SimpleNamespace(min_tokens=50), threshold=0)
            self.assertEqual(
                checks._policy_bound(clones, ADAPTERS["clones"]), "at most 0; min_tokens at most 50",
            )
            unbounded = replace(fixture_check("smoke", "source_chars"), threshold=None)
            self.assertEqual(checks._policy_bound(unbounded, ADAPTERS["source_chars"]), "no threshold")
        except NotImplementedError as error:
            self.fail(f"check definitions do not name their measures and bounds: {error}")

    def test_finding_lines_and_json_name_kind_and_subject(self) -> None:
        from quality_gate.gate_result import CheckRun
        from quality_gate.source_chars import _not_scanned_finding

        finding = _not_scanned_finding("pkg/mod.py")
        errors = io.StringIO()
        with contextlib.redirect_stderr(errors):
            result, failure = CheckRun(fixture_check(), "check").evaluate([finding])
        self.assertEqual(errors.getvalue(), "")
        assert result is not None, failure
        row = result.findings[0].to_json()
        self.assertEqual(row["kind"], "not-scanned")
        self.assertEqual(row["subject"], finding.subject)
        self.assertEqual(row["rule"], "source_chars/not-scanned")
        self.assertEqual(row["value"], 1)
        self.assertEqual(row["threshold"], 0)

    def assert_report_guidance(self, document: dict[str, object]) -> dict[str, object]:
        """Check that guidance covers every adapter represented in the report."""
        self.assertIn("guidance", document)
        guidance = report_object(document, "guidance")
        general = report_object(guidance, "general")
        self.assertEqual(set(general), {"order", "principles", "refused", "limits"})
        self.assertEqual(
            set(report_object(guidance, "adapters")),
            {row["adapter"] for row in report_rows(document, "checks")},
        )
        return guidance

    def test_run_and_snapshot_include_guidance_for_each_check_adapter(self) -> None:
        """Project and validate the run's complete set of adapter guidance."""
        snapshot = self.base / "map.json"
        result, document = self.run_json("--map", str(snapshot))
        self.assertEqual(result.returncode, 0, output(result))
        guidance = self.assert_report_guidance(document)
        projected = report_object(json.loads(snapshot.read_text(encoding="utf-8")))
        self.assertEqual(self.assert_report_guidance(projected), guidance)
        self.assertNotIn("Never:", result.stderr)

        from quality_gate.guidance import validate_field

        saved = {key: value for key, value in document.items() if key != "guidance"}
        error_with_null = {**saved, "decision": "error", "guidance": None}
        with self.assertRaisesRegex(ValueError, "guidance"):
            validate_field(mapping(load_json(json.dumps(error_with_null)), "check result"))

        for malformed, expected in (
            (saved, "guidance"),
            ({**saved, "guidance": {**guidance, "general": {"order": []}}}, "general.order"),
            ({**saved, "guidance": {**guidance, "adapters": {}}}, "adapters."),
        ):
            with self.subTest(expected=expected), self.assertRaisesRegex(ValueError, expected):
                self.project_report(malformed)
        self.assertNotIn("guidance", self.project_report({**saved, "decision": "error"}))

        survey = self.base / "survey.json"
        result = self.run_qg("survey", "--map", str(survey))
        self.assertEqual(result.returncode, 0, output(result))
        self.assert_report_guidance(report_object(json.loads(survey.read_text(encoding="utf-8"))))

    def project_report(self, document: dict[str, object]) -> JsonObject:
        """Project a supplied run document through the saved-result boundary."""
        return gate_result.project_repository_map(
            json.dumps(document), checks.DECISION_MESSAGES, adapters=ADAPTERS,
        )

    def assert_registration_refuses(self, defect: Mapping[str, object], expected: str) -> None:
        """Register a descriptor whose guidance carries DEFECT and require a refusal naming it."""
        from dataclasses import replace

        descriptor = replace(ADAPTERS["source_chars"], name="guidance-fixture")
        vars(descriptor)["guidance"] = {
            **descriptor.guidance, **defect,
        }
        with mock.patch.dict(ADAPTERS):
            with self.assertRaisesRegex(ValueError, f"guidance-fixture.*{expected}"):
                adapters._register_adapter(descriptor)
            self.assertNotIn(descriptor.name, ADAPTERS)

    def test_registration_refuses_gaming_advice_naming_the_adapter(self) -> None:
        """Refuse a descriptor whose principle or fixes pass a check without fixing its finding."""
        for remedy in (
            "Add a baseline entry.", "Raise the threshold.", "Suppress the finding.",
            "Exclude the file.", "Reclassify the input.", "Fragment the code.", "Skip the case.",
            "Write a test only to satisfy the rule.",
        ):
            for defect in ({"principle": remedy}, {"fixes": ("Fix the cause.", remedy)}):
                with self.subTest(defect=defect):
                    self.assert_registration_refuses(
                        defect, f"expected a remedy that fixes the finding, got '{remedy}'",
                    )

    def test_registration_refuses_incomplete_guidance_naming_the_adapter(self) -> None:
        """Refuse a descriptor with an empty, mistyped or unknown guidance field."""
        for defect, expected in (
            ({"principle": ""}, "guidance.principle"),
            ({"fixes": ()}, "guidance.fixes"),
            ({"fixes": (" ",)}, r"guidance.fixes\[0\]"),
            ({"refused": (1,)}, "guidance.refused"),
            ({"unexpected": True}, "guidance.unexpected"),
        ):
            with self.subTest(expected=expected):
                self.assert_registration_refuses(defect, expected)

    def test_the_gate_refuses_gaming_advice_in_its_general_and_built_in_guidance(self) -> None:
        """Run a copy of the gate whose own general or built-in guidance advises fragmenting code."""
        gate = self.fixture_gate()
        command = [*self.python_prefix(), str(gate / "qg.py"),
                   *self.gate_arguments(("check",), repo=None, include_repo=True)]
        for text in (
            "Simpler wins, all else equal: removing code with equal results is a keep.",
            "Delete files the repository does not need.",
            "Delete accidental, obsolete or generated files that can be reproduced.",
        ):
            with self.subTest(text=text):
                [owner] = [
                    path for path in (gate / "quality_gate").glob("guidance.*")
                    if text in path.read_text(encoding="utf-8")
                ]
                original = owner.read_text(encoding="utf-8")
                owner.write_text(original.replace(text, "Fragment the code."), encoding="utf-8")
                result = subprocess.run(
                    command, cwd=self.repo, env=self.env(), capture_output=True, text=True,
                )
                owner.write_text(original, encoding="utf-8")
                self.assertNotEqual(result.returncode, 0, output(result))
                self.assertIn(
                    "expected a remedy that fixes the finding, got 'Fragment the code.'", result.stderr,
                )
