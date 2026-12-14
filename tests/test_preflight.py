"""Exercise preflight selection, reporting, and verdicts."""
from __future__ import annotations

import contextlib
import dataclasses
import hashlib
import json
import re
import tempfile
import unittest
from collections.abc import Callable
from pathlib import Path
from unittest import mock

import support_gate_delta
import support_trust
from support import (
    BASE_CONFIG, baseline_text, fixture_check, output, report_array, report_rows, report_text, report_value,
    stub_check_result,
)
from support_gate_delta import (
    CHARACTERS, CONFIG, CRAP, EXPECTED_CASES, UNITTEST_COMMAND, _CheckRun, gate_inputs_in, suite_policy,
)

from quality_gate import adapter_core, adapters, checks, module_graph
from quality_gate.graph_evidence import Extraction, ReaderRefusal

__all__ = ()

COVERED = ["inventory", "hygiene", "chars", "tests"]
NO_GRAPH = "the policy has no module graph check that a preflight runs"
ESCAPE = chr(27)
FILE_LOCAL = {
    "comments": ("", "# note\n"),
    "names": ('\n[names]\nbanned = ["x"]\nmin_length = 1\n', "x = 2\n"),
    "source_chars": ("", f'mark = "{ESCAPE}"\n'),
    "swallowed_errors": ("", "try:\n    pass\nexcept Exception:\n    pass\n"),
    "untyped_interior": (
        'boundary = ["pkg/__init__.py"]\nsources = ["json.loads"]\n',
        "def read(item: object) -> int:\n    return 1\n",
    ),
}


class PreflightTests(support_gate_delta.GateDeltaCase):
    def _preflight(self) -> _CheckRun:
        return self.delta.run_gate("--preflight", "--diff-base", self.delta.revision)

    def test_preflight_decision_is_preflight_when_every_covered_check_passes(self) -> None:
        self.delta.verify_base()
        self.add_file("pkg/b.py", "import pkg.a\nvalue = 2\n")
        result, document = self._preflight()
        self.assertEqual(result.returncode, 0, output(result))
        self.assertIn("check: preflight passed", result.stderr)
        self.assertEqual(document["scope"], "preflight")
        self.assertEqual(document["decision"], "preflight")
        self.assertEqual(document["state"], "preflight")
        self.assertEqual(document["changed_paths"], ["pkg/b.py"])
        self.assertNotIn("selected", document)
        self.assertEqual([row["id"] for row in report_rows(document, "checks")], COVERED)

    def test_preflight_never_reports_accepted(self) -> None:
        full_document = self.delta.verify_base()
        self.assertEqual(full_document["decision"], "accepted")
        result, document = self._preflight()
        self.assertEqual(result.returncode, 0, output(result))
        self.assertEqual(document["decision"], "preflight")
        self.assertNotIn(document["decision"], {"accepted", "accepted_with_exceptions"})
        self.assertNotIn(document["state"], {"accepted", "accepted_with_exceptions"})

    def test_preflight_rejects_a_static_failure_the_full_run_rejects(self) -> None:
        self.delta.verify_base()
        self.add_file("pkg/b.py", "import pkg.a\n# " + chr(27) + "\n")
        full, full_document = self.delta.run_gate("--full", "--diff-base", self.delta.revision)
        result, document = self._preflight()
        self.assertEqual((full.returncode, full_document["decision"]), (1, "rejected"), output(full))
        self.assertEqual((result.returncode, document["decision"]), (1, "rejected"), output(result))
        self.assertEqual(
            [row["subject"] for row in report_rows(self.check_by_id(document, "chars"), "findings")],
            [row["subject"] for row in report_rows(self.check_by_id(full_document, "chars"), "findings")],
        )
        self.assertEqual(
            [row["subject"] for row in report_rows(self.check_by_id(document, "chars"), "findings")],
            ["pkg/b.py:U+001B"],
        )

    def test_preflight_names_every_check_it_did_not_run(self) -> None:
        policy = CONFIG.replace('"lint", "tests", "chars"', '"lint", "tests", "chars", "crap"')
        self.write_config(policy + CRAP)
        self.delta.verify_base()
        result, document = self._preflight()
        self.assertEqual(result.returncode, 0, output(result))
        self.assertEqual([row["id"] for row in report_rows(document, "checks")], COVERED)
        self.assertEqual(document["preflight"], {
            "not_covered": [
                {"id": "lint", "reason": "runs a test suite"},
                {"id": "crap", "reason": "requires suite evidence"},
            ],
            "changed_only": ["chars"],
            "widened": [{"id": "tests", "reason": NO_GRAPH}],
            "selected": [],
        })

    def test_preflight_without_diff_base_is_a_usage_error(self) -> None:
        self.delta.verify_base()
        result = self.run_qg("check", "--preflight")
        text = output(result)
        self.assertEqual(result.returncode, 2, text)
        self.assertIn("--preflight", text)
        self.assertIn("--diff-base", text)
        self.assertNotIn("check: inventory", text)
        json_result, document = self.delta.run_gate("--preflight")
        self.assertEqual(json_result.returncode, 2, output(json_result))
        self.assertEqual((document["decision"], document["scope"]), ("error", "preflight"))
        self.assertIn("--diff-base", str(document["error"]))
        self.assertNotIn("preflight", document)

    def test_preflight_excludes_base_full_only_prune_and_record(self) -> None:
        self.delta.verify_base()
        cases = (
            ("--base", ("--base", self.delta.revision)),
            ("--full", ("--full",)),
            ("--only", ("--only", "chars")),
        )
        for flag, extra in cases:
            with self.subTest(flag=flag):
                result = self.run_qg("check", "--preflight", "--diff-base", self.delta.revision, *extra)
                text = output(result)
                self.assertEqual(result.returncode, 2, text)
                self.assertIn(f"--preflight: cannot be combined with {flag}", text)
                self.assertNotIn("check: inventory", text)

    def _file_local_policy(self, names: list[str]) -> str:
        policy = CONFIG.replace('"lint", "tests", "chars"', '"lint", "tests", "chars", '
                                + ", ".join(f'"local-{name}"' for name in names))
        return policy + "".join(
            f'\n[checks.local-{name}]\nadapter = "{name}"\nenforcement = "enforced"\n'
            + FILE_LOCAL[name][0]
            for name in names
        )

    def test_file_local_checks_measure_only_changed_files_in_preflight(self) -> None:
        names = sorted(name for name, descriptor in adapters.ADAPTERS.items() if descriptor.file_local)
        self.assertTrue(names)
        trigger = "".join(FILE_LOCAL[name][1] for name in names)
        self.write_config(self._file_local_policy(names))
        self.add_file("pkg/a.py", "value = 1\n" + trigger)
        self.commit_all()
        self.delta.revision = self.git("rev-parse", "HEAD").stdout.strip()
        self.add_file("pkg/b.py", "import pkg.a\n" + trigger)
        full, full_document = self.delta.run_gate("--full", "--diff-base", self.delta.revision)
        result, document = self._preflight()
        self.assertEqual(full.returncode, 1, output(full))
        self.assertEqual(result.returncode, 1, output(result))
        local = [f"local-{name}" for name in names]
        self.assertEqual(report_value(document, "preflight", "changed_only"), ["chars", *local])
        for name in names:
            with self.subTest(adapter=name):
                check_id = f"local-{name}"
                whole = [row for row in report_rows(self.check_by_id(full_document, check_id), "findings")
                         if str(row["subject"]).startswith("pkg/")]
                measured = report_rows(self.check_by_id(document, check_id), "findings")
                self.assertTrue(any(str(row["subject"]).startswith("pkg/a.py") for row in whole), whole)
                self.assertTrue(any(str(row["subject"]).startswith("pkg/b.py") for row in whole), whole)
                self.assertTrue(measured)
                self.assertEqual(
                    measured, [row for row in whole if str(row["subject"]).startswith("pkg/b.py")],
                )

    def test_file_local_with_needs_suite_is_refused(self) -> None:
        source = adapters.ADAPTERS["source_chars"]
        cases = (
            dataclasses.replace(source, name="file-local-runs-suite", runs_suite=True),
            dataclasses.replace(source, name="file-local-requires-tests", requires_tests=True),
            dataclasses.replace(source, name="file-local-requires-adapter", requires_adapter="tests"),
        )
        for descriptor in cases:
            with self.subTest(adapter=descriptor.name):
                with self.assertRaises(ValueError) as caught:
                    adapter_core.register_adapter(descriptor)
                self.assertIn(descriptor.name, str(caught.exception))
                self.assertIn("file_local", str(caught.exception))
                self.assertNotIn(descriptor.name, adapters.ADAPTERS)


class FileLocalWideningTests(support_gate_delta.GateDeltaCase):
    def test_file_local_check_widens_for_shared_inputs(self) -> None:
        content = {
            "quality-gate.toml": CONFIG + '''
[[rule]]
pattern = "gate/quality_gate/*.py"
class = "source"
reason = "Gate source"

[[rule]]
pattern = "gate/notes.txt"
class = "data"
reason = "Gate notes"
''',
            "gate/tools.lock.toml": "schema = 1\n",
            "gate/quality_gate/source_chars.py": "value = 1\n",
            "gate/notes.txt": "notes\n",
        }
        for path, source in content.items():
            self.add_file(path, source)
        base = self._commit()
        gate = self.repo / "gate"
        input_kinds = ("policy file", "tool lock", "gate source", "gate checkout")
        for kind, path in zip(input_kinds, content, strict=True):
            with self.subTest(path=path):
                self.git("reset", "-q", "--hard", base)
                self.add_file(path, content[path] + "\n")
                with gate_inputs_in(gate, gate / "tools.lock.toml"):
                    completed, document = self.delta.run_gate("--preflight", "--diff-base", base)
                self.assertEqual(completed.returncode, 0, output(completed))
                self.assertNotIn("chars", report_array(document, "preflight", "changed_only"))
                widened = {row["id"]: report_text(row, "reason")
                           for row in report_rows(document, "preflight", "widened")}
                self.assertIn(f"the {kind} {path} changed", widened["chars"])

    def _policy(self) -> str:
        return (CONFIG.split("[checks.chars]", 1)[0] + CHARACTERS + "[checks.tests]"
                + CONFIG.split("[checks.tests]", 1)[1]
                + '\n[classes.gate]\ncode = false\ndescription = "Gate copy"\n'
                + '\n[[rule]]\npattern = "gate/*"\nclass = "gate"\nreason = "Gate copy"\n')

    def _baseline(self, expires: str) -> str:
        entry = {"subject": "pkg/a.py:U+001B", "bound": 1, "reason": "fixture", "expires": expires}
        return baseline_text([entry], check="chars", metric_version="source-chars/1")

    def _commit(self) -> str:
        self.commit_all()
        return self.git("rev-parse", "HEAD").stdout.strip()

    def test_file_local_check_widens_with_reason(self) -> None:
        gate = self.repo / "gate"
        self.add_file("gate/tools.lock.toml", "schema = 1\n")
        self.add_file("gate/quality_gate/source_chars.py", "value = 1\n")
        self.add_file("gate/notes.txt", "notes\n")
        self.write_config(self._policy())
        self.add_file("pkg/a.py", f"value = 1\nmark = '{ESCAPE}'\n")
        self.add_file("character-baseline.toml", self._baseline("2999-01-01"))
        base = self._commit()

        def append(relative: str) -> None:
            with (self.repo / relative).open("a", encoding="utf-8") as stream:
                stream.write("\n")

        def rebase(baseline: str) -> None:
            self.add_file("character-baseline.toml", baseline)
            self.delta.revision = self._commit()
            self.add_file("pkg/b.py", "import pkg.a\nvalue = 3\n")

        def expire() -> None:
            rebase(self._baseline("2020-01-01"))

        def unreadable() -> None:
            rebase("schema = [\n")

        def link_baseline() -> None:
            (self.repo / "character-baseline.toml").unlink()
            self.add_file("baselines/chars.toml", self._baseline("2999-01-01"))
            self.add_file("baselines/other.toml", self._baseline("2999-01-01"))
            (self.repo / "character-baseline.toml").symlink_to("baselines/chars.toml")
            self.delta.revision = self._commit()

        def retarget() -> None:
            link_baseline()
            (self.repo / "character-baseline.toml").unlink()
            (self.repo / "character-baseline.toml").symlink_to("baselines/other.toml")

        def change_target() -> None:
            link_baseline()
            append("baselines/chars.toml")

        cases: tuple[tuple[str, Callable[[], None], str], ...] = (
            ("policy", lambda: append("quality-gate.toml"), "the policy file quality-gate.toml changed"),
            ("lock", lambda: append("gate/tools.lock.toml"), "the tool lock gate/tools.lock.toml changed"),
            ("source", lambda: append("gate/quality_gate/source_chars.py"),
             "the gate source gate/quality_gate/source_chars.py changed"),
            ("baseline", lambda: append("character-baseline.toml"),
             "its baseline character-baseline.toml changed"),
            ("expired", expire, "its baseline entry pkg/a.py:U+001B expired on 2020-01-01"),
            ("checkout", lambda: append("gate/notes.txt"), "the gate checkout gate/notes.txt changed"),
            ("unreadable", unreadable, "its baseline could not be read: "),
            ("retargeted link", retarget, "its baseline character-baseline.toml changed"),
            ("link target", change_target, "its baseline baselines/chars.toml changed"),
        )
        for name, change, reason in cases:
            with self.subTest(condition=name):
                self.git("reset", "-q", "--hard", base)
                self.delta.revision = base
                change()
                with gate_inputs_in(gate, gate / "tools.lock.toml"):
                    result, document = self.delta.run_gate("--preflight", "--diff-base", self.delta.revision)
                self.assertIn("preflight", document, output(result))
                self.assertNotIn("chars", report_array(document, "preflight", "changed_only"))
                rows = report_rows(document, "preflight", "widened")
                widened, = [row for row in rows if row["id"] == "chars"]
                self.assertIn(reason, report_text(widened, "reason"))


UNSELECTABLE_SCRIPT = (
    "import sys\nimport unittest\n\nsys.path.insert(0, '.')\n"
    "run = unittest.main(module=None, argv=['run', 'discover', '-s', 'tests'], exit=False)\n"
    "sys.exit(not run.result.wasSuccessful())\n"
)
THROUGH = "test_through.Through.test_through"
EMPTY = "no test file imports the change: no test ran"
UNRESOLVED = "import runpy\n\n\ndef load(name):\n    return runpy.run_path(name)\n\n\nvalue = 4\n"


def _reader_refusal() -> contextlib.AbstractContextManager[object]:
    read_graph = module_graph.read_graph

    def refused(
        context: adapter_core.AdapterContext, sources: dict[str, str], execution: module_graph.GraphExecution,
    ) -> Extraction:
        extraction = read_graph(context, sources, execution)
        extraction.evidence.reader_refusals.append(
            ReaderRefusal(file="pkg/a.py", line=1, message="unreadable", kind="reader", stage="reader"),
        )
        return extraction
    return mock.patch.object(module_graph, "read_graph", side_effect=refused)


class SuiteSelectionTests(support_gate_delta.GateDeltaCase):
    def _preflight(self) -> _CheckRun:
        return self.delta.run_gate("--preflight", "--diff-base", self.delta.revision)

    def _ran(self, document: dict[str, object]) -> list[str]:
        rows = report_rows(self.check_by_id(document, "tests"), "test_results")
        return sorted(str(row["id"]) for row in rows)

    def test_preflight_runs_only_tests_that_import_the_change(self) -> None:
        self.delta.seed_suite_selection(suite_policy())
        base = self.delta.revision
        for runner, policy in (("shards", suite_policy()), ("unittest", suite_policy(run=UNITTEST_COMMAND))):
            with self.subTest(runner=runner):
                self.git("reset", "-q", "--hard", base)
                self.write_config(policy)
                self.git("commit", "-q", "--allow-empty", "-am", runner)
                self.delta.revision = self.git("rev-parse", "HEAD").stdout.strip()
                self.add_file("pkg/a.py", "value = 1\nother = 2\n")
                result, document = self._preflight()
                self.assertEqual(result.returncode, 0, output(result))
                self.assertEqual(self.check_by_id(document, "tests")["outcome"], "pass")
                self.assertEqual(self._ran(document), [THROUGH])
                self.assertEqual(report_value(document, "preflight", "selected"), [
                    {"id": "tests", "files": ["tests/test_through.py"]},
                ])
                self.assertEqual(report_value(document, "preflight", "widened"), [])
                self.assertEqual(report_value(document, "preflight", "not_covered"), [
                    {"id": "lint", "reason": "runs a test suite"},
                ])

    def test_preflight_selection_is_empty_when_no_test_imports_the_change(self) -> None:
        self.delta.seed_suite_selection(suite_policy())
        self.add_file("pkg/d.py", "value = 5\n")
        result, document = self._preflight()
        self.assertEqual(result.returncode, 0, output(result))
        tests = self.check_by_id(document, "tests")
        self.assertEqual(tests["outcome"], "pass")
        self.assertIn(EMPTY, report_text(tests, "reason"))
        self.assertIn(EMPTY, result.stderr)
        self.assertNotIn("zero tests is not a pass", result.stderr)
        selected = report_value(document, "preflight", "selected")
        self.assertEqual(selected, [{"id": "tests", "files": []}])

    def test_preflight_suite_widens_with_reason(self) -> None:
        gate = self.repo / "gate"
        self.add_file("gate/tools.lock", "schema = 1\n")
        self.add_file("gate/quality_gate/notes.txt", "notes\n")
        self.add_file("gate/notes.txt", "notes\n")
        gate_class = ('\n[classes.gate]\ncode = false\ndescription = "Gate copy"\n'
                      '\n[[rule]]\npattern = "gate/*"\nclass = "gate"\nreason = "Gate copy"\n')
        self.delta.seed_suite_selection(suite_policy(run=UNITTEST_COMMAND) + gate_class)
        base = self.delta.revision

        def append(relative: str) -> None:
            with (self.repo / relative).open("a", encoding="utf-8") as stream:
                stream.write("\n")

        def repolicy(policy: str, *files: tuple[str, str]) -> Callable[[], None]:
            def change() -> None:
                self.write_config(policy + gate_class)
                for relative, text in files:
                    self.add_file(relative, text)
                self.commit_all()
                self.delta.revision = self.git("rev-parse", "HEAD").stdout.strip()
                append("pkg/a.py")
            return change

        unselectable = suite_policy(run='["{python}", "tests/run_suite.py"]')
        cases: tuple[tuple[str, Callable[[], object], str], ...] = (
            ("no module graph check", repolicy(suite_policy(run=UNITTEST_COMMAND, graph=False)), NO_GRAPH),
            ("graph ordered after the suite", repolicy(suite_policy(run=UNITTEST_COMMAND, graph_last=True)),
             "the policy orders the module graph check graph after tests"),
            ("runner cannot select", repolicy(unselectable, ("tests/run_suite.py", UNSELECTABLE_SCRIPT)),
             "the suite command cannot select files: "),
            ("failed extraction", lambda: self.add_file("pkg/a/__init__.py", ""),
             "the module graph check graph did not extract the graph: "),
            ("unresolved import", lambda: self.add_file("pkg/d.py", UNRESOLVED),
             "the module graph check graph has unresolved imports or reader refusals"),
            ("reader refusal", lambda: append("pkg/a.py"),
             "the module graph check graph has unresolved imports or reader refusals"),
            ("not a module", lambda: append("README.md"),
             "changed path README.md is not a module in the graph"),
            ("deleted", lambda: (self.repo / "pkg/d.py").unlink(), "changed path pkg/d.py no longer exists"),
            ("policy", lambda: append("quality-gate.toml"), "the policy file quality-gate.toml changed"),
            ("lock", lambda: append("gate/tools.lock"), "the tool lock gate/tools.lock changed"),
            ("source", lambda: append("gate/quality_gate/notes.txt"),
             "the gate source gate/quality_gate/notes.txt changed"),
            ("checkout", lambda: append("gate/notes.txt"), "the gate checkout gate/notes.txt changed"),
        )
        for name, change, reason in cases:
            with self.subTest(condition=name):
                self.git("reset", "-q", "--hard", base)
                self.git("clean", "-q", "-fd")
                self.delta.revision = base
                change()
                refusal = _reader_refusal() if name == "reader refusal" else contextlib.nullcontext()
                with gate_inputs_in(gate, gate / "tools.lock"), refusal:
                    result, document = self._preflight()
                self.assertIn("preflight", document, output(result))
                tests = self.check_by_id(document, "tests")
                measurement: dict[str, object] = {"tests": 2, "coverage_mode": "line"}
                if name == "runner cannot select":
                    measurement["missing_readers"] = [
                        {"language": "python", "driver": "test assertions", "paths": []}
                    ]
                self.assertEqual(
                    tests.get("measurement"), measurement, output(result),
                )
                self.assertEqual(report_value(document, "preflight", "selected"), [])
                rows = report_rows(document, "preflight", "widened")
                widened, = [row for row in rows if row["id"] == "tests"]
                self.assertIn(reason, report_text(widened, "reason"))

    def test_preflight_selected_failure_is_rejected(self) -> None:
        self.delta.seed_suite_selection(suite_policy())
        self.add_file("pkg/a.py", "value = 2\n")
        runs = {scope: self.delta.run_gate(scope, "--diff-base", self.delta.revision)
                for scope in ("--full", "--preflight")}
        for scope, (result, document) in runs.items():
            with self.subTest(scope=scope):
                self.assertEqual((result.returncode, document["decision"]), (1, "rejected"), output(result))
                self.assertEqual(self.check_by_id(document, "tests")["outcome"], "fail")
        self.assertEqual(self._ran(runs["--preflight"][1]), [THROUGH])


DELTA_CASES = Path(__file__).parents[1] / "docs" / "GATE-DELTA-CASES.md"
ANSWER = "Preflight answer"
KINDS = {"Caught": 2, "Not caught": 0}


def _preflight_answers() -> dict[str, tuple[str, list[str]]]:
    lines = DELTA_CASES.read_text(encoding="utf-8").splitlines()
    header, _, *rows = [
        [cell.strip().strip("`").strip() for cell in line.strip().strip("|").split("|")]
        for line in lines if line.strip().startswith("|")
    ]
    if ANSWER not in header:
        raise AssertionError(
            f"{DELTA_CASES.name}: the case table has no {ANSWER!r} column; its columns are {header}",
        )
    column = header.index(ANSWER)
    answers: dict[str, tuple[str, list[str]]] = {}
    for row in rows:
        case = row[0]
        if case in answers:
            raise AssertionError(f"{DELTA_CASES.name}: row {case!r} appears twice; expected one row per case")
        kind, _, rest = row[column].partition(":")
        names = re.findall(r"`([^`]+)`", rest) if kind == "Caught" else []
        if kind not in KINDS or not rest.strip() or len(names) < KINDS[kind]:
            raise AssertionError(
                f"{DELTA_CASES.name}: row {case!r} needs `Caught:` with a quoted check and finding, or "
                f"`Not caught:` with a reason; got {row[column]!r}",
            )
        answers[case] = (kind, names)
    return answers


def _finding_text(row: dict[str, object]) -> str:
    measurement = row.get("measurement")
    fields = [*row.items(), *(measurement.items() if isinstance(measurement, dict) else ())]
    return "\n".join(f"{key}: {json.dumps(value, ensure_ascii=False)}" for key, value in fields)


def _caught(document: dict[str, object], check_id: str, *terms: str) -> bool:
    check = next(row for row in report_rows(document, "checks") if row["id"] == check_id)
    rows = report_rows(check, "findings")
    blocking = [_finding_text(row) for row in rows if row["blocking"]]
    texts = blocking if rows else [report_text(check, "reason")]
    return check["outcome"] == "fail" and any(all(term in text for term in terms) for text in texts)


class DeltaCasePreflightTests(support_gate_delta.GateDeltaCase):
    def _fresh_workspace(self) -> None:
        workspace = tempfile.TemporaryDirectory(prefix="qg-case-")
        self.addCleanup(workspace.cleanup)
        self._create_workspace(Path(workspace.name))
        self._prepare_repo()
        self.use_tool_cache(self.delta.tools_dir)

    def test_every_delta_case_has_a_tested_preflight_answer(self) -> None:
        answers = _preflight_answers()
        self.assertEqual(set(answers), EXPECTED_CASES)
        for case, (kind, names) in sorted(answers.items()):
            with self.subTest(case=case):
                self._fresh_workspace()
                result, document = self.delta.seed(case)("--preflight", "--diff-base", self.delta.revision)
                verdict = (result.returncode, document["scope"], document["decision"])
                if kind == "Not caught":
                    self.assertEqual(verdict, (0, "preflight", "preflight"), output(result))
                    continue
                self.assertEqual(verdict, (1, "preflight", "rejected"), output(result))
                self.assertTrue(_caught(document, *names), f"{case}: no blocking finding {names}")


class GraphReachTests(unittest.TestCase):
    def test_graph_reach_names_gaps_and_transitive_importers(self) -> None:
        def reach(measurement: dict[str, object], reason: str | None = None) -> checks._GraphReach:
            result = stub_check_result(fixture_check("graph"), 1, measurement=measurement)
            return checks._GraphReach("graph", {"graph": dataclasses.replace(result, reason=reason)})

        here = Path(__file__)
        graph: dict[str, object] = {
            "modules": ["pkg/a.py", "pkg/b.py", "tests/test_b.py", "tests/test_c.py"],
            "edges": [
                {"source": "pkg/b.py", "target": "pkg/a.py"},
                {"source": "tests/test_b.py", "target": "pkg/b.py"},
            ],
            "unresolved": [],
            "reader_refusals": [],
        }
        complete = reach(graph)
        self.assertEqual(complete.gaps(here.parent, frozenset({"pkg/a.py"})), [])
        reached = {"pkg/a.py", "pkg/b.py", "tests/test_b.py"}
        self.assertEqual(complete.reached(frozenset({"pkg/a.py"})), reached)
        self.assertEqual(complete.missing(here.parent, frozenset({here.name, "gone.py"})), [
            "changed path gone.py no longer exists",
            f"changed path {here.name} is not a module in the graph",
        ])
        self.assertEqual(reach({}, "parse failed").gaps(here.parent, frozenset()), [
            "the module graph check graph did not extract the graph: parse failed",
        ])
        self.assertEqual(reach({**graph, "reader_refusals": ["pkg/c.py"]}).gaps(here.parent, frozenset()), [
            "the module graph check graph has unresolved imports or reader refusals",
        ])


class TrustedPreflightTests(support_trust.TrustCase):
    def test_trusted_preflight_uses_the_trusted_policy_when_the_candidate_weakens_it(self) -> None:
        config = BASE_CONFIG.replace('checks = ["smoke"]', 'checks = ["smoke", "chars"]') + (
            '\n[checks.chars]\nadapter = "source_chars"\nenforcement = "enforced"\nscope = "all"\n'
        )
        self.write_config(config)
        revision = self.directory_revision()
        base_sha = self.git("rev-parse", "HEAD").stdout.strip()
        trusted_sha = hashlib.sha256((Path(revision) / "quality-gate.toml").read_bytes()).hexdigest()
        self.add_file("a.py", "value = 1  # " + chr(27) + "\n")
        enforced = 'enforcement = "enforced"\nscope = "all"'
        self.write_config(config.replace(enforced, 'enforcement = "advisory"\nscope = "all"'))

        untrusted, untrusted_document = self.run_json("--preflight", "--diff-base", base_sha)
        self.assertEqual(untrusted.returncode, 0, output(untrusted))
        self.assertEqual(untrusted_document["decision"], "preflight")
        self.assertEqual(self.check_by_id(untrusted_document, "chars")["enforcement"], "advisory")

        result, document = self.trust_json(revision, "--preflight", "--diff-base", base_sha)
        self.assertEqual(result.returncode, 1, output(result))
        self.assertEqual((document["schema"], document["scope"]), (4, "preflight"))
        self.assertEqual(document["decision"], "blocked")
        self.assertEqual(document["policy_sha256"], trusted_sha)
        self.assertEqual(self.protected(document, "quality-gate.toml")["status"], "blocked")
        chars = self.check_by_id(document, "chars")
        self.assertEqual(
            (chars["enforcement"], chars["outcome"], chars["satisfied"]), ("enforced", "fail", False),
        )
        self.assertEqual(
            document["preflight"], {
                "not_covered": [{"id": "smoke", "reason": "runs a test suite"}],
                "changed_only": ["chars"],
                "widened": [],
                "selected": [],
            },
        )
