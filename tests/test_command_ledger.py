"""Exercise the command question ledger and in-run answer sharing through the gate."""
from __future__ import annotations

import base64
import dataclasses
import os
import re
import importlib
import importlib.util
import shlex
import subprocess
import time
import unittest
from collections.abc import Callable
from pathlib import Path
from unittest import mock

from support import (
    FixtureCase, output, report_field, report_object, report_rows, report_strings,
    stub_check_result,
)

from quality_gate import adapter_core, adapters, checks, policy, runner
from quality_gate.adapter_core import AdapterContext
from quality_gate.gate_result import CheckResult
from quality_gate.json_input import JsonObject

__all__ = ()

_REAL_MONOTONIC = time.monotonic
_ADAPTER = "command-ledger-fixture"


def _parse(raw: policy.RawTable, _root: Path | None, path: Path, key: str) -> policy.ParsedSpec:
    return policy.ParsedSpec(None, "command-ledger-fixture/1", ("static",), threshold=0)


def _descriptor(execute: Callable[[AdapterContext], CheckResult]) -> adapters.AdapterDescriptor:
    return dataclasses.replace(
        adapters.ADAPTERS["source_chars"],
        name=_ADAPTER,
        keys=(),
        parse=_parse,
        run=execute,
        profile_rule=adapter_core.ProfileRule(required=False, repository_wide=True),
        runs_suite=False,
        budget=None,
        layer=None,
        full_measurement_reason=None,
        can_skip_empty_selection=None,
        location_coverage="none",
        subject_noun="",
        failure_wording="metric",
        file_local=False,
    )


def _config(*names: str) -> str:
    return "schema = 2\n\n" + "".join(
        f'[checks.{name}]\nadapter = "{_ADAPTER}"\n' for name in names
    )


class CommandLedgerTests(FixtureCase):
    def _run_at_real_clock(
        self, descriptor: adapters.AdapterDescriptor, *names: str,
    ) -> tuple[subprocess.CompletedProcess[str], dict[str, object]]:
        with (
            mock.patch.dict(adapters.ADAPTERS, {_ADAPTER: descriptor}),
            mock.patch.object(time, "monotonic", _REAL_MONOTONIC),
        ):
            return self.run_json("--only", *names)

    def test_report_lists_repeated_questions_costs_checks_and_the_costliest_ten(self) -> None:
        def run(context: AdapterContext) -> CheckResult:
            if context.check.id == "alpha":
                for index in range(12):
                    command = ["sh", "-c", f"sleep 0.001; echo {index}"]
                    for _ in range(2):
                        runner.run(command, limits=runner.RunLimits(budget_seconds=10))
            runner.run(
                ["sh", "-c", "sleep 0.02; echo shared"],
                limits=runner.RunLimits(budget_seconds=10),
            )
            return stub_check_result(context.check, 1)

        self.write_config(_config("alpha", "beta"))
        self.commit_all()
        result, document = self._run_at_real_clock(_descriptor(run), "alpha", "beta")
        self.assertEqual(result.returncode, 0, output(result))
        self.assertIn("commands", document)
        commands = report_object(document, "commands")
        repeated = report_rows(commands, "repeated")
        self.assertEqual(len(repeated), 10)
        self.assertTrue(all(report_field(row, int, "count") == 2 for row in repeated))
        shared, = [
            row for row in repeated
            if report_strings(row, "arguments") == ["-c", "sleep 0.02; echo shared"]
        ]
        self.assertEqual(report_strings(shared, "checks"), ["alpha", "beta"])
        self.assertGreater(report_field(shared, float, "seconds"), 0.0)
        self.assertGreater(report_field(commands, float, "question_seconds"), 0.0)
        self.assertGreater(
            report_field(commands, float, "seconds"), report_field(commands, float, "repeated_seconds"),
        )
        self.assertGreater(report_field(commands, float, "other_seconds"), 0.0)
        self.assertAlmostEqual(
            report_field(commands, float, "repeated_seconds"),
            sum(report_field(row, float, "seconds") for row in repeated)
            + report_field(commands, float, "other_seconds"),
            places=5,
        )
        self.assertNotIn("sleep", result.stderr)
        self.assertNotIn("repeated", result.stderr)

    def test_question_identity_distinguishes_input_manifest_tree_and_tool(self) -> None:
        def run(context: AdapterContext) -> CheckResult:
            for text in (b"one", b"two"):
                for _ in range(2):
                    runner.run(
                        ["sh", "-c", "cat"], stdin=text,
                        limits=runner.RunLimits(budget_seconds=10),
                    )
            for content in ("same", "other"):
                for _ in range(2):
                    with runner.Scratch.directory(prefix="qg-manifest-") as directory:
                        manifest = Path(directory) / "files.json"
                        manifest.write_text(content, encoding="utf-8")
                        runner.run(
                            ["sh", "-c", 'cat "$1"', "manifest", str(manifest)],
                            limits=runner.RunLimits(budget_seconds=10),
                        )
            for content in ("same", "other"):
                for _ in range(2):
                    with runner.Scratch.directory(prefix="qg-tree-") as directory:
                        (Path(directory) / "data.txt").write_text(content, encoding="utf-8")
                        runner.run(
                            ["sh", "-c", "cat data.txt"], cwd=directory,
                            limits=runner.RunLimits(budget_seconds=10),
                        )
            for content in ("#!/bin/sh\necho one\n", "#!/bin/sh\necho two\n"):
                with runner.Scratch.directory(prefix="qg-tool-") as directory:
                    tool = Path(directory) / "tool"
                    tool.write_text(content, encoding="utf-8")
                    tool.chmod(0o755)
                    for _ in range(2):
                        runner.run([str(tool)], limits=runner.RunLimits(budget_seconds=10))
            return stub_check_result(context.check, 1)

        self.write_config(_config("identity"))
        self.commit_all()
        with mock.patch.dict(adapters.ADAPTERS, {_ADAPTER: _descriptor(run)}):
            result, document = self.run_json("--only", "identity")
        self.assertEqual(result.returncode, 0, output(result))
        self.assertIn("commands", document)
        repeated = report_rows(report_object(document, "commands"), "repeated")
        stdin_rows = [
            row for row in repeated if report_strings(row, "arguments") == ["-c", "cat"]
        ]
        self.assertEqual(len(stdin_rows), 2)
        self.assertEqual(len({report_field(row, str, "input") for row in stdin_rows}), 2)
        manifest_rows = [
            row for row in repeated
            if report_strings(row, "arguments")[:2] == ["-c", 'cat "$1"']
        ]
        self.assertEqual(len(manifest_rows), 2)
        self.assertEqual(
            len({
                report_field(report_rows(row, "files")[0], str, "sha256")
                for row in manifest_rows
            }),
            2,
        )
        self.assertTrue(all(
            report_field(report_rows(row, "files")[0], str, "path").startswith(
                "<run>/qg-manifest-*/",
            )
            for row in manifest_rows
        ))
        tree_rows = [
            row for row in repeated
            if report_strings(row, "arguments") == ["-c", "cat data.txt"]
        ]
        self.assertEqual(len(tree_rows), 2)
        self.assertTrue(all(report_field(row, int, "count") == 2 for row in tree_rows))
        self.assertEqual(
            len({
                report_field(report_rows(row, "files")[0], str, "sha256")
                for row in tree_rows
            }),
            2,
        )
        self.assertTrue(all(
            report_field(row, str, "folder").startswith("<run>/qg-tree-*")
            for row in tree_rows
        ))
        tool_rows = [
            row for row in repeated
            if report_field(row, str, "program").startswith("<run>/qg-tool-*/")
            and report_strings(row, "arguments") == []
        ]
        self.assertEqual(len(tool_rows), 2)
        self.assertTrue(all(report_field(row, int, "count") == 2 for row in tool_rows))
        self.assertEqual(
            len({report_field(row, str, "tool_sha256") for row in tool_rows}), 2,
        )
        self.assertEqual(
            {report_field(row, str, "program") for row in tool_rows},
            {report_field(tool_rows[0], str, "program")},
        )

    def test_gate_check_fails_on_its_own_tree_only_when_repeats_exceed_a_tenth(self) -> None:
        def run(context: AdapterContext) -> CheckResult:
            for _ in range(2):
                runner.run(
                    ["sh", "-c", "sleep 0.03"],
                    limits=runner.RunLimits(budget_seconds=10),
                )
            return stub_check_result(context.check, 1)

        descriptor = _descriptor(run)
        self.write_config(_config("repeat"))
        self.commit_all()
        result, document = self._run_at_real_clock(descriptor, "repeat")
        self.assertEqual(result.returncode, 0, output(result))
        self.assertIn("commands", document)
        commands = report_object(document, "commands")
        repeated = report_rows(commands, "repeated")
        self.assertEqual([report_field(row, int, "count") for row in repeated], [2])
        from quality_gate import run_ledger as ledger_module

        forced = {
            "seconds": 1.0, "question_seconds": 0.0, "repeated_seconds": 0.5,
            "repeated": [], "other_seconds": 0.5,
        }
        with (
            mock.patch.object(checks, "_GATE_CHECKOUT", self.repo),
            mock.patch.object(ledger_module, "report", return_value=forced),
        ):
            rejected, rejected_document = self._run_at_real_clock(descriptor, "repeat")
        self.assertEqual(rejected.returncode, 1, output(rejected))
        self.assertEqual(rejected_document["decision"], "rejected")
        self.assertEqual(rejected_document["state"], "rejected")
        self.assertNotIn("sleep 0.03", rejected.stderr)

    def test_ledger_and_cache_helpers_keep_their_contracts(self) -> None:
        self.assertIsNotNone(importlib.util.find_spec("quality_gate.run_ledger"))
        from quality_gate import run_ledger as ledger_module

        try:
            self.assertEqual(ledger_module.report()["seconds"], 0.0)
            self.assertIsNone(ledger_module.ask(("sh",), None, None, None))
            root = self.base.resolve()
            with ledger_module.activate(root):
                self.assertFalse(ledger_module.sharing())
                with ledger_module.shared():
                    self.assertTrue(ledger_module.sharing())
                answer, lock = ledger_module.answer_paths(root, "question-key")
                self.assertEqual(ledger_module.report()["repeated"], [])
                self.assertEqual(ledger_module._active_root_or_cwd(), root)
            self.assertEqual(answer, root / "command-answers" / "question-key.json")
            self.assertEqual(lock, root / "command-answers" / "question-key.lock")
            for name, value in (("tmpabcdefgh", "tmp*"), ("qg-git-abcdefgh", "qg-git-*")):
                match = re.search(re.escape(name), name)
                assert match is not None
                self.assertEqual(ledger_module._normalize_component(match), value)
            with ledger_module.activate(root):
                script = root / "helper-tool"
                script.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
                script.chmod(0o755)
                self.assertEqual(ledger_module._tool_search_directories("sh", None), os.get_exec_path())
                self.assertEqual(
                    ledger_module._tool_search_directories("sh", {"PATH": os.get_exec_path()[0]}),
                    [os.get_exec_path()[0]],
                )
                self.assertEqual(ledger_module._tool_search_directories("./tool", None), [""])
                self.assertIsNotNone(ledger_module._resolve_tool_path("sh", None, None))
                self.assertIsNone(ledger_module._resolve_tool_path("missing-command-qg", str(root), None))
                self.assertTrue(ledger_module._resolve_folder(None).is_absolute())
                self.assertEqual(ledger_module._resolve_folder(root), root)
                self.assertTrue(ledger_module._resolve_folder("relative").is_absolute())
                self.assertEqual(ledger_module._normalize_arguments(("sh", "arg"), root), ["arg"])
                self.assertIsNotNone(ledger_module._tool_identity("sh", None, None)[0])
                self.assertIsNotNone(ledger_module._tool_identity(
                    "sh", None, {"PATH": os.pathsep.join(os.get_exec_path())},
                )[0])
                self.assertIsNone(ledger_module._tool_identity("missing-command-qg", str(root), None)[0])
                self.assertIsNotNone(ledger_module._tool_identity(str(script), str(root), Path(root))[0])
                self.assertEqual(ledger_module._normalize_text(name, root), value)
                self.assertEqual(ledger_module._normalize_text(str(root), root), "<run>")
                self.assertEqual(
                    ledger_module._normalize_text(root.parent.as_posix() + "/tmpabcdefgh/a", root),
                    ledger_module._normalize_text(root.parent.as_posix(), root) + "/tmp*/a",
                )
                self.assertEqual(ledger_module._option_candidates("--out=value"), ["--out=value", "value"])
                self.assertEqual(ledger_module._option_candidates("--flag"), ["--flag"])
                self.assertEqual(ledger_module._argument_candidates("--out=value"), ["--out=value", "value"])
                self.assertEqual(ledger_module._argument_candidates("--flag"), ["--flag"])
                self.assertEqual(ledger_module._argument_candidates("key=value"), [])
                self.assertEqual(ledger_module._argument_candidates("/abs/key=value"), ["/abs/key=value"])
                manifest = root / "manifest-file"
                manifest.write_text("input", encoding="utf-8")
                self.assertEqual(ledger_module._argument_path("", root), None)
                self.assertEqual(ledger_module._argument_path(chr(0), root), None)
                self.assertEqual(ledger_module._argument_path(str(manifest), root), str(manifest))
                self.assertEqual(ledger_module._argument_path("missing", root), None)
                self.assertEqual(
                    ledger_module._argument_paths("--out=" + str(manifest), root), [str(manifest)],
                )
                self.assertEqual(ledger_module._argument_paths("--flag", root), [])
                self.assertEqual(ledger_module._argument_paths(chr(0), root), [])
                tree = root / "tree-input"
                tree.mkdir()
                (tree / "member").write_text("member", encoding="utf-8")
                link = root / "tree-link"
                link.symlink_to("manifest-file")
                fifo = root / "tree-fifo"
                os.mkfifo(fifo)
                for entry, expected_kind in (
                    (manifest, "file"), (tree, "dir"), (link, "link"), (fifo, "nonregular"),
                ):
                    line, _size = ledger_module._tree_entry(entry, entry.name)
                    self.assertEqual(line[0], expected_kind)
                self.assertEqual(ledger_module._tree_digest(tree)[1], 6)
                with self.assertRaises(OSError):
                    ledger_module._raise_walk_error(OSError("walk failed"))
                manifest_digest = ledger_module._file_digest(str(manifest))
                assert manifest_digest is not None
                self.assertEqual(
                    ledger_module._stat_identity(os.stat(str(manifest))),
                    (os.stat(str(manifest)).st_mode, 5, os.stat(str(manifest)).st_mtime_ns,
                     os.stat(str(manifest)).st_ino),
                )
                self.assertTrue(ledger_module._written_scope(Path(manifest), str(manifest), root))
                self.assertFalse(ledger_module._tree_input(tree, root, stateful=True))
                self.assertTrue(ledger_module._tree_input(tree, root, stateful=False))
                self.assertIsNotNone(ledger_module._folder_entry(root, root, stateful=False))
                self.assertIsNone(ledger_module._folder_entry(root, root, stateful=True))
                self.assertTrue(ledger_module._is_temporary_path(str(root), root))
                self.assertFalse(ledger_module._is_temporary_path("/fixed/path", root))
                self.assertEqual(
                    ledger_module._written_entry(str(manifest), root, root, stateful=False),
                    {
                        "path": ledger_module._normalize_text(str(manifest), root), "kind": "file",
                        "sha256": manifest_digest[0], "bytes": 5,
                    },
                )
                self.assertIsNone(ledger_module._written_entry(str(tree), root, root, stateful=True))
                self.assertIsNone(ledger_module._written_entry(
                    str(Path.cwd() / "README.md"), root, root, stateful=False,
                ))
                with mock.patch.object(ledger_module, "_file_digest", return_value=None):
                    self.assertIsNone(ledger_module._written_entry(
                        str(manifest), root, root, stateful=False,
                    ))
                entries = ledger_module._written_entries(
                    ("tool", str(manifest), str(tree), str(manifest)), root, root, stateful=False,
                )
                self.assertEqual([entry["kind"] for entry in entries], ["tree", "file", "tree"])
                self.assertEqual(
                    len(ledger_module._written_entries(
                        ("tool", str(manifest)), root, root, stateful=True,
                    )), 1,
                )
                self.assertIsNone(ledger_module.ask((), root, None, None))
                self.assertIsNotNone(ledger_module.ask(("sh", "-c", "true"), root, None, None))
                self.assertIsNotNone(ledger_module.ask(("sh",), root, None, b"stdin"))
                question = ledger_module.ask(("sh", "-c", "true"), root, None, None)
                assert question is not None
                self.assertEqual(question.record["program"], "sh")
                ledger_module.record(
                    ledger_module.Question(root, "single-key", question.record), "single", 1, 1.0,
                )
                with self.assertRaises(ValueError):
                    ledger_module._decode_question({"program": "sh"})
                with ledger_module.changing_state():
                    ledger_module.record(question, "ignored", 100, 5.0)
                for index in range(12):
                    synthetic = ledger_module.Question(root, f"key-{index}", question.record)
                    ledger_module.record(synthetic, f"check-{index}", index * 3, 1.0)
                    ledger_module.record(synthetic, f"check-{index}", index * 3 + 1, 1.0)
                for path in (root / "command-ledger").glob("*.jsonl"):
                    with path.open("a", encoding="utf-8") as stream:
                        stream.write("\n")
                ledger_path = sorted((root / "command-ledger").glob("*-commands.jsonl"))[0]
                self.assertTrue(ledger_module._ledger_documents(ledger_path))
                self.assertTrue(ledger_module._ledger_rows(ledger_path.parent, "commands"))
                entry_rows = ledger_module._ledger_entries(root)[1]
                grouped = ledger_module._grouped_entries(entry_rows)
                repeated_rows = ledger_module._repeated_rows(grouped)
                self.assertEqual(len(repeated_rows), 12)
                self.assertGreater(ledger_module._entry_seconds(entry_rows), 0.0)
                self.assertEqual(ledger_module._row_seconds(repeated_rows), 12.0)
                self.assertEqual(ledger_module._repeated_row(entry_rows[:2])["count"], 2)
                command_report = ledger_module.report()
                self.assertEqual(len(command_report["repeated"]), 10)
                self.assertEqual(command_report["other_seconds"], 2.0)
                self.assertEqual(command_report["repeated_seconds"], 12.0)
                self.assertGreaterEqual(command_report["question_seconds"], 0.0)
                self.assertEqual(ledger_module._seconds_number({"seconds": 2}, "test"), 2.0)
                with self.assertRaises(ValueError):
                    ledger_module._seconds_number({"seconds": True}, "test")
            question_document: JsonObject = {
                "program": "sh", "tool": None, "tool_sha256": None, "arguments": ["-c"],
                "folder": "/work", "input": None, "input_bytes": 0, "files": [],
            }
            decoded_question = ledger_module._decode_question(question_document)
            decoded_json = ledger_module._question_json(decoded_question)
            self.assertEqual(decoded_json["program"], "sh")
            decoded_entry = ledger_module._decode_entry({
                "key": "k", "question": decoded_json, "check": "c", "started_ns": 1,
                "order": 1, "seconds": 2.0, "stateful": False, "pid": 1,
            })
            self.assertEqual(decoded_entry.key, "k")
            result = runner.RunResult(("tool",), "completed", 0, stdout=b"answer\n")
            output_path = self.base / "written.txt"
            output_document: JsonObject = {
                "index": 1, "slot": 0,
                "content": base64.b64encode(b"stored").decode("ascii"),
            }
            scope = runner._AnswerScope(("tool", str(output_path)), None, root)
            runner._write_output(scope, output_document)
            self.assertEqual(output_path.read_bytes(), b"stored")
            self.assertEqual(runner._answer_outputs([output_document]), [output_document])
            stored = runner._answer_document(result, [output_document])
            result_document = stored["result"]
            assert isinstance(result_document, dict)
            restored = runner._decode_answer(result_document, ("tool",))
            self.assertEqual(
                (restored.execution, restored.returncode, restored.stdout), ("completed", 0, b"answer\n"),
            )
            answer_file = root / "stored-answer.json"
            runner._write_answer(answer_file, result, [output_document])
            self.assertIsNotNone(runner._read_answer(answer_file, scope))
            self.assertEqual(
                runner._output_before(str(root / "missing-before")),
                (str(root / "missing-before"), None),
            )
            self.assertIsNone(runner._output_before(str(root)))
            before = runner._output_before(str(output_path))
            assert before is not None
            self.assertEqual(
                before[1], (len(b"stored"), os.stat(output_path).st_mtime_ns),
            )
            self.assertTrue(runner._output_candidate_ok("target"))
            self.assertFalse(runner._output_candidate_ok("bad name"))
            self.assertFalse(runner._output_candidate_ok(""))
            self.assertEqual(runner._output_candidates("--out=target"), ["target"])
            self.assertEqual(runner._output_candidates("--flag"), [])
            candidate_scope = runner._AnswerScope(
                ("tool", str(output_path), "--out=" + str(output_path), "bad name", "--flag"),
                root, root,
            )
            self.assertTrue(runner._inside_root(output_path, root))
            self.assertFalse(runner._inside_root(Path.cwd() / "README.md", root))
            self.assertEqual(runner._output_file(candidate_scope, str(output_path)), str(output_path))
            self.assertEqual(
                runner._output_file(
                    runner._AnswerScope(("tool",), root, root), str(Path.cwd() / "README.md"),
                ),
                None,
            )
            self.assertEqual(runner._output_path(candidate_scope, 0, 0), None)
            self.assertEqual(runner._output_path(candidate_scope, 5, 0), None)
            self.assertEqual(runner._output_path(candidate_scope, 1, 1), None)
            self.assertEqual(runner._output_path(candidate_scope, 2, 1), None)
            self.assertEqual(runner._output_path(candidate_scope, 2, 0), str(output_path))
            self.assertEqual(runner._output_path(candidate_scope, 3, 0), None)
            self.assertEqual(runner._output_path(candidate_scope, 4, 0), None)
            outside_scope = runner._AnswerScope(
                ("tool", str(Path.cwd() / "README.md")), root, root,
            )
            self.assertEqual(runner._output_path(outside_scope, 1, 0), None)
            with self.assertRaises(policy.UsageError):
                runner._write_output(candidate_scope, {
                    "index": 4, "slot": 0, "content": base64.b64encode(b"x").decode("ascii"),
                })
            self.assertIsNotNone(runner._stat_optional(str(output_path), "test"))
            self.assertIsNone(runner._stat_optional(str(root / "missing-stat"), "test"))
            self.assertEqual(runner._read_optional(str(output_path), "test"), b"stored")
            self.assertIsNone(runner._read_optional(str(root / "missing-read"), "test"))
            with mock.patch.object(os, "stat", side_effect=PermissionError("denied")):
                with self.assertRaises(policy.UsageError):
                    runner._stat_optional(str(output_path), "test")
            with mock.patch.object(Path, "read_bytes", side_effect=PermissionError("denied")):
                with self.assertRaises(policy.UsageError):
                    runner._read_optional(str(output_path), "test")
            missing_path = root / "missing-output"
            changed_file = root / "changed-output"
            changed_file.write_bytes(b"changed")
            snapshot = {
                (1, 0): (str(missing_path), None),
                (2, 0): (str(root), None),
                (3, 0): (str(output_path), (len(b"stored"), os.stat(output_path).st_mtime_ns)),
                (4, 0): (str(changed_file), None),
            }
            self.assertIsNone(runner._output_changed(str(missing_path), None))
            self.assertEqual(runner._output_changed(str(changed_file), None), b"changed")
            self.assertIsNone(
                runner._output_changed(str(output_path), (len(b"stored"), os.stat(output_path).st_mtime_ns)),
            )
            collected = runner._collect_outputs(snapshot)
            self.assertEqual(len(collected), 1)
            self.assertEqual(base64.b64decode(report_field(collected[0], str, "content")), b"changed")
            with mock.patch.object(runner, "_read_optional", return_value=None):
                self.assertEqual(runner._collect_outputs({(5, 0): (str(changed_file), None)}), [])
            snapshot_scope = runner._AnswerScope(
                ("tool", str(missing_path), str(output_path), str(root)), root, root,
            )
            self.assertEqual(set(runner._output_snapshot(snapshot_scope)), {(1, 0), (2, 0)})
            with ledger_module.activate(root):
                runner._record_question(None, 0, result)
                runner._record_question(
                    ledger_module.Question(root, "record-key", decoded_question), 0, result,
                )
        except NotImplementedError as error:
            self.fail(f"command ledger helpers are not implemented: {error}")

    def test_shared_answers_run_once_inside_a_run_and_not_between_runs(self) -> None:
        self.assertIsNotNone(importlib.util.find_spec("quality_gate.run_ledger"))
        run_ledger = importlib.import_module("quality_gate.run_ledger")
        marker = self.base / "executions"
        script = (
            f"echo execution >> {shlex.quote(str(marker))}; "
            'echo answer > "$1"; echo answer'
        )

        def run(context: AdapterContext) -> CheckResult:
            outputs = []
            for _ in range(2):
                with runner.Scratch.directory(prefix="qg-output-") as directory:
                    output = Path(directory) / "answer.txt"
                    with run_ledger.shared():
                        child = runner.run(
                            ["sh", "-c", script, "sh", str(output)],
                            limits=runner.RunLimits(budget_seconds=10),
                        )
                    outputs.append((child.stdout, output.read_text(encoding="utf-8")))
            if outputs != [(b"answer\n", "answer\n"), (b"answer\n", "answer\n")]:
                raise AssertionError(f"expected shared answers, got {outputs!r}")
            return stub_check_result(context.check, 1)

        self.write_config(_config("shared"))
        self.commit_all()
        with mock.patch.dict(adapters.ADAPTERS, {_ADAPTER: _descriptor(run)}):
            first, first_document = self.run_json("--only", "shared")
            second, _second_document = self.run_json("--only", "shared")
        self.assertEqual(first.returncode, 0, output(first))
        self.assertEqual(second.returncode, 0, output(second))
        self.assertEqual(marker.read_text(encoding="utf-8").splitlines(), ["execution", "execution"])
        commands = report_object(first_document, "commands")
        self.assertEqual(report_rows(commands, "repeated"), [])
        self.assertEqual(report_field(commands, float, "repeated_seconds"), 0.0)


if __name__ == "__main__":
    unittest.main()
