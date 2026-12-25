"""Exercise shfmt invocation and validation of caller-declared JSON fields."""
import json
import sys
import time
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase, mock

import support

from quality_gate import runner, shell_syntax
from quality_gate.graph_evidence import SourceReadError
from quality_gate.policy import UnsupportedError

__all__ = ()


class ShellSyntaxTests(TestCase):
    def setUp(self) -> None:
        self.parse = shell_syntax.parse_shell
        self.binary = support.GATE / "tools" / "bin" / "shfmt"
        self.lookup = self.enterContext(
            mock.patch.object(shell_syntax, "tool_binary", return_value=self.binary),
        )
        self.shfmt_run = self.enterContext(mock.patch.object(shell_syntax, "run"))

    def test_passes_filename_and_unmodified_bytes_to_pinned_shfmt(self) -> None:
        content = b"printf '\xc3\xa9'\r\n"

        def read_stdin(
            argv: list[str], *, stdin: bytes, limits: runner.RunLimits,
        ) -> runner.RunResult:
            self.assertEqual(stdin, content)
            self.assertEqual(argv, [
                str(self.binary), "--to-json", "-ln=bash", "--filename", "my script.sh",
            ])
            self.assertEqual(limits.budget_seconds, 30)
            self.assertIsNone(limits.capture_limit)
            return runner.RunResult((), "completed", 0, stdout=b'{"Stmts": []}')

        self.shfmt_run.side_effect = read_stdin
        self.assertEqual(self.parse(content, "my script.sh", lambda node: {"Stmts": list}), {"Stmts": []})
        self.lookup.assert_called_once_with("shfmt")
        self.shfmt_run.assert_called_once()

    def test_missing_field_names_file_and_field(self) -> None:
        self.shfmt_run.return_value = runner.RunResult((), "completed", 0, stdout=b'{"Last": [{"Hash": {}}]}')
        with self.assertRaisesRegex(ValueError, r"broken\.sh: shfmt JSON missing field Hash\.Line"):
            self.parse(b"#\n", "broken.sh", lambda node: {"Hash.Line": int} if "Hash" in node else {})

    def test_wrong_field_type_names_file_and_field(self) -> None:
        self.shfmt_run.return_value = runner.RunResult((), "completed", 0, stdout=b'{"Hash": {"Line": "1"}}')
        with self.assertRaisesRegex(ValueError, r"broken\.sh: shfmt JSON field Hash\.Line must be int"):
            self.parse(b"#\n", "broken.sh", lambda node: {"Hash.Line": int} if "Hash" in node else {})

    def test_unparsable_file_names_file(self) -> None:
        self.shfmt_run.return_value = runner.RunResult(
            (), "completed", 1, stderr=b"1:1: if must be followed by a statement\n",
        )
        with self.assertRaisesRegex(ValueError, r"broken\.sh: shfmt parse failed: .*if must be followed"):
            self.parse(b"if\n", "broken.sh", lambda node: {})

    def test_exit_one_without_a_position_is_a_plain_error(self) -> None:
        self.shfmt_run.return_value = runner.RunResult((), "completed", 1, stderr=b"shfmt refused the file\n")
        with self.assertRaisesRegex(ValueError, r"broken\.sh: shfmt parse failed: shfmt refused") as raised:
            self.parse(b"if\n", "broken.sh", lambda node: {})
        self.assertNotIsInstance(raised.exception, SourceReadError)

    def test_runner_timeout_names_file(self) -> None:
        self.shfmt_run.return_value = runner.RunResult((), "budget", None)
        with self.assertRaisesRegex(ValueError, r"slow\.sh: shfmt deadline exceeded"):
            self.parse(b"true\n", "slow.sh", lambda node: {})

    def test_runner_error_names_file(self) -> None:
        self.shfmt_run.return_value = runner.RunResult((), "error", None, error="cannot start fixture")
        with self.assertRaisesRegex(ValueError, r"broken\.sh: cannot run shfmt: cannot start fixture"):
            self.parse(b"true\n", "broken.sh", lambda node: {})

    def test_runner_feeds_bytes_to_child_stdin(self) -> None:
        with TemporaryDirectory() as directory:
            binary = Path(directory) / "shfmt"
            binary.write_text(
                f"#!{sys.executable}\nimport sys\nsys.stdout.buffer.write(sys.stdin.buffer.read())\n",
                encoding="utf-8",
            )
            binary.chmod(0o700)
            self.lookup.return_value = binary
            self.shfmt_run.side_effect = runner.run
            self.assertEqual(self.parse(b'{"Stmts": []}', "stdin.sh", lambda node: {}), {"Stmts": []})

    def test_output_returns_stdout_or_raises_the_failure(self) -> None:
        success = runner.RunResult((), "completed", 0, stdout=b"tree")
        self.assertEqual(
            shell_syntax._output(
                success, "sample.sh", runner.ExecutionOutcome.from_execution, "shfmt parse failed",
            ),
            b"tree",
        )
        for result, reason in (
            (runner.RunResult((), "budget", None), r"sample\.sh: shfmt deadline exceeded"),
            (runner.RunResult((), "error", None, error="cannot start"),
             r"sample\.sh: cannot run shfmt: cannot start"),
            (runner.RunResult((), "completed", 1, stderr=b"1:1: bad\n"),
             r"sample\.sh: shfmt parse failed"),
        ):
            with self.subTest(reason=reason), self.assertRaisesRegex(ValueError, reason):
                shell_syntax._output(
                    result, "sample.sh", runner.ExecutionOutcome.from_execution, "shfmt parse failed",
                )

    def test_expired_check_never_launches_shfmt(self) -> None:
        with runner.CheckDeadline.scope("comments", time.monotonic() - 2, 1):
            with self.assertRaisesRegex(ValueError, r"late\.sh: shfmt deadline exceeded"):
                self.parse(b"true\n", "late.sh", lambda node: {})
        self.lookup.assert_not_called()
        self.shfmt_run.assert_not_called()

    def test_lookup_spends_deadline_before_launch(self) -> None:
        with mock.patch.object(runner.CheckDeadline, "remaining", side_effect=[1, 0]):
            with self.assertRaisesRegex(ValueError, r"late\.sh: shfmt deadline exceeded"):
                self.parse(b"true\n", "late.sh", lambda node: {})
        self.shfmt_run.assert_not_called()

    def test_missing_pinned_tool_fails_before_invocation(self) -> None:
        self.lookup.side_effect = UnsupportedError("pinned shfmt is missing")
        with self.assertRaisesRegex(ValueError, r"script\.sh: cannot run shfmt: pinned shfmt is missing"):
            self.parse(b"true\n", "script.sh", lambda node: {})
        self.shfmt_run.assert_not_called()

    def test_invalid_json_names_file(self) -> None:
        for payload, detail in ((b"{", "invalid shfmt JSON"), (b"[]", "tree must be an object")):
            with self.subTest(payload=payload):
                self.shfmt_run.return_value = runner.RunResult((), "completed", 0, stdout=payload)
                with self.assertRaisesRegex(ValueError, rf"script\.sh: .*{detail}"):
                    self.parse(b"true\n", "script.sh", lambda node: {})

    def test_unwraps_top_level_blocks_and_preserves_leading_comments(self) -> None:
        inner = {"Pos": {"Line": 3}, "End": {"Line": 3}, "Cmd": {"Type": "CallExpr"}}
        inner_comment = {"Text": " inner"}
        block_comment = {"Text": "!/bin/bash"}
        cases = (
            (
                [{"Pos": {"Line": 1}, "End": {"Line": 3}, "Position": {"Line": 1},
                  "Cmd": {"Type": "Block", "Stmts": [inner]}}],
                [inner],
            ),
            (
                [{"Pos": {"Line": 2}, "End": {"Line": 4}, "Comments": [block_comment],
                  "Cmd": {"Type": "Block", "Stmts": [inner]}}],
                [{**inner, "Comments": [block_comment]}],
            ),
            (
                [{"Pos": {"Line": 2}, "End": {"Line": 5}, "Comments": [block_comment],
                  "Cmd": {"Type": "Block", "Stmts": [{**inner, "Comments": [inner_comment]}]}}],
                [{**inner, "Comments": [block_comment, inner_comment]}],
            ),
            (
                [{"Pos": {"Line": 2}, "End": {"Line": 3}, "Comments": [block_comment],
                  "Cmd": {"Type": "Block", "Stmts": []}}],
                [{"Pos": {"Line": 2}, "End": {"Line": 3}, "Comments": [block_comment],
                  "Cmd": {"Type": "Block", "Stmts": []}}],
            ),
            (
                [{"Pos": {"Line": 1}, "End": {"Line": 2}, "Comments": [block_comment],
                  "Cmd": {"Type": "Block", "Stmts": [1]}}],
                [1],
            ),
        )
        for statements, expected in cases:
            with self.subTest(statements=statements):
                payload = json.dumps({"Stmts": statements}).encode("utf-8")
                self.shfmt_run.return_value = runner.RunResult((), "completed", 0, stdout=payload)
                self.assertEqual(
                    self.parse(b"{\necho a\n}\n", "script.sh", lambda node: {}),
                    {"Stmts": expected},
                )


class ShellCommentSchemaTests(TestCase):
    def test_declares_position_for_comments_and_text_only_when_present(self) -> None:
        from quality_gate.shell_lang import _shell_comment_fields

        self.assertEqual(_shell_comment_fields({"Text": "# in a string"}), {})
        self.assertEqual(_shell_comment_fields({"Hash": {}}), {"Hash.Line": int})
        self.assertEqual(
            _shell_comment_fields({"Hash": {"Line": 1}, "Text": " comment"}),
            {"Hash.Line": int, "Text": str},
        )
