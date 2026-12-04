"""Exercise swallowed-error findings through the gate command."""
import json
from unittest import mock

from support import report_rows, report_text, report_value
from support import BASE_CONFIG, FixtureCase, baseline_text, output

from quality_gate import comments, elisp_lang, python_lang, shell_lang

__all__ = ()


CHECK = "swallowed_errors"
CONFIG = BASE_CONFIG.replace('checks = ["smoke"]', f'checks = ["{CHECK}"]').replace(
    'pattern = "*.py"', 'pattern = "[as]*"',
) + f"""
[checks.{CHECK}]
adapter = "{CHECK}"
tier = 1
enforcement = "enforced"
"""

PYTHON = (
    ("sample-bare.py", "try:\n    work()\nexcept:\n    pass\n", "bare except: pass"),
    ("sample-exception.py", "for item in items:\n    try:\n        work()\n"
     "    except Exception:\n        continue\n", "except Exception: continue"),
    ("sample-base.py", "try:\n    work()\nexcept BaseException:\n    ...\n",
     "except BaseException: ..."),
    ("sample-tuple.py", "try:\n    work()\nexcept (builtins.Exception, ValueError):\n    pass\n",
     "except (builtins.Exception, ValueError): pass"),
)

SHELL = (
    ("sample-true.sh", "work || true\n", "|| true"),
    ("sample-colon.sh", "work || :\n", "|| :"),
)

LISP = (
    ("sample-ignore-errors.el", "(ignore-errors (work))\n", "ignore-errors"),
    ("sample-ignore-error.el", "(ignore-error 'file-error (work))\n", "ignore-error"),
    ("sample-error.el", "(condition-case err (work) (error))\n", "condition-case error"),
    ("sample-t.el", "(condition-case err (work)\n  (t nil))\n", "condition-case t"),
    ("sample-template.el", "`[,(ignore-errors (work))]\n", "ignore-errors"),
)


class SwallowedErrorsTests(FixtureCase):
    def setUp(self) -> None:
        super().setUp()
        self.write_config(CONFIG)

    def check_errors(self, exit_code: int) -> dict[str, object]:
        self.git("add", "-A")
        result, report = self.run_json("--only", CHECK, env=self.default_tool_env())
        self.assertEqual(result.returncode, exit_code, output(result))
        return self.check_by_id(report, CHECK)

    def assert_constructs(
        self, language: str, fixtures: tuple[tuple[str, str, str], ...], lines: tuple[int, ...],
    ) -> None:
        for path, source, _ in fixtures:
            self.add_file(path, source)
        check = self.check_errors(1)
        self.assertEqual(check["outcome"], "fail")
        expected = [
            {"path": path, "line": line, "language": language, "construct": construct}
            for (path, _, construct), line in zip(fixtures, lines, strict=True)
        ]
        self.assertEqual(
            report_value(check, "measurement", "findings"), sorted(expected, key=lambda row: row["path"])
        )

    def test_python_constructs(self) -> None:
        self.assert_constructs("python", PYTHON, (3, 4, 3, 3))

    def test_shell_constructs(self) -> None:
        self.assert_constructs("bash", SHELL, (1, 1))

    def test_elisp_constructs(self) -> None:
        self.assert_constructs("lisp", LISP, (1, 1, 1, 2, 1))

    def test_near_misses_pass(self) -> None:
        self.add_file("sample.py", "try:\n    work()\nexcept ValueError:\n    pass\n"
                      "try:\n    work()\nexcept Exception:\n    report()\n")
        self.add_file("sample.sh", "work || echo 'work failed'\nwork && true\nwork || ! true\n")
        self.add_file("sample.el", "(condition-case err (work) (error (message \"%S\" err)))\n"
                      "'(ignore-errors (work))\n"
                      "`(ignore-errors (work))\n"
                      "(let ((ignore-errors 1)) ignore-errors)\n"
                      "(lambda (ignore-error) ignore-error)\n")
        self.assertEqual(report_value(self.check_errors(0), "measurement", "findings"), [])

    def test_unparsable_files_fail_with_their_paths(self) -> None:
        for path, source in (("sample.py", "try:\n"), ("sample.sh", "if true; then\n"),
                             ("sample.el", "(work\n")):
            self.add_file(path, source)
        reason = report_text(self.check_errors(1), "reason")
        for path in ("sample.py", "sample.sh", "sample.el"):
            self.assertIn(f"cannot read {path}", reason)

    def test_missing_driver_fails_closed(self) -> None:
        self.add_file("sample.js", "let value = 1;\n")
        self.assertIn(
            "sample.js: javascript: swallowed errors not measured",
            report_text(self.check_errors(1), "reason"),
        )

    def test_only_the_exact_path_in_the_exception_class_is_exempt(self) -> None:
        self.write_config(CONFIG + """
[classes.exception]
code = true
description = "One legacy file with its own check"
checks = ["smoke"]

[[rule]]
pattern = "legacy.py"
class = "exception"
reason = "The legacy file intentionally ignores errors"
""")
        source = "try:\n    work()\nexcept:\n    pass  # swallowed_errors: ignore\n"
        self.add_file("legacy.py", source)
        self.add_file("sample-legacy.py", source)
        rows = report_rows(self.check_errors(1), "measurement", "findings")
        self.assertEqual([row["path"] for row in rows], ["sample-legacy.py"])

    def test_baseline_covers_existing_occurrence_and_fails_on_a_new_one(self) -> None:
        path, source, _ = PYTHON[0]
        self.add_file(path, source)
        self.write_config(CONFIG + 'baseline = "gate-baseline.toml"\n')
        options = {"check": CHECK, "metric_version": "swallowed-errors/1"}
        self.add_file("gate-baseline.toml", baseline_text([], **options))
        finding, = report_rows(self.check_errors(1), "findings")
        self.add_file("gate-baseline.toml", baseline_text([
            {"subject": finding["subject"], "bound": 1, "reason": "Legacy handler"},
        ], **options))
        self.add_file(path, "\n" + source)
        self.assertTrue(self.check_errors(0)["satisfied"])
        self.add_file(path, source + source)
        self.assertFalse(self.check_errors(1)["satisfied"])

    def test_large_finding_bounds_locations_and_preserves_full_count_and_baseline(self) -> None:
        path, source, _ = PYTHON[0]
        count = 80
        self.add_file(path, source * count)
        self.write_config(CONFIG + 'baseline = "gate-baseline.toml"\n')
        options = {"check": CHECK, "metric_version": "swallowed-errors/1"}
        self.add_file("gate-baseline.toml", baseline_text([], **options))
        initial, = report_rows(self.check_errors(1), "findings")
        subject = report_text(initial, "subject")

        self.add_file("gate-baseline.toml", baseline_text([
            {"subject": subject, "bound": count, "reason": "Legacy handlers"},
        ], **options))
        self.git("add", "-A")
        ledger = self.base / "evidence.jsonl"
        result, report = self.run_json(
            "--only", CHECK, "--ledger", str(ledger), env=self.default_tool_env(),
        )
        self.assertEqual(result.returncode, 0, output(result))
        check = self.check_by_id(report, CHECK)
        finding, = report_rows(check, "findings")
        self.assertEqual(finding["value"], count)
        self.assertTrue(finding["covered_by_baseline"])
        self.assertEqual(
            [row["start_line"] for row in report_rows(finding, "locations")],
            [3 + 4 * index for index in range(64)],
        )
        self.assertEqual(finding["omitted_locations"], count - 64)
        self.assertEqual(check["location_coverage"], "partial")

        recorded = self.check_by_id(json.loads(ledger.read_text(encoding="utf-8")), CHECK)
        saved, = report_rows(recorded, "findings")
        self.assertEqual(saved["omitted_locations"], count - 64)
        self.assertEqual(saved["locations"], finding["locations"])

        self.add_file("gate-baseline.toml", baseline_text([
            {"subject": subject, "bound": count - 1, "reason": "Legacy handlers"},
        ], **options))
        self.assertFalse(self.check_errors(1)["satisfied"])

    def test_python_reader_honors_the_source_encoding(self) -> None:
        path = "sample.py"
        source = self.repo / path
        source.write_bytes(b"# coding: latin-1\ntry:\n    work('\xe9')\nexcept:\n    pass\n")
        row, = python_lang._python_swallowed(source, path)
        self.assertEqual((row.path, row.line, row.construct), (path, 4, "bare except: pass"))

    def test_shell_reader_rejects_a_parse_that_exhausts_the_deadline(self) -> None:
        path = "sample.sh"
        self.add_file(path, "work || true\n")
        parse = mock.Mock(return_value={})
        context = comments.CommentSource(self.repo, parse, lambda _: 0, "emacs", 30)
        with mock.patch.object(shell_lang, "_shell_swallowed_rows", return_value=()):
            with self.assertRaisesRegex(ValueError, "shfmt deadline exceeded"):
                shell_lang._read_swallowed(context, self.repo / path, path)
        self.assertEqual(parse.call_args.args[:2], (b"work || true\n", path))

    def test_elisp_reader_preserves_batch_errors(self) -> None:
        paths = ["sample.el", "second.el"]
        context = comments.CommentSource(self.repo, mock.Mock(), lambda budget: budget, "emacs", 30)
        with mock.patch.object(elisp_lang, "_form_batch", return_value=b"[]"):
            findings, errors = elisp_lang.measure_swallowed_errors(context, paths)
        self.assertEqual(findings, [])
        self.assertEqual([error.path for error in errors], paths)
        self.assertTrue(all("report for each selected file" in error.text for error in errors))
        with self.assertRaisesRegex(ValueError, "invalid reader form"):
            elisp_lang._swallowed_file({paths[0]: (None, "invalid reader form")}, self.repo, paths[0])
