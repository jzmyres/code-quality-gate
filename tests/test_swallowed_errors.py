"""Exercise swallowed-error findings through the gate command."""
import subprocess
from unittest import mock
from typing import override

from support import report_rows, report_text, report_value
from support import BASE_CONFIG, FixtureCase, output

from quality_gate import comments, elisp_lang, python_lang, shell_lang, shell_syntax
from quality_gate.json_input import JsonObject
from quality_gate.swallowed_errors import Finding as SwallowedFinding

__all__ = ()


CHECK = "swallowed_errors"
CONFIG = BASE_CONFIG + f"""
[checks.{CHECK}]
adapter = "{CHECK}"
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
    @override
    def setUp(self) -> None:
        super().setUp()
        self.write_config(CONFIG)

    def check_errors(self) -> dict[str, object]:
        self.git("add", "-A")
        result, report = self.run_json("--only", CHECK, env=self.default_tool_env())
        self.assertEqual(result.returncode, 1, output(result))
        return self.check_by_id(report, CHECK)

    def test_violation_without_a_baseline_is_a_finding(self) -> None:
        path, source, _ = PYTHON[0]
        self.add_file(path, source)
        findings = report_rows(self.check_errors(), "findings")
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["locations"], [{"path": path, "start_line": 3, "end_line": 3}])

    def assert_constructs(
        self, language: str, fixtures: tuple[tuple[str, str, str], ...], lines: tuple[int, ...],
    ) -> None:
        for path, source, _ in fixtures:
            self.add_file(path, source)
        check = self.check_errors()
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

    def test_python_logging_exception_and_exc_info_preserve_errors(self) -> None:
        self.add_file(
            "sample-fixed.py",
            "import logging\ntry:\n    work()\nexcept Exception as problem:\n"
            "    logging.error('work failed')\n",
        )
        self.add_file(
            "sample-named.py",
            "try:\n    work()\nexcept OSError as problem:\n    logger.error('work failed')\n",
        )
        self.add_file(
            "sample-exc-false.py",
            "try:\n    work()\nexcept Exception:\n    logger.error('work failed', exc_info=False)\n",
        )
        self.add_file(
            "sample-exception.py",
            "import logging\ntry:\n    work()\nexcept Exception:\n    logging.exception('work failed')\n",
        )
        self.add_file(
            "sample-exc-info.py",
            "try:\n    work()\nexcept OSError:\n    logger.error('work failed', exc_info=True)\n",
        )
        rows = report_rows(self.check_errors(), "measurement", "findings")
        self.assertEqual(
            [(row["path"], row["line"]) for row in rows],
            [("sample-exc-false.py", 3), ("sample-fixed.py", 4), ("sample-named.py", 3)],
        )

    def test_python_broad_exception_forms_with_fixed_logging_are_findings(self) -> None:
        samples = {
            "sample-other-call.py": "try:\n    work()\nexcept Exception:\n    result.release()\n",
            "sample-bare.py": "try:\n    work()\nexcept:\n    logging.error('work failed')\n",
            "sample-builtins.py": "try:\n    work()\nexcept builtins.Exception:\n"
            "    logging.error('work failed')\n",
            "sample-nested.py": "try:\n    work()\nexcept Exception as problem:\n"
            "    def helper():\n        report(problem)\n",
            "sample-subscript.py": "try:\n    work()\nexcept errors[0]:\n"
            "    logging.error('work failed')\n",
            "sample-tuple-narrow.py": "try:\n    work()\nexcept (ValueError, OSError):\n"
            "    logging.error('work failed')\n",
            "sample-tuple.py": "try:\n    work()\nexcept (ValueError, Exception):\n"
            "    logging.error('work failed')\n",
            "sample-preserved.py": "try:\n    work()\nexcept OSError as problem:\n"
            "    logger.error('work failed', exc_info=True)\n",
        }
        for path, source in samples.items():
            self.add_file(path, source)
        rows = report_rows(self.check_errors(), "measurement", "findings")
        self.assertEqual(
            [(row["path"], row["line"]) for row in rows],
            [
                ("sample-bare.py", 3),
                ("sample-builtins.py", 3),
                ("sample-nested.py", 3),
                ("sample-other-call.py", 3),
                ("sample-subscript.py", 3),
                ("sample-tuple-narrow.py", 3),
                ("sample-tuple.py", 3),
            ],
        )

    def test_python_suppress_requires_a_genuine_import(self) -> None:
        self.add_file(
            "sample-direct.py",
            "from contextlib import suppress\nwith suppress(ValueError):\n    work()\n",
        )
        self.add_file(
            "sample-alias.py",
            "from contextlib import suppress as swallow\nwith swallow(ValueError):\n    work()\n",
        )
        self.add_file(
            "sample-module.py",
            "import contextlib\nwith contextlib.suppress(ValueError):\n    work()\n",
        )
        self.add_file(
            "sample-module-alias.py",
            "import contextlib as ctx\nwith ctx.suppress(ValueError):\n    work()\n",
        )
        self.add_file(
            "sample-local.py",
            "def run():\n    from contextlib import suppress\n"
            "    with suppress(ValueError):\n        work()\n",
        )
        self.add_file(
            "sample-shadowed.py",
            "from contextlib import suppress\ndef run(suppress):\n"
            "    with suppress(ValueError):\n        work()\n",
        )
        self.add_file(
            "sample-shadowed-module.py",
            "import contextlib\ndef run(contextlib):\n"
            "    with contextlib.suppress(ValueError):\n        work()\n",
        )
        self.add_file(
            "sample-reimport.py",
            "def run(suppress):\n    from contextlib import suppress\n"
            "    with suppress(ValueError):\n        work()\n"
            "    def inner():\n        return 1\n    del suppress\n",
        )
        self.add_file(
            "sample-replaced.py",
            "from contextlib import suppress\nsuppress = another_manager\n"
            "with suppress(ValueError):\n    work()\n",
        )
        self.add_file(
            "sample-empty.py", "import contextlib\nwith contextlib.suppress():\n    work()\n",
        )
        self.add_file(
            "sample-unused.py", "import contextlib\nmanager = contextlib.suppress(ValueError)\n",
        )
        self.add_file(
            "sample-class.py",
            "class Example:\n    import contextlib as ctx\n"
            "    with ctx.suppress(ValueError):\n        work()\n"
            "    def method(self):\n        with ctx.suppress(ValueError):\n            work()\n",
        )
        self.add_file(
            "sample-with-binding.py",
            "from contextlib import suppress\nwith another_manager() as suppress:\n"
            "    with suppress(ValueError):\n        work()\n",
        )
        rows = report_rows(self.check_errors(), "measurement", "findings")
        self.assertEqual(
            [(row["path"], row["line"], row["construct"]) for row in rows],
            [
                ("sample-alias.py", 2, "suppress(ValueError)"),
                ("sample-class.py", 3, "suppress(ValueError)"),
                ("sample-direct.py", 2, "suppress(ValueError)"),
                ("sample-local.py", 3, "suppress(ValueError)"),
                ("sample-module-alias.py", 2, "suppress(ValueError)"),
                ("sample-module.py", 2, "suppress(ValueError)"),
                ("sample-reimport.py", 3, "suppress(ValueError)"),
            ],
        )

    def test_python_inner_handler_credit_is_independent(self) -> None:
        self.add_file(
            "sample-shadowed.py",
            "try:\n    work()\nexcept Exception as problem:\n    try:\n        risky()\n"
            "    except Exception as problem:\n        report(problem)\n",
        )
        self.add_file(
            "sample-outer.py",
            "try:\n    work()\nexcept Exception as problem:\n    try:\n        risky()\n"
            "    except ValueError as inner:\n        report(problem, inner)\n",
        )
        self.add_file(
            "sample-active.py",
            "try:\n    work()\nexcept Exception:\n    try:\n        risky()\n"
            "    except ValueError:\n        logger.exception('inner')\n",
        )
        rows = report_rows(self.check_errors(), "measurement", "findings")
        self.assertEqual(
            [(row["path"], row["line"]) for row in rows],
            [("sample-active.py", 3), ("sample-shadowed.py", 3)],
        )

    def test_python_bare_reference_and_unused_sys_exception_discard(self) -> None:
        self.add_file(
            "sample-bare.py",
            "try:\n    work()\nexcept Exception as problem:\n    problem\n",
        )
        self.add_file(
            "sample-unused.py",
            "import sys\ntry:\n    work()\nexcept Exception:\n    sys.exception()\n",
        )
        self.add_file(
            "sample-used.py",
            "import sys\ntry:\n    work()\nexcept Exception:\n"
            "    captured = sys.exception()\n    report(captured)\n",
        )
        self.add_file(
            "sample-assigned.py",
            "import sys\ntry:\n    work()\nexcept Exception:\n"
            "    captured = sys.exception()\n",
        )
        self.add_file(
            "sample-direct.py",
            "import sys\ntry:\n    work()\nexcept Exception:\n"
            "    report(sys.exception())\n",
        )
        rows = report_rows(self.check_errors(), "measurement", "findings")
        self.assertEqual(
            [(row["path"], row["line"]) for row in rows],
            [("sample-assigned.py", 4), ("sample-bare.py", 3), ("sample-unused.py", 4)],
        )

    def test_python_named_noop_handler_is_a_finding(self) -> None:
        self.add_file(
            "sample.py",
            "try:\n    work()\nexcept ValueError:\n    pass\n"
            "try:\n    work()\nexcept OSError:\n    ...\n",
        )
        rows = report_rows(self.check_errors(), "measurement", "findings")
        self.assertEqual(
            [(row["path"], row["line"], row["construct"]) for row in rows],
            [("sample.py", 3, "except ValueError: pass"), ("sample.py", 7, "except OSError: ...")],
        )

    def test_shell_fallback_with_arguments_still_discards(self) -> None:
        self.add_file("sample-home.sh", 'work || true "$HOME"\n')
        self.add_file("sample-colon.sh", 'work || : "$HOME" extra\n')
        self.add_file("sample-quoted.sh", "work || true '$?'\n")
        self.add_file("sample-status.sh", 'work || true "$?"\n')
        self.add_file("sample-report.sh", 'work || echo "failed with $?"\n')
        self.add_file("sample-expansion.sh", 'work || : "$(printf "%s" "$?" >&2)"\n')
        self.add_file("sample-captured.sh", 'work || : "$(printf "%s" "$?" 2>&1)"\n')
        self.add_file("sample-input.sh", 'work || : "$(printf "%s" "$?" </dev/null)"\n')
        self.add_file("sample-null.sh", 'work || : "$(printf "%s" "$?" >&2 >/dev/null)"\n')
        self.add_file("sample-negated.sh", "work || ! false\n")
        self.add_file("sample-store.sh", 'work || status=$?\n')
        self.add_file(
            "sample-shell-near.sh", "work || echo 'work failed'\nwork && true\nwork || ! true\n",
        )
        rows = report_rows(self.check_errors(), "measurement", "findings")
        self.assertEqual(
            [(row["path"], row["construct"]) for row in rows],
            [
                ("sample-captured.sh", "|| :"), ("sample-colon.sh", "|| :"),
                ("sample-home.sh", "|| true"), ("sample-input.sh", "|| :"),
                ("sample-negated.sh", "|| ! false"),
                ("sample-null.sh", "|| :"), ("sample-quoted.sh", "|| true"),
                ("sample-status.sh", "|| true"),
            ],
        )

    def test_shell_group_fallback_is_judged_by_its_last_statement(self) -> None:
        self.add_file("sample-exit.sh", 'work || { echo "work failed: $?" >&2; exit 1; }\n')
        self.add_file("sample-reported.sh", 'work || { echo "work failed: $?" >&2; true; }\n')
        self.add_file("sample-block.sh", "work || { cleanup; true; }\n")
        self.add_file("sample-subshell.sh", "work || ( cleanup; : )\n")
        self.add_file("sample-silenced.sh", 'work || { echo "$?" >/dev/null; true; }\n')
        self.add_file("sample-negated-group.sh", "work || ! { false; }\n")
        rows = report_rows(self.check_errors(), "measurement", "findings")
        self.assertEqual(
            [(row["path"], row["line"], row["construct"]) for row in rows],
            [
                ("sample-block.sh", 1, "|| true"), ("sample-negated-group.sh", 1, "|| ! false"),
                ("sample-silenced.sh", 1, "|| true"), ("sample-subshell.sh", 1, "|| :"),
            ],
        )

    def test_shell_unmeasurable_fallback_fails_with_its_location(self) -> None:
        self.add_file("sample-variable.sh", 'work || "$fallback"\n')
        self.add_file("sample-compound.sh", "work || if ready; then true; fi\n")
        check = self.check_errors()
        self.assertEqual(check["outcome"], "error")
        reason = report_text(check, "reason")
        self.assertIn("sample-variable.sh:1", reason)
        self.assertIn("sample-compound.sh:1", reason)
        self.assertIn("cannot be measured", reason)

    def test_elisp_success_clause_and_named_handlers(self) -> None:
        self.add_file("sample-success.el", "(condition-case err (work) (:success nil))\n")
        self.add_file("sample-fixed.el", '(condition-case err (work) (error (message "failed")))\n')
        self.add_file("sample-named.el", "(condition-case err (work) (file-error))\n")
        self.add_file(
            "sample-report.el",
            '(condition-case err (work) (error (message "%S" err)))\n'
            "'(ignore-errors (work))\n"
            "`(ignore-errors (work))\n"
            "(let ((ignore-errors 1)) ignore-errors)\n"
            "(lambda (ignore-error) ignore-error)\n",
        )
        rows = report_rows(self.check_errors(), "measurement", "findings")
        self.assertEqual(
            [(row["path"], row["construct"]) for row in rows],
            [("sample-fixed.el", "condition-case error"), ("sample-named.el", "condition-case file-error")],
        )

    def test_unparsable_files_fail_with_their_paths(self) -> None:
        for path, source in (("sample.py", "try:\n"), ("sample.sh", "if true; then\n"),
                             ("sample.el", "(work\n")):
            self.add_file(path, source)
        check = self.check_errors()
        self.assertEqual(check["outcome"], "error")
        reason = report_text(check, "reason")
        for path in ("sample.py", "sample.sh", "sample.el"):
            self.assertIn(f"cannot read {path}", reason)

    def test_exception_class_does_not_exempt_its_file(self) -> None:
        self.write_config(CONFIG + """
""")
        source = "try:\n    work()\nexcept:\n    pass  # swallowed_errors: ignore\n"
        self.add_file("legacy.py", source)
        self.add_file("sample-legacy.py", source)
        check = self.check_errors()
        self.assertEqual(check["outcome"], "fail")
        rows = report_rows(check, "measurement", "findings")
        self.assertEqual([row["path"] for row in rows], ["legacy.py", "sample-legacy.py"])


    def test_python_reader_honors_the_source_encoding(self) -> None:
        path = "sample.py"
        source = self.repo / path
        source.write_bytes(b"# coding: latin-1\ntry:\n    work('\xe9')\nexcept:\n    pass\n")
        row, = python_lang._python_swallowed(source, path)
        self.assertEqual((row.path, row.line, row.construct), (path, 4, "bare except: pass"))

    def test_shell_swallowed_rows_report_a_discarding_or_fallback(self) -> None:
        path = "sample.sh"
        content = b"work || true\n"
        word: JsonObject = {
            "Pos": {"Offset": 8, "Line": 1},
            "End": {"Offset": 12, "Line": 1},
            "Parts": [{"Type": "Lit", "Value": "true"}],
        }
        tree: JsonObject = {
            "Type": "BinaryCmd",
            "Op": "||",
            "OpPos": {"Line": 1, "Offset": 5},
            "Pos": {"Offset": 0, "Line": 1},
            "End": {"Offset": 12, "Line": 1},
            "X": {},
            "Y": {"Cmd": {"Type": "CallExpr", "Args": [word]}},
        }
        fields = shell_lang._ShellFields(path, content)
        self.assertEqual(
            list(shell_lang._shell_swallowed_rows(fields, tree)),
            [SwallowedFinding(path, 1, "bash", "|| true", "work || true")],
        )
        self.assertEqual(list(shell_lang._shell_swallowed_rows(fields, {**tree, "Op": "&&"})), [])

    def test_shell_fallback_status_covers_missing_commands_and_empty_groups(self) -> None:
        fields = shell_lang._ShellFields("sample.sh", b"")
        self.assertFalse(shell_lang._reports_status({}, fields, captured=False))
        status = shell_lang._fallback_status({"Y": {}}, fields)
        self.assertEqual((status.final, status.negated, status.first), ({}, False, None))
        node: JsonObject = {
            "OpPos": {"Line": 1},
            "Y": {"Cmd": {"Type": shell_lang._SHELL_BLOCK, "Stmts": []}},
        }
        with self.assertRaisesRegex(
            ValueError, r"sample\.sh:1: shell fallback cannot be measured: fallback group is empty",
        ):
            shell_lang._fallback_status(node, fields)

    def test_shell_reader_rejects_a_parse_that_exhausts_the_deadline(self) -> None:
        path = "sample.sh"
        self.add_file(path, "work || true\n")
        parse = mock.Mock(return_value={})
        context = comments.CommentSource(self.repo, lambda _: 0, 30)
        with (
            mock.patch.object(shell_syntax, "parse_shell", parse),
            mock.patch.object(shell_lang, "_shell_swallowed_rows", return_value=()),
        ):
            with self.assertRaisesRegex(ValueError, "shfmt deadline exceeded"):
                shell_lang._read_swallowed(context, self.repo / path, path)
        self.assertEqual(parse.call_args.args[:2], (b"work || true\n", path))

    def _assert_python_findings(
        self, expected: list[tuple[str, int, str]],
    ) -> tuple[subprocess.CompletedProcess[str], dict[str, object]]:
        self.git("add", "-A")
        result, report = self.run_json("--only", CHECK, env=self.default_tool_env())
        check = self.check_by_id(report, CHECK)
        findings = report_rows(check, "findings")
        self.assertEqual(
            [row["locations"] for row in findings],
            [[{"path": path, "start_line": line, "end_line": line}] for path, line, _ in expected],
        )
        rows = report_rows(check, "measurement", "findings")
        self.assertEqual(
            [(row["path"], row["line"], row["language"], row["construct"]) for row in rows],
            [(path, line, "python", construct) for path, line, construct in expected],
        )
        self.assertEqual(result.returncode, 1, output(result))
        return result, check

    def test_python_empty_default_match_cases(self) -> None:
        samples = {
            "sample-pass.py": "match value:\n    case 1:\n        handle()\n    case _:\n        pass\n",
            "sample-ellipsis.py": "match value:\n    case 1:\n        handle()\n    case _:\n        ...\n",
            "sample-string.py": (
                "match value:\n    case 1:\n        handle()\n    case _:\n        'ignored'\n"
            ),
            "sample-const.py": (
                "match value:\n    case 1:\n        handle()\n"
                "    case _:\n        pass\n        0\n        'note'\n"
            ),
            "sample-nested.py": (
                "match value:\n    case 1:\n        handle()\n    case _:\n"
                "        match other:\n            case 2:\n                handle()\n"
                "            case _:\n                pass\n"
            ),
            "sample-nested-in-branch.py": (
                "match value:\n    case 1:\n        match other:\n"
                "            case 2:\n                handle()\n            case _:\n                ...\n"
            ),
        }
        for path, source in samples.items():
            self.add_file(path, source)
        _, check = self._assert_python_findings([
            ("sample-const.py", 4, "case _: pass; 0; 'note'"),
            ("sample-ellipsis.py", 4, "case _: ..."),
            ("sample-nested-in-branch.py", 6, "case _: ..."),
            ("sample-nested.py", 8, "case _: pass"),
            ("sample-pass.py", 4, "case _: pass"),
            ("sample-string.py", 4, "case _: 'ignored'"),
        ])
        self.assertEqual(check["outcome"], "fail")

    def test_python_non_empty_and_non_wildcard_match_defaults_are_not_findings(self) -> None:
        samples = {
            "sample-guard.py": (
                "match value:\n    case 1:\n        handle()\n    case _ if ready():\n        pass\n"
            ),
            "sample-capture.py": (
                "match value:\n    case 1:\n        handle()\n    case other:\n        pass\n"
            ),
            "sample-as-name.py": (
                "match value:\n    case 1:\n        handle()\n    case _ as name:\n        pass\n"
            ),
            "sample-or.py": "match value:\n    case 1 | _:\n        pass\n",
            "sample-return.py": (
                "def run(value):\n    match value:\n        case 1:\n            return 0\n"
                "        case _:\n            return 1\n"
            ),
            "sample-raise.py": (
                "match value:\n    case 1:\n        handle()\n    case _:\n        raise ValueError('x')\n"
            ),
            "sample-continue.py": (
                "for value in items:\n    match value:\n        case 1:\n            handle()\n"
                "        case _:\n            continue\n"
            ),
            "sample-break.py": (
                "for value in items:\n    match value:\n        case 1:\n            handle()\n"
                "        case _:\n            break\n"
            ),
            "sample-assign.py": (
                "match value:\n    case 1:\n        handle()\n    case _:\n        result = 1\n"
            ),
            "sample-call.py": (
                "match value:\n    case 1:\n        handle()\n    case _:\n        fallback()\n"
            ),
            "sample-flag.py": (
                "match value:\n    case 1:\n        handle()\n    case _:\n        pass\n"
            ),
        }
        for path, source in samples.items():
            self.add_file(path, source)
        self._assert_python_findings([("sample-flag.py", 4, "case _: pass")])

    def test_empty_default_reports_once_under_swallowed_errors_with_places(self) -> None:
        self.add_file(
            "first.py",
            "match value:\n    case 1:\n        handle()\n    case _:\n        pass\n"
            "match other:\n    case 2:\n        handle()\n    case _:\n        ...\n"
            "match third:\n    case 3:\n        handle()\n    case _:\n        pass\n",
        )
        self.add_file(
            "second.py",
            "match value:\n    case 1:\n        handle()\n    case _:\n        'ignored'\n"
            "match other:\n    case 2:\n        handle()\n    case _:\n        pass\n",
        )
        self.add_file("third.py", "try:\n    work()\nexcept ValueError:\n    pass\n")
        self.git("add", "-A")
        result, report = self.run_json("--only", CHECK, env=self.default_tool_env())
        check = self.check_by_id(report, CHECK)
        findings = report_rows(check, "findings")
        self.assertEqual(
            sorted(
                ((row["location"], row["rule"], row["value"], row["locations"]) for row in findings),
                key=lambda item: item[0],
            ),
            [
                (
                    "first.py:4", "swallowed_errors/swallowed-error", 2,
                    [
                        {"path": "first.py", "start_line": 4, "end_line": 4},
                        {"path": "first.py", "start_line": 14, "end_line": 14},
                    ],
                ),
                (
                    "first.py:9", "swallowed_errors/swallowed-error", 1,
                    [{"path": "first.py", "start_line": 9, "end_line": 9}],
                ),
                (
                    "second.py:4", "swallowed_errors/swallowed-error", 1,
                    [{"path": "second.py", "start_line": 4, "end_line": 4}],
                ),
                (
                    "second.py:9", "swallowed_errors/swallowed-error", 1,
                    [{"path": "second.py", "start_line": 9, "end_line": 9}],
                ),
                (
                    "third.py:3", "swallowed_errors/swallowed-error", 1,
                    [{"path": "third.py", "start_line": 3, "end_line": 3}],
                ),
            ],
        )
        rows = report_rows(check, "measurement", "findings")
        self.assertEqual(
            [(row["path"], row["line"], row["construct"]) for row in rows],
            [
                ("first.py", 4, "case _: pass"), ("first.py", 9, "case _: ..."),
                ("first.py", 14, "case _: pass"), ("second.py", 4, "case _: 'ignored'"),
                ("second.py", 9, "case _: pass"), ("third.py", 3, "except ValueError: pass"),
            ],
        )
        fix = "Remove the empty default or handle the remaining values"
        self.assertEqual(
            [line for line in result.stderr.splitlines() if fix in line], [f"  2. {fix}."], result.stderr,
        )
        self.assertEqual(result.returncode, 1, output(result))

    def test_empty_default_cannot_be_disabled_and_judges_production_and_tests(self) -> None:
        self.add_file(
            "ruff.toml",
            '[lint]\nignore = ["ALL"]\n\n[lint.per-file-ignores]\n"*" = ["ALL"]\n',
        )
        source = (
            "match value:\n    case 1:\n        handle()\n"
            "    case _:\n        pass  # noqa  # swallowed_errors: ignore\n"
        )
        self.add_file("src/app.py", source)
        self.add_file("tests/test_app.py", source)
        self._assert_python_findings([
            ("src/app.py", 4, "case _: pass"),
            ("tests/test_app.py", 4, "case _: pass"),
        ])
        self.write_config(CONFIG + "threshold = 1\n")
        refused, _ = self.run_json("--only", CHECK, env=self.default_tool_env())
        self.assertEqual(refused.returncode, 2, output(refused))

    def test_elisp_reader_preserves_batch_errors(self) -> None:
        paths = ["sample.el", "second.el"]
        context = comments.CommentSource(self.repo, lambda budget: budget, 30)
        with mock.patch.object(elisp_lang, "_form_batch", return_value=b"[]"):
            findings, errors = elisp_lang.measure_swallowed_errors(context, paths)
        self.assertEqual(findings, [])
        self.assertEqual([error.path for error in errors], paths)
        self.assertTrue(all("report for each selected file" in error.text for error in errors))
        with self.assertRaisesRegex(ValueError, "invalid reader form"):
            elisp_lang._swallowed_file({paths[0]: (None, "invalid reader form")}, self.repo, paths[0])
