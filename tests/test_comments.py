"""Exercise the comments gate across its language drivers."""
from __future__ import annotations

import json
import time
from collections.abc import Iterator, Mapping
from dataclasses import dataclass
from importlib import import_module
from unittest import mock

from support import (
    BASE_CONFIG,
    GATE,
    FixtureCase,
    caller_environment,
    only_finding,
    output,
    report_object,
    report_rows,
    report_text,
)

from quality_gate import adapters, comments, languages, runner, shell_lang, shell_syntax
from quality_gate import files as inventory
from quality_gate.adapters import load_config
from quality_gate.gate_result import CheckResult
from quality_gate.json_input import JsonObject
from quality_gate.policy import Config, ConfigError
from quality_gate.shell_syntax import ShellFields

__all__ = ()


FIXTURES = GATE / "tests" / "fixtures" / "comments"


def fixture_source(language: str) -> str:
    return "".join((FIXTURES / f"{language}.md").read_text(encoding="utf-8").splitlines(keepends=True)[1:-1])


@dataclass(frozen=True, kw_only=True)
class _ShellTiming:
    elapsed: int = 0
    decode_budget: int = 30
    scan_expires: bool = False


_DEFAULT_SHELL_TIMING = _ShellTiming()


class CommentsTests(FixtureCase):
    def setUp(self) -> None:
        super().setUp()
        config = BASE_CONFIG
        config = config.replace('pattern = "*.py"', 'pattern = "[Mapsz]*"')
        config = config.replace('pattern = "*.toml"', 'pattern = "quality-gate.toml"')
        self.write_config(config + '''
[checks.comments]
adapter = "comments"
classes = ["python"]
''')

    def check_comments_none(self, expected: int) -> dict[str, object]:
        self.git("add", "-A")
        result, report = self.run_json("--only", "comments")
        self.assertEqual(result.returncode, expected, output(result))
        return self.check_by_id(report, "comments")

    def test_violation_without_a_baseline_is_a_finding(self) -> None:
        self.add_file("sample.py", "\n# forbidden\n")
        self.git("add", "-A")
        result, report = self.run_json("--only", "comments")
        self.assertEqual(result.returncode, 1, output(result))
        check = self.check_by_id(report, "comments")
        finding = only_finding(check)
        self.assertEqual(finding["locations"], [{"path": "sample.py", "start_line": 2, "end_line": 2}])
        self.assertTrue(report_text(finding, "subject").startswith("sample.py:comment/"))
        self.assertEqual((finding["value"], finding["threshold"], finding["blocking"]), (1, 0, True))
        self.assertEqual(finding["location"], "sample.py:2")
        self.assertEqual(finding["measurement"], {"path": "sample.py", "line": 2, "text": "# forbidden"})
        self.assertIn("at sample.py:2", result.stderr)

    def test_read_error_without_a_baseline_is_an_error(self) -> None:
        self.add_file("sample.py", b"\n\n\xff\n")
        self.git("add", "-A")
        result, report = self.run_json("--only", "comments")
        self.assertEqual(result.returncode, 1, output(result))
        check = self.check_by_id(report, "comments")
        self.assertEqual(check["outcome"], "error")
        error = report_text(check, "diagnostics", "error")
        self.assertIn("cannot read sample.py:", error)
        self.assertIn("invalid start byte", error)
        self.assertIn(error, result.stderr)

    def test_comments_none_adapter_spec_and_selected_files(self) -> None:
        config = load_config(self.repo)
        check = config.checks["comments"]
        self.assertEqual(check.metric_version, "comments/1")
        self.assertEqual(check.evidence, ("static",))
        self.add_file("sample.py", "# selected\n")
        context = adapters.AdapterContext(
            self.repo, config, check, ["a.py", "sample.py", "ignored.py"],
            {"a.py": "python", "sample.py": "python", "ignored.py": "doc"}, "check", {}, self.repo,
            language_drivers=adapters.language_drivers(),
            inventory_files=["a.py", "sample.py", "ignored.py"],
        )
        result = comments._run_comments(context)
        self.assertEqual(result.outcome, "fail")
        self.assertEqual(result.measurement, {
            "findings": [{"path": "sample.py", "line": 1, "text": "# selected"}],
        })

    def test_comments_none_unavailable_emacs_names_selected_file(self) -> None:
        self.add_file("sample.el", "(message \"ok\")\n")
        with caller_environment(self.env({"PATH": str(self.base)})):
            rows, errors = comments._measure(
                comments.CommentSource(self.repo, runner.CheckDeadline.remaining, 30),
                ["sample.el"], {"sample.el": "lisp"},
                driver_for=languages.Languages(adapters.language_drivers()).reader("comments"),
            )
        self.assertEqual(rows, [])
        self.assertEqual(len(errors), 1)
        self.assertEqual(errors[0].path, "sample.el")
        self.assertIn("cannot read sample.el", errors[0].text)

    def test_comments_none_python_findings(self) -> None:
        long_comment = "# " + "x" * 70
        self.add_file("sample.py", f'{long_comment}\nx = 1  # inline\npass  # noqa\n')
        check = self.check_comments_none(1)
        self.assertEqual(report_rows(check, "measurement", "findings"), [
            {"path": "sample.py", "line": 1, "text": long_comment[:60]},
            {"path": "sample.py", "line": 2, "text": "# inline"},
            {"path": "sample.py", "line": 3, "text": "# noqa"},
        ])
        self.assertEqual(
            {row["location"] for row in report_rows(check, "findings")},
            {"sample.py:1", "sample.py:2", "sample.py:3"},
        )

    def test_comments_none_python_shebang_and_literals(self) -> None:
        self.add_file("sample", fixture_source("python"))
        self.assertEqual(report_rows(self.check_comments_none(0), "measurement", "findings"), [])

    def test_comments_none_python_fstring_expression_comment(self) -> None:
        self.add_file("sample.py", 'value = f"""{1  # expression comment\n}"""\n')
        check = self.check_comments_none(1)
        self.assertEqual(report_rows(check, "measurement", "findings"), [
            {"path": "sample.py", "line": 1, "text": "# expression comment"},
        ])

    def test_comments_none_python_late_shebang(self) -> None:
        self.add_file("sample.py", "\n" + fixture_source("python"))
        check = self.check_comments_none(1)
        self.assertIn(
            {"path": "sample.py", "line": 2, "text": "#!/usr/bin/env python3"},
            [row["measurement"] for row in report_rows(check, "findings")],
        )

    def test_comments_none_python_unterminated_source(self) -> None:
        for source in ('value = (\n', 'value = "unfinished\n'):
            with self.subTest(source=source):
                self.add_file("sample.py", source)
                check = self.check_comments_none(1)
                self.assertEqual(check["outcome"], "error")
                self.assertIn("cannot read sample.py:", report_text(check, "reason"))

    def test_comments_none_elisp_findings(self) -> None:
        self.add_file("sample.el", "(list ?; ; single\n  2 ;; double\n  3)\n;;; History:\n")
        check = self.check_comments_none(1)
        self.assertEqual(report_rows(check, "measurement", "findings"), [
            {"path": "sample.el", "line": 1, "text": "; single"},
            {"path": "sample.el", "line": 2, "text": ";; double"},
            {"path": "sample.el", "line": 4, "text": ";;; History:"},
        ])

    def test_comments_none_elisp_invalid_reader_syntax(self) -> None:
        self.add_file("a.el", "(list 1 #|a|#) ; c\n")
        check = self.check_comments_none(1)
        self.assertEqual(check["outcome"], "error")
        self.assertIn("cannot read a.el: Invalid read syntax:", report_text(check, "reason"))
        self.assertEqual(report_rows(check, "measurement", "findings"), [])

    def test_comments_none_elisp_tool_lines_and_literals(self) -> None:
        for prefix in ("", "#!/usr/bin/emacs --script\n", "#!/usr/bin/env emacs --script\n"):
            with self.subTest(prefix=prefix):
                self.add_file("sample.el", prefix + fixture_source("elisp"))
                self.assertEqual(report_rows(self.check_comments_none(0), "measurement", "findings"), [])

    def test_comments_none_elisp_shebang_requires_emacs(self) -> None:
        for shebang in ("#! TODO replace this", "#!/usr/bin/perl"):
            with self.subTest(shebang=shebang):
                self.add_file("a.el", f"{shebang}\n(list 1)\n")
                check = self.check_comments_none(1)
                self.assertEqual(report_rows(check, "measurement", "findings"), [
                    {"path": "a.el", "line": 1, "text": shebang},
                ])

    def test_comments_none_known_shebang_overrides_an_elisp_suffix(self) -> None:
        self.add_file("a.el", "#!/usr/bin/env python3\n(list 1)\n")
        check = self.check_comments_none(1)
        self.assertEqual(check["outcome"], "error")
        self.assertIn("cannot read a.el: invalid syntax", report_text(check, "reason"))
        tree = {"Last": [{"Hash": {"Line": 1}, "Text": "!/bin/sh"}]}
        result = self.shell_check("a.el", "#!/bin/sh\n(list 1)\n", tree)
        self.assertEqual(result.outcome, "pass")
        self.assertEqual(report_rows(result.measurement, "findings"), [])

    def test_comments_none_elisp_bom_prevents_shebang_exemption(self) -> None:
        self.add_file("a.el", "\ufeff#!/usr/bin/emacs --script\n(list 1)\n")
        check = self.check_comments_none(1)
        self.assertEqual(report_rows(check, "measurement", "findings"), [
            {"path": "a.el", "line": 1, "text": "#!/usr/bin/emacs --script"},
        ])

    def test_comments_none_elisp_near_matches(self) -> None:
        self.add_file("sample.el", fixture_source("elisp").replace(
            ";;; Code:", ";;; Code: extra\n;; prose",
        ).replace("sample.el ends here", "another.el ends here"))
        check = self.check_comments_none(1)
        self.assertEqual([row["text"] for row in report_rows(check, "measurement", "findings")], [
            ";;; Code: extra", ";; prose", ";;; another.el ends here",
        ])

    def test_comments_none_elisp_code_requires_exact_commentary(self) -> None:
        rows = [(1, "Documentation:", ";;; Documentation:"), (2, "Code:", ";;; Code:")]
        self.assertEqual(comments.elisp_exempt_lines(rows, "sample.el", (3, 3, 1, 2), emacs_script=False),
                         set())
        self.add_file("sample.el", ";;; Documentation:\n;;; Code:\n(message \"ok\")\n")
        check = self.check_comments_none(1)
        self.assertEqual([row["text"] for row in report_rows(check, "measurement", "findings")], [
            ";;; Documentation:", ";;; Code:",
        ])

    def test_comments_none_elisp_unterminated_source(self) -> None:
        self.add_file("sample.el", "(list 1\n")
        check = self.check_comments_none(1)
        self.assertEqual(check["outcome"], "error")
        self.assertIn("cannot read sample.el", report_text(check, "reason"))

    def test_comments_none_unknown_files_report_missing_readers_with_findings(self) -> None:
        self.add_file("a.unknown", "unknown source\n")
        self.add_file("a.py", "# first\n# second\n")
        self.add_file("z.py", "x = 1  # c\n")
        self.add_file("z.unknown", "unknown source\n")
        check = self.check_comments_none(1)
        self.assertEqual(check["outcome"], "fail")
        self.assertEqual(report_rows(check, "measurement", "missing_readers"), [
            {"language": None, "driver": "comments", "paths": ["a.unknown", "z.unknown"]},
        ])
        self.assertEqual(report_rows(check, "measurement", "findings"), [
            {"path": "a.py", "line": 1, "text": "# first"},
            {"path": "a.py", "line": 2, "text": "# second"},
            {"path": "z.py", "line": 1, "text": "# c"},
        ])

    def test_comments_names_language_without_a_measurement(self) -> None:
        self.add_file("sample.js", "let value = 1;\n")
        check = self.check_comments_none(1)
        self.assertEqual(check["outcome"], "unsupported")
        self.assertEqual(report_rows(check, "measurement", "missing_readers"), [
            {"language": "javascript", "driver": "comments", "paths": ["sample.js"]},
        ])

    def shell_check(
        self,
        path: str,
        source: str,
        tree: Mapping[str, object],
        *,
        timing: _ShellTiming = _DEFAULT_SHELL_TIMING,
    ) -> CheckResult:
        elapsed = timing.elapsed
        decode_budget = timing.decode_budget
        scan_expires = timing.scan_expires
        self.add_file(path, source)
        config = load_config(self.repo)
        check = config.checks["comments"]
        paths, classes, violations = inventory.Inventory(self.repo, config).classify()
        self.assertEqual(violations, [])
        self.assertIn(path, paths)
        context = adapters.AdapterContext(
            self.repo, config, check, [path], classes, "check", {}, self.repo,
            language_drivers=adapters.language_drivers(),
            inventory_files=paths,
        )
        try:
            shell_syntax = import_module("quality_gate.shell_syntax")
        except ModuleNotFoundError as error:
            if error.name != "quality_gate.shell_syntax":
                raise
            return comments._run_comments(context)
        result = runner.RunResult((), "completed", 0, stdout=json.dumps(tree).encode())
        decode_tree = shell_syntax._decode_tree
        comment_nodes = shell_lang._shell_comment_nodes

        def decode(
            encoded: bytes, filename: str, required: ShellFields,
        ) -> JsonObject:
            parsed: JsonObject = decode_tree(encoded, filename, required)
            deadline.seconds = decode_budget
            return parsed

        def scan(parsed: JsonObject) -> Iterator[JsonObject]:
            yield from comment_nodes(parsed)
            if scan_expires:
                deadline.seconds = 0

        with (
            mock.patch.object(shell_syntax, "tool_binary", return_value=self.base / "shfmt"),
            mock.patch.object(shell_syntax, "run", return_value=result) as run,
            mock.patch.object(shell_syntax, "_decode_tree", side_effect=decode),
            mock.patch.object(shell_lang, "_shell_comment_nodes", side_effect=scan),
            runner.CheckDeadline.scope("comments", time.monotonic() - elapsed, 30) as deadline,
        ):
            checked = comments._run_comments(context)
        if elapsed < 30:
            run.assert_called_once()
            self.assertEqual(run.call_args.args[0][-1], path)
            self.assertEqual(run.call_args.kwargs["stdin"], source.encode())
        else:
            run.assert_not_called()
        return checked

    def test_read_shell_requires_a_shell_parser(self) -> None:
        with self.assertRaisesRegex(ValueError, r"sample\.sh: shell parser is required"):
            shell_lang.read_shell(self.repo, ["sample.sh"], None)

    def test_read_comments_returns_parsed_findings_and_checks_the_deadline(self) -> None:
        path = "sample.sh"
        self.add_file(path, "# note\n")
        tree: JsonObject = {"Hash": {"Line": 2}, "Text": " note"}
        source = self.repo / path
        with mock.patch.object(shell_syntax, "parse_shell", return_value=tree):
            findings = shell_lang._read_comments(
                comments.CommentSource(self.repo, lambda budget: budget, 30), source, path,
            )
        self.assertEqual(findings, [comments.Finding(path, 2, "# note")])
        with (
            mock.patch.object(shell_syntax, "parse_shell", return_value=tree),
            self.assertRaisesRegex(ValueError, "shfmt deadline exceeded"),
        ):
            shell_lang._read_comments(
                comments.CommentSource(self.repo, lambda _budget: 0, 30), source, path,
            )

    def test_comments_none_shell_findings(self) -> None:
        source = "# full line\ntrue  # inline\n# shellcheck disable=SC2086\ntrue\n#\n#!/bin/sh\n"
        tree = {
            "Stmts": [
                {"Comments": [{"Hash": {"Line": 1}, "Text": " full line"},
                              {"Hash": {"Line": 2}, "Text": " inline"}]},
                {"Comments": [{"Hash": {"Line": 3}, "Text": " shellcheck disable=SC2086"}]},
            ],
            "Last": [{"Hash": {"Line": 5}}, {"Hash": {"Line": 6}, "Text": "!/bin/sh"}],
        }
        result = self.shell_check("sample.sh", source, tree)
        self.assertEqual(result.outcome, "fail")
        self.assertEqual(report_rows(result.measurement, "findings"), [
            {"path": "sample.sh", "line": 1, "text": "# full line"},
            {"path": "sample.sh", "line": 2, "text": "# inline"},
            {"path": "sample.sh", "line": 3, "text": "# shellcheck disable=SC2086"},
            {"path": "sample.sh", "line": 5, "text": "#"},
            {"path": "sample.sh", "line": 6, "text": "#!/bin/sh"},
        ])

    def test_comments_none_shell_shebang_and_literals(self) -> None:
        tree = {"Stmts": [
            {"Comments": [{"Hash": {"Line": 1}, "Text": "!/usr/bin/env bash"}],
             "Cmd": {"Args": [{"Parts": [{"Value": "# inside a string"}]}]}},
            {"Redirs": [{"Hdoc": {"Parts": [{"Value": "# inside a heredoc\n"}]}}]},
        ]}
        result = self.shell_check("sample", fixture_source("shell"), tree)
        self.assertEqual(result.outcome, "pass", result.reason or "")
        self.assertEqual(report_rows(result.measurement, "findings"), [])

    def test_comments_none_shell_indented_shebang(self) -> None:
        tree = {"Last": [{"Hash": {"Line": 1}, "Text": "!/bin/sh"}]}
        result = self.shell_check("sample.bash", "  #!/bin/sh\n", tree)
        self.assertEqual(result.outcome, "fail")
        self.assertEqual(report_rows(result.measurement, "findings"), [
            {"path": "sample.bash", "line": 1, "text": "#!/bin/sh"},
        ])

    def test_comments_none_shell_dispatch_uses_inventory_detection(self) -> None:
        for path, shebang, line in (("sample.sh", "", 1), ("script", "#!./bash\n", 2)):
            with self.subTest(path=path):
                rows = [{"Hash": {"Line": line}, "Text": " shell comment"}]
                if shebang:
                    rows.insert(0, {"Hash": {"Line": 1}, "Text": "!./bash"})
                result = self.shell_check(path, shebang + "# shell comment\ntrue\n", {"Last": rows})
                expected = [{"path": path, "line": line, "text": "# shell comment"}]
                if shebang:
                    expected.insert(0, {"path": path, "line": 1, "text": "#!./bash"})
                self.assertEqual(report_rows(result.measurement, "findings"), expected)

    def test_comments_none_unknown_interpreter_leaves_shell_suffix_in_charge(self) -> None:
        source = "#!/bin/zsh\n# shell comment\ntrue\n"
        tree = {"Stmts": [{"Comments": [
            {"Hash": {"Line": 1}, "Text": "!/bin/zsh"},
            {"Hash": {"Line": 2}, "Text": " shell comment"},
        ]}]}
        result = self.shell_check("script.sh", source, tree)
        self.assertEqual(result.outcome, "fail")
        self.assertEqual(report_rows(result.measurement, "findings"), [
            {"path": "script.sh", "line": 2, "text": "# shell comment"},
        ])

    def test_comments_none_polyglot_uses_inventory_shell_language(self) -> None:
        for shebang in (
            "#!/bin/sh",
            "#!/usr/bin/env bash5",
            "#!/usr/bin/env -S bash5.1 -e",
            "#!/bin/rbash",
        ):
            with self.subTest(shebang=shebang):
                source = f'{shebang}\n""":"\n# shell-only comment\ntrue\n":"""\n'
                tree = {"Stmts": [{"Comments": [
                    {"Hash": {"Line": 1}, "Text": shebang[1:]},
                    {"Hash": {"Line": 3}, "Text": " shell-only comment"},
                ]}]}
                result = self.shell_check("polyglot.py", source, tree)
                self.assertEqual(result.outcome, "fail")
                self.assertEqual(report_rows(result.measurement, "findings"), [
                    {"path": "polyglot.py", "line": 3, "text": "# shell-only comment"},
                ])

    def test_comments_none_selected_extensionless_python_symlink(self) -> None:
        self.add_file("source.py", fixture_source("python"))
        (self.repo / "sample").symlink_to("source.py")
        self.assertEqual(report_rows(self.check_comments_none(0), "measurement", "findings"), [])

    def test_inventory_reuses_selected_symlink_language(self) -> None:
        self.add_file("source.py", fixture_source("python"))
        link = self.repo / "sample"
        link.symlink_to("source.py")
        try:
            config: Config | None = load_config(self.repo)
        except ConfigError:
            config = None
        self.assertIsNotNone(config)
        assert config is not None
        with mock.patch.object(inventory, "_shebang_line", wraps=inventory._shebang_line) as reads:
            _, classes, violations = inventory.Inventory(self.repo, config).classify()
            self.assertEqual(violations, [])
            self.assertNotIn(mock.call(link), reads.call_args_list)
            for _ in range(2):
                self.assertEqual(
                    inventory.source_languages(self.repo, ["sample"], classes),
                    {"sample": "python"},
                )
        self.assertEqual(reads.call_args_list.count(mock.call(link)), 1)

    def test_inventory_does_not_open_unselected_extensionless_symlink(self) -> None:
        config = self.read_file("quality-gate.toml") + """
[[rule]]
pattern = "linked"
class = "doc"
reason = "Reference outside the repository"
"""
        self.write_config(config)
        target = self.base / "unreadable"
        target.write_text(fixture_source("python"), encoding="utf-8")
        target.chmod(0)
        link = self.repo / "linked"
        link.symlink_to(target)

        with mock.patch.object(inventory, "_shebang_line", wraps=inventory._shebang_line) as reads:
            paths, classes, violations = inventory.Inventory(
                self.repo, load_config(self.repo),
            ).classify()
        self.assertEqual(violations, [])
        self.assertIn("linked", paths)
        self.assertEqual(classes["linked"], "doc")
        self.assertNotIn(mock.call(link), reads.call_args_list)

    def test_comments_none_shell_deadline_already_spent(self) -> None:
        result = self.shell_check("sample.sh", "true\n", {}, timing=_ShellTiming(elapsed=31))
        self.assertEqual(result.outcome, "error")
        self.assertIn("cannot read sample.sh: shfmt deadline exceeded", result.reason or "")

    def test_comments_none_shell_deadline_spent_during_decoding(self) -> None:
        tree = {"Last": [{"Hash": {"Line": 1}, "Text": " late"}]}
        result = self.shell_check("sample.sh", "# late\n", tree, timing=_ShellTiming(decode_budget=0))
        self.assertEqual(result.outcome, "error")
        self.assertIn("cannot read sample.sh: shfmt deadline exceeded", result.reason or "")
        self.assertEqual(report_rows(result.measurement, "findings"), [])

    def test_comments_none_shell_deadline_spent_during_scan(self) -> None:
        tree = {"Last": [{"Hash": {"Line": 1}, "Text": " late"}]}
        result = self.shell_check("sample.sh", "# late\n", tree, timing=_ShellTiming(scan_expires=True))
        self.assertEqual(result.outcome, "error")
        self.assertIn("cannot read sample.sh: shfmt deadline exceeded", result.reason or "")
        self.assertEqual(report_rows(result.measurement, "findings"), [])

    def test_comments_none_shell_schema_error(self) -> None:
        tree = {"Last": [{"Hash": {}, "Text": " missing position"}]}
        result = self.shell_check("sample.sh", "# missing position\n", tree)
        self.assertEqual(result.outcome, "error")
        self.assertIn("cannot read sample.sh", result.reason or "")
        self.assertIn("missing field Hash.Line", result.reason or "")
        self.assertEqual(report_rows(result.measurement, "findings"), [])

    def test_comments_makefile_finds_make_and_shell_comments(self) -> None:
        self.add_file("Makefile", (
            "VALUE := value # make\n"
            "all:\n"
            "\t@# shell\n"
            "\t@echo word#suffix # inline\n"
            ".RECIPEPREFIX := >\n"
            "second: ; @# same line\n"
            ">@echo '# quoted' \\\n"
            ">  argument # custom prefix\n"
        ))
        check = self.check_comments_none(1)
        self.assertEqual(report_rows(check, "measurement", "findings"), [
            {"path": "Makefile", "line": 1, "text": "# make"},
            {"path": "Makefile", "line": 3, "text": "# shell"},
            {"path": "Makefile", "line": 4, "text": "# inline"},
            {"path": "Makefile", "line": 6, "text": "# same line"},
            {"path": "Makefile", "line": 8, "text": "# custom prefix"},
        ])
        self.assertNotIn("missing_readers", report_object(check, "measurement"))

    def test_comments_makefile_allows_literal_hashes(self) -> None:
        self.add_file("sample.mk", (
            "VALUE := \\#\n"
            "HASH := $(strip $(subst #,x,y))\n"
            "define MESSAGE\n"
            "# part of the variable value\n"
            "endef\n"
            "all:\n"
            '\t@echo "# quoted" word#suffix\n'
            "\t@echo $(subst #,x,y)\n"
            "\t@echo 'continued \\\n"
            "\t# quoted in a continuation'\n"
        ))
        self.assertEqual(report_rows(self.check_comments_none(0), "measurement", "findings"), [])

    def test_comments_toml_finds_hashes_outside_strings(self) -> None:
        self.add_file("sample.toml", 'value = "quoted # hash" # real\n# full\n')
        self.assertEqual(report_rows(self.check_comments_none(1), "measurement", "findings"), [
            {"path": "sample.toml", "line": 1, "text": "# real"},
            {"path": "sample.toml", "line": 2, "text": "# full"},
        ])

    def test_comments_toml_allows_literal_hashes(self) -> None:
        source = (
            'basic = "escaped \\" # hash"\n'
            "literal = '# hash'\n"
            'multiline = \"\"\"start\n# basic hash\nend\"\"\"\n'
            "multiline_literal = '''start\n# literal hash\nend'''\n"
        )
        self.add_file("sample.toml", source)
        self.assertEqual(report_rows(self.check_comments_none(0), "measurement", "findings"), [])

    def test_a_written_baseline_passes_the_comments_check(self) -> None:
        self.add_file("sample.toml", '[settings]\nname = "reviewed"\n')
        self.assertEqual(report_rows(self.check_comments_none(0), "measurement", "findings"), [])

    def test_comments_yaml_reports_comment_locations(self) -> None:
        self.add_file("workflow.yaml", "# unselected\n")
        self.write_config(self.read_file("quality-gate.toml") + '''
[[rule]]
pattern = "*.yaml"
class = "doc"
reason = "Unmeasured configuration"
''')
        self.add_file("sample.yml", (
            "# full line\n"
            "url: https://example.org/path#fragment # trailing\n"
            "title: It's a workflow # plain scalar\n"
            "items: [one, 'two # literal'] # flow\n"
        ))
        check = self.check_comments_none(1)
        self.assertEqual(report_rows(check, "measurement", "findings"), [
            {"path": "sample.yml", "line": 1, "text": "# full line"},
            {"path": "sample.yml", "line": 2, "text": "# trailing"},
            {"path": "sample.yml", "line": 3, "text": "# plain scalar"},
            {"path": "sample.yml", "line": 4, "text": "# flow"},
        ])
        self.assertIn("sample.yml:2", [row["location"] for row in report_rows(check, "findings")])

    def test_comments_yaml_respects_quoted_and_block_scalars(self) -> None:
        self.add_file("sample.yaml", (
            "---\n"
            "name: !!str 'It''s # literal'\n"
            'value: "escaped \\" # literal\n'
            '# still quoted"\n'
            "items: [plain,\n"
            "  'quoted # literal', {key: 'nested # literal'}\n"
            "]\n"
            "description: plain scalar\n"
            "  'part of the plain scalar # trailing\n"
            "steps:\n"
            "  - run: |2- # header\n"
            "      # shell comment\n"
            "      printf '%s\\n' '# literal'\n"
            "    # outside the block\n"
            "    name: >+\n"
            "\n"
            "      # folded text\n"
            "  # outside the folded block\n"
        ))
        self.assertEqual(report_rows(self.check_comments_none(1), "measurement", "findings"), [
            {"path": "sample.yaml", "line": 9, "text": "# trailing"},
            {"path": "sample.yaml", "line": 11, "text": "# header"},
            {"path": "sample.yaml", "line": 14, "text": "# outside the block"},
            {"path": "sample.yaml", "line": 18, "text": "# outside the folded block"},
        ])

    def test_yaml_plain_continuation_keeps_quotes_as_text(self) -> None:
        scanner = comments._YamlComments(plain_parent=0)
        continuation = "  'plain text # trailing"
        self.assertTrue(scanner._continues_plain(continuation, 2))
        self.assertEqual(scanner._start(continuation, 2), continuation.index("#"))
        self.assertIsNone(scanner.quote)
        self.assertFalse(scanner._continues_plain("  # comment", 2))
        self.assertFalse(scanner._continues_plain("next: value", 0))

    def test_yaml_flow_separator_allows_tight_mapping_entries(self) -> None:
        scanner = comments._YamlComments(flow_depth=1)
        self.assertTrue(scanner._separator(':"value"', 0))
        self.assertFalse(comments._YamlComments()._separator(':"value"', 0))
        line = '  {"key":"# quoted"}] # trailing'
        self.assertEqual(scanner._scan_line(line, 2, 2), line.index("# trailing"))
        self.assertEqual(scanner.flow_depth, 0)

    def test_yaml_block_reader_uses_the_parent_indent(self) -> None:
        scanner = comments._YamlComments()
        line = "    run: |+2 # header"
        start = line.index("|")
        self.assertEqual(scanner._node_end(line, start, 4), line.index(" #"))
        self.assertIsNone(scanner.scan("      # block text"))
        self.assertEqual(scanner.scan("     # dedented comment"), 5)

        inferred = comments._YAML_BLOCK_HEADER.fullmatch(">-")
        assert inferred is not None
        scanner._set_block(inferred, 4)
        self.assertIsNone(scanner.scan(""))
        self.assertIsNone(scanner.scan("       # first content line"))
        self.assertEqual(scanner.scan("      # dedented comment"), 6)

    def test_comments_policy_covers_the_clean_workflow(self) -> None:
        path = ".github/workflows/check.yml"
        workflow = (GATE / path).read_text(encoding="utf-8").splitlines()
        self.assertEqual([
            f"{path}:{number}: {line.strip()}"
            for number, line in enumerate(workflow, 1) if line.startswith("    # Fixed at about ")
        ], [])
        config = load_config(GATE)
        check = config.checks["comments"]
        _, classes, _ = inventory.Inventory(GATE, config).classify()
        selected, _ = inventory.select_files(config, check, [path], classes)
        self.assertEqual(selected, [path])
        context = adapters.AdapterContext(
            GATE, config, check, [path], classes, "check", {}, self.repo,
            language_drivers=adapters.language_drivers(), inventory_files=[path],
        )
        result = comments._run_comments(context)
        self.assertEqual(result.outcome, "pass", result.reason)
        self.assertEqual(result.measurement, {"findings": []})

    def test_make_recipe_prefix_can_reset_to_tab(self) -> None:
        scanner = comments._MakeComments(prefix=">")
        scanner.update_rule(".RECIPEPREFIX :=", rule=False)
        self.assertEqual(scanner.prefix, "\t")
        scanner.update_rule("all:", rule=True)
        self.assertEqual(scanner.scan("# between recipe lines"), 0)
        self.assertEqual(scanner.scan("\t@# recipe"), 2)

    def test_make_code_drops_directive_and_recipe_comments(self) -> None:
        text = "NAME = a.py # b.py\n# c.py\nrun: d.py\n\tpython3 e.py # f.py\n"
        try:
            code = comments.make_code(text)
        except NotImplementedError as error:
            self.fail(f"the makefile reader cannot drop comments: {error}")
        self.assertEqual(code, "NAME = a.py \n\nrun: d.py\n\tpython3 e.py \n")

    def test_make_recipes_read_as_the_shell_receives_them(self) -> None:
        text = (
            "TOOL ?= emacs\n"
            "TOOL ?= other\n"
            "FLAGS := -Q # quiet\n"
            "FLAGS += --batch\n"
            "EXTRA += -L \\\n  lisp\n"
            "RUN = $(TOOL) ${FLAGS}\n"
            "LOOP = $(LOOP)\n"
            "define BLOCK\n"
            "TOOL = ignored\n"
            "endef\n"
            "run: ; @$(RUN) $(EXTRA)\n"
            "\t-+echo $(LOOP) $$HOME $(shell cat $(TOOL))\n"
            "\t# kept for the shell\n"
            ".RECIPEPREFIX := >\n"
            "other:\n"
            ">$(UNSET) # trailing\n"
        )
        try:
            recipes = list(comments.make_recipes(text))
        except NotImplementedError as error:
            self.fail(f"the makefile reader cannot read recipes: {error}")
        computed = "\ue000"
        self.assertEqual(recipes, [
            (12, "emacs -Q --batch -L lisp"),
            (13, f"echo {computed} $HOME {computed}"),
            (14, "# kept for the shell"),
            (17, f"{computed} # trailing"),
        ])

    def test_make_reader_tracks_a_comment_on_a_continued_recipe(self) -> None:
        path = "rules.mk"
        self.add_file(path, "all:\n\t@echo \\\n\t argument # real\n")
        self.assertEqual(comments._make_comments(self.repo / path, path), [
            comments.Finding(path, 3, "# real"),
        ])

    def test_make_reader_keeps_a_comment_on_a_trailing_continuation(self) -> None:
        path = "rules.mk"
        self.add_file(path, "all:\n\t# real \\")
        self.assertEqual(comments._make_comments(self.repo / path, path), [
            comments.Finding(path, 2, "# real \\"),
        ])

    def test_toml_reader_tracks_a_comment_after_a_multiline_string(self) -> None:
        path = "settings.toml"
        self.add_file(path, 'value = """start\n# literal\nend""" # real\n')
        self.assertEqual(comments._toml_comments(self.repo / path, path), [
            comments.Finding(path, 3, "# real"),
        ])

    def test_config_comment_drivers_report_decode_errors_with_paths(self) -> None:
        source = comments.CommentSource(
            self.repo, runner.CheckDeadline.remaining, 30,
        )
        for path, measure in (("rules.mk", comments.measure_make), ("settings.toml", comments.measure_toml)):
            with self.subTest(path=path):
                (self.repo / path).write_bytes(b"\xff")
                findings, errors = measure(source, [path])
                self.assertEqual(findings, [])
                error, = errors
                self.assertEqual(error.path, path)
                self.assertIn(f"cannot read {path}", error.text)

    def test_comments_none_measures_gate_package_directly(self) -> None:
        files = [
            path.relative_to(GATE).as_posix()
            for path in (GATE / "quality_gate").rglob("*") if path.suffix in {".py", ".el"}
        ]
        self.assertIn("quality_gate/history.py", files)
        classified = {
            path: inventory.Source.of_file(GATE / path).language
            for path in files
        }
        findings, errors = comments._measure(
            comments.CommentSource(GATE, runner.CheckDeadline.remaining, 30),
            files,
            classified,
            driver_for=languages.Languages(adapters.language_drivers()).reader("comments"),
        )
        self.assertEqual(errors, [])
        self.assertEqual(findings, [])
