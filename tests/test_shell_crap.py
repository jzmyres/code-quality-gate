"""Exercise shell CRAP with Bash processes started by a real test check."""
from __future__ import annotations

import json

from support import GATE, FixtureCase, baseline_text, output, report_rows, report_value
from support_python_tests import tests_config

__all__ = ()


SHELL_CHECK = '''
[classes.shell]
code = true
description = "Shell scripts exercised by the suite"
checks = ["tests", "shell-crap"]

[[rule]]
pattern = "*.sh"
class = "shell"
reason = "shell script"

[checks.shell-crap]
adapter = "crap"
enforcement = "enforced"
requires = "tests"
[checks.shell-crap.bash]
'''

SUITE = '''
import subprocess
import unittest


class RunScript(unittest.TestCase):
    def test_script(self):
        result = subprocess.run(["./example.sh"], capture_output=True, text=True)
        self.assertEqual((result.returncode, result.stdout, result.stderr), (0, "hello\\n", ""))
'''

SIMPLE_SCRIPT = "#!/bin/bash\nhello() {\n    printf 'hello\\n'\n}\nhello\n"


class ShellCrapTests(FixtureCase):
    def setUp(self) -> None:
        super().setUp()
        (self.repo / "a.py").unlink()
        self.write_config(tests_config() + SHELL_CHECK)
        self.add_file("tests/test_example.py", SUITE)

    def test_covered_function_passes(self) -> None:
        self.add_file("example.sh", SIMPLE_SCRIPT).chmod(0o755)
        result, document = self.run_json("--only", "shell-crap", env=self.default_tool_env())
        self.assertEqual(result.returncode, 0, output(result))
        check = self.check_by_id(document, "shell-crap")
        self.assertEqual(check["outcome"], "pass")
        findings = report_rows(check, "findings")
        self.assertEqual([row["subject"] for row in findings], ["example.sh:<module>", "example.sh:hello"])
        self.assertEqual([row["value"] for row in findings], [1.0, 1.0])
        self.assertEqual(report_value(findings[1], "measurement", "executed"), 1)

    def test_module_execution_on_the_body_line_does_not_count_for_a_function(self) -> None:
        self.add_file("example.sh", SIMPLE_SCRIPT + "never() { :; }; :\n").chmod(0o755)
        result, document = self.run_json("--only", "shell-crap", env=self.default_tool_env())
        self.assertEqual(result.returncode, 1, output(result))
        check = self.check_by_id(document, "shell-crap")
        findings = report_rows(check, "findings")
        self.assertEqual(
            [(row["subject"], row["value"]) for row in findings if row["blocking"]],
            [("example.sh:never", 2.0)],
        )
        self.assertEqual(findings[-1]["threshold"], 0.0)
        self.assertEqual(report_value(findings[-1], "measurement", "executed"), 0)

    def test_function_measurements_have_no_public_name_rule(self) -> None:
        self.add_file("example.sh", SIMPLE_SCRIPT).chmod(0o755)
        destination = self.base / "map.json"
        result, document = self.run_json(
            "--only", "shell-crap", "--map", str(destination), env=self.default_tool_env(),
        )
        self.assertEqual(result.returncode, 0, output(result))
        check = self.check_by_id(document, "shell-crap")
        rows = {row["subject"]: row for row in report_rows(check, "measurement", "function_measurements")}
        self.assertNotIn("public", rows["example.sh:hello"])
        modules = {
            module["name"]: module
            for module in report_rows(json.loads(destination.read_text(encoding="utf-8")), "modules")
        }
        module = modules.get("root", {})
        self.assertEqual(module.get("ownership"), {"status": "derived", "rule": "top-level folder"})
        self.assertEqual(module.get("public_definitions"), {
            "status": "not measured", "reason": "no public-name rule for shell-crap",
        })

    def add_branchy_file(self, branchy_name: str) -> None:
        self.add_file("example.sh", SIMPLE_SCRIPT + f"""
{branchy_name}() {{
    if true && false; then
        printf 'first\\n'
    else
        printf 'second\\n'
    fi
}}

decisions() {{
    if true; then :; elif false; then :; fi
    while false; do :; done
    until true; do :; done
    for value in first second; do :; done
    case "$value" in first|second) :;; *) :;; esac
    true || false
    [[ true && false ]]
}}
""").chmod(0o755)

    def test_uncovered_branchy_function_is_flagged_with_its_score(self) -> None:
        self.add_branchy_file("branchy:rare")
        result, document = self.run_json("--only", "shell-crap", env=self.default_tool_env())
        self.assertEqual(result.returncode, 1, output(result))
        check = self.check_by_id(document, "shell-crap")
        self.assertEqual(check["outcome"], "fail")
        self.assertIn("example.sh:branchy:rare: value 12.0 exceeds threshold 0.0", result.stderr)
        findings = {row["subject"]: row["value"] for row in report_rows(check, "findings")}
        self.assertEqual(findings["example.sh:decisions"], 110.0)

        self.add_file("shell-baseline.toml", baseline_text(
            [{"subject": "example.sh:branchy:rare", "bound": 12.0, "reason": "known branch debt"},
             {"subject": "example.sh:decisions", "bound": 110.0, "reason": "known decision debt"}],
            check="shell-crap", metric_version="shell-xtrace/1",
        ))
        self.write_config(tests_config() + SHELL_CHECK.replace(
            "[checks.shell-crap.bash]", 'baseline = "shell-baseline.toml"\n[checks.shell-crap.bash]',
        ))
        result, document = self.run_json("--only", "shell-crap", env=self.default_tool_env())
        self.assertEqual(result.returncode, 0, output(result))
        self.assertTrue(self.check_by_id(document, "shell-crap")["satisfied"])

    def test_branchy_shell_functions_carry_their_scores(self) -> None:
        self.add_branchy_file("branchy:uncovered")
        completed, document = self.run_json("--only", "shell-crap", env=self.default_tool_env())
        self.assertEqual(completed.returncode, 1, output(completed))
        check = self.check_by_id(document, "shell-crap")
        self.assertEqual(check["outcome"], "fail")
        scores = {
            row["subject"]: row["value"]
            for row in report_rows(check, "findings")
        }
        self.assertEqual(scores["example.sh:decisions"], 110.0)
        self.assertEqual(scores["example.sh:branchy:uncovered"], 12.0)
        self.assertIn(
            "example.sh:branchy:uncovered: value 12.0 exceeds threshold 0.0",
            completed.stderr,
        )

    def test_sh_shebang_is_reported_as_not_measured(self) -> None:
        self.add_file("example.sh", SIMPLE_SCRIPT.replace("#!/bin/bash", "#!/bin/sh")).chmod(0o755)
        result, document = self.run_json("--only", "shell-crap", env=self.default_tool_env())
        check = self.check_by_id(document, "shell-crap")
        self.assertEqual(check["outcome"], "unsupported")
        self.assertEqual(report_rows(check, "findings"), [])
        self.assertEqual(report_value(check, "measurement", "unmeasured"), [
            {"path": "example.sh", "reason": "no Bash trace (#!/bin/sh)"},
        ])
        self.assertIn("example.sh: not measured", result.stderr)
        self.assertIn("#!/bin/sh", result.stderr)

    def test_failed_required_check_makes_coverage_unsupported(self) -> None:
        self.add_file("example.sh", SIMPLE_SCRIPT.replace("hello\n", "exit 1\n")).chmod(0o755)
        result, document = self.run_json("--only", "shell-crap", env=self.default_tool_env())
        self.assertEqual(result.returncode, 1, output(result))
        self.assertEqual(self.check_by_id(document, "tests")["outcome"], "fail")
        check = self.check_by_id(document, "shell-crap")
        self.assertEqual(check["outcome"], "unsupported")
        self.assertEqual(check["reason"], "coverage unreliable: tests did not pass")

    def test_tracing_is_inherited_by_nested_bash_and_kept_out_of_test_output(self) -> None:
        command = ["{python}", str(GATE / "quality_gate" / "test_shards.py"), "-s", "tests"]
        self.write_config(tests_config(run=json.dumps(command)) + SHELL_CHECK)
        script = SIMPLE_SCRIPT.replace("hello\n", "bash -c '[[ $- == *x* ]]'\ncd tests\nhello\n")
        self.add_file("example.sh", script)
        suite = SUITE.replace('["./example.sh"]', '["bash", "-x", "example.sh"]')
        self.add_file("tests/test_example.py", suite)
        result, document = self.run_json("--only", "shell-crap", env=self.default_tool_env())
        self.assertEqual(result.returncode, 0, output(result))
        self.assertEqual(self.check_by_id(document, "tests")["outcome"], "pass")
        check = self.check_by_id(document, "shell-crap")
        self.assertEqual(check["outcome"], "pass")
        self.assertEqual([row["value"] for row in report_rows(check, "findings")], [1.0, 1.0])
