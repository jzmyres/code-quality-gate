"""Exercise shell CRAP with Bash processes started by a real test check."""
from __future__ import annotations

import json
from subprocess import CompletedProcess

from support import (
    SHARD_RUNNER, FixtureCase, output, report_field, report_rows, report_text, report_value,
)
from support_python_tests import tests_config

__all__ = ()


SHELL_CHECK = '''
[checks.shell-crap]
adapter = "crap"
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

    def test_duplicate_definitions_are_scored_separately(self) -> None:
        self.add_file(
            "example.sh",
            SIMPLE_SCRIPT
            + "hello() {\n    if true; then\n        printf 'again\\n'\n    fi\n}\n",
        ).chmod(0o755)
        result, document = self.run_json("--only", "shell-crap", env=self.default_tool_env())
        self.assertEqual(result.returncode, 1, output(result))
        check = self.check_by_id(document, "shell-crap")
        self.assertEqual(check["outcome"], "fail")
        findings = {
            report_text(row, "subject"): (
                report_text(row, "location"),
                report_field(row, int, "measurement", "cc"),
            )
            for row in report_rows(check, "findings")
        }
        self.assertEqual(findings, {
            "example.sh:<module>": ("example.sh:1-10", 1),
            "example.sh:hello@2": ("example.sh:2-4", 1),
            "example.sh:hello@6": ("example.sh:6-10", 2),
        })
        self.assertNotIn("duplicate function identity", result.stderr)

    def add_branchy_file(self) -> None:
        self.add_file("example.sh", SIMPLE_SCRIPT + """
branchy:uncovered() {
    if true && false; then
        printf 'first\\n'
    else
        printf 'second\\n'
    fi
}

decisions() {
    if true; then :; elif false; then :; fi
    while false; do :; done
    until true; do :; done
    for value in first second; do :; done
    case "$value" in first|second) :;; *) :;; esac
    true || false
    [[ true && false ]]
}
""").chmod(0o755)


    def test_branchy_shell_functions_carry_their_scores(self) -> None:
        self.add_branchy_file()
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
        self.assertIn("not measured: 1 (no Bash trace (#!/bin/sh))", result.stderr)

    def test_the_ledger_names_a_script_without_a_trace(self) -> None:
        self.add_file("example.sh", SIMPLE_SCRIPT).chmod(0o755)
        self.add_file("idle.sh", "#!/bin/sh\nexit 0\n").chmod(0o755)
        result, document = self.run_json("--only", "shell-crap", env=self.default_tool_env())
        self.assertIn("ledger", document, output(result))
        self.assertIn({
            "check": "shell-crap", "rule": "crap", "language": "bash", "status": "measured",
            "reason": "read by checks.shell-crap, except idle.sh: no Bash trace (#!/bin/sh)",
            "paths": ["example.sh", "idle.sh"],
        }, report_rows(document, "ledger"))

    def test_failed_required_check_makes_coverage_unsupported(self) -> None:
        self.add_file("example.sh", SIMPLE_SCRIPT.replace("hello\n", "exit 1\n")).chmod(0o755)
        result, document = self.run_json("--only", "shell-crap", env=self.default_tool_env())
        self.assertEqual(result.returncode, 1, output(result))
        self.assertEqual(self.check_by_id(document, "tests")["outcome"], "fail")
        check = self.check_by_id(document, "shell-crap")
        self.assertEqual(check["outcome"], "unsupported")
        self.assertEqual(check["reason"], "coverage unreliable: tests did not pass")

    def test_tracing_is_inherited_by_nested_bash_and_kept_out_of_test_output(self) -> None:
        command = ["{python}", SHARD_RUNNER, "-s", "tests"]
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


BASH_SUITE_CONFIG = '''
schema = 2


[checks.tests]
adapter = "tests"
[checks.tests.python]
run = ["bash", "tests/suite.sh"]
tests_pattern = "^Ran (\\\\d+) tests? in"

'''

BASH_SUITE = "#!/bin/bash\nprintf 'Ran 1 test in 0.001s\\n'\n"


class SuiteUnionTests(FixtureCase):
    """Score Bash from the union of the lines that every suite ran."""

    enforce_profile = True

    def test_each_suite_adds_the_lines_it_ran(self) -> None:
        (self.repo / "a.py").unlink()
        self.add_file("example.sh", (
            "#!/bin/bash\none() {\n    printf 'one\\n'\n}\n"
            "two() {\n    printf 'two\\n'\n}\n\"$1\"\n"
        )).chmod(0o755)
        policy = 'schema = 2\n\n[api_shape]\nerror_root = "errors.PackageError"\n'
        for name in ("one", "two"):
            self.add_file(f"tests/test_{name}.py", (
                "import subprocess\nimport unittest\n\n\nclass RunScript(unittest.TestCase):\n"
                "    def test_script(self) -> None:\n"
                f"        ran = subprocess.run(['./example.sh', '{name}'], capture_output=True, text=True)\n"
                f"        self.assertEqual(ran.stdout, '{name}\\n')\n"
            ))
            policy += (
                f'\n[checks.tests-{name}]\nadapter = "tests"\n\n[checks.tests-{name}.python]\n'
                f'run = ["{{python}}", "-m", "unittest", "tests/test_{name}.py"]\n'
                "tests_pattern = '^Ran (\\d+) tests? in'\n"
            )
        self.write_config(policy)
        result, document = self.run_json("--only", "shell-crap", env=self.default_tool_env())
        self.assertEqual(result.returncode, 0, output(result))
        rows = report_rows(self.check_by_id(document, "shell-crap"), "findings")
        self.assertEqual({row["subject"]: row["value"] for row in rows}, {
            "example.sh:<module>": 1.0, "example.sh:one": 1.0, "example.sh:two": 1.0,
        })


class BashOnlySuiteTests(FixtureCase):
    def setUp(self) -> None:
        super().setUp()
        (self.repo / "a.py").unlink()
        self.write_config(BASH_SUITE_CONFIG)
        self.add_file("tests/suite.sh", BASH_SUITE)

    def test_bash_only_suite_passes_without_the_coverage_wheel(self) -> None:
        result, document = self.run_json(
            "--full",
            tools_dir=self.base / "empty-tools",
            env={"PATH": self.restricted_path("git", "bash")},
        )
        self.assertEqual(result.returncode, 0, output(result))
        self.assertEqual(document["decision"], "accepted")
        check = self.check_by_id(document, "tests")
        self.assertEqual(check["outcome"], "pass")
        self.assertEqual(report_value(check, "measurement", "tests"), 1)

    def run_bash_only_example(
        self, *, commit: bool,
    ) -> tuple[CompletedProcess[str], dict[str, object]]:
        """Run the gated suite over the example script, committed as the base when asked."""
        self.add_file("example", SIMPLE_SCRIPT).chmod(0o755)
        self.add_file("tests/suite.sh", BASH_SUITE + "bash example\n")
        if commit:
            self.commit_all("fixture base")
        return self.run_json(
            "--full",
            tools_dir=self.restricted_tools("shfmt"),
            env={"PATH": self.restricted_path("git", "bash")},
        )

    def test_extensionless_bash_source_is_traced_without_the_coverage_wheel(self) -> None:
        source = SHELL_CHECK.replace("shell]", "source]")
        self.write_config(BASH_SUITE_CONFIG + source)
        result, document = self.run_bash_only_example(commit=False)
        self.assertEqual(result.returncode, 0, output(result))
        functions = report_rows(self.check_by_id(document, "shell-crap"), "findings")
        self.assertEqual(
            [(row["subject"], report_value(row, "measurement", "executed")) for row in functions],
            [("example:<module>", 1), ("example:hello", 1)],
        )

    def test_bash_only_clean_source_passes_shape_and_crap(self) -> None:
        source = SHELL_CHECK.replace("shell]", "source]")
        self.write_config(BASH_SUITE_CONFIG + source + """
[checks.shape]
adapter = "shape"
crap_check = "shell-crap"
""")
        result, document = self.run_bash_only_example(commit=True)
        self.assertEqual(result.returncode, 0, output(result))
        self.assertEqual(document["decision"], "accepted")
        shape_check = self.check_by_id(document, "shape")
        self.assertEqual(shape_check["outcome"], "pass")
        self.assertEqual(report_value(shape_check, "measurement", "functions"), 1)
        self.assertEqual(self.check_by_id(document, "shell-crap")["outcome"], "pass")

    def test_missing_bash_is_a_gap(self) -> None:
        result, document = self.run_json(
            "--only", "tests",
            env={**self.default_tool_env(), "PATH": self.restricted_path("git")},
        )
        check = self.check_by_id(document, "tests")
        self.assert_missing_tool(result, check, language="bash", tool="bash")

    def test_missing_suite_launcher_is_refused_before_launch(self) -> None:
        self.write_config(BASH_SUITE_CONFIG.replace(
            'run = ["bash", "tests/suite.sh"]', 'run = ["./scripts/test.sh"]',
        ))
        result, document = self.run_json("--only", "tests", env=self.default_tool_env())
        self.assertEqual(result.returncode, 2, output(result))
        check = self.check_by_id(document, "tests")
        self.assertEqual(check["outcome"], "error")
        self.assertIn("suite launcher './scripts/test.sh' does not exist", report_text(check, "reason"))
        self.assertNotIn("not measured (missing", result.stderr)
