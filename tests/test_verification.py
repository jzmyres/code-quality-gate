"""Tests for the verification-loss adapter and its ratcheted metrics."""
from __future__ import annotations

import json
import re
import subprocess
import sys
import unittest
from dataclasses import replace
from pathlib import Path
from unittest import mock

from support import report_array, report_field
from support import report_object
from support import report_rows, report_text
from support import (
    PYTHON_COMMON_RULE_LINES,
    PYTHON_TEST_HEADER,
    FixtureCase,
    _FixtureSources,
    cycle_traversal,
    fixture_check,
    fixture_context,
    output,
)
from support_verification import (
    verification_config,
)

from quality_gate import checks, verification
from quality_gate.adapters import language_drivers, load_config
from quality_gate.files import _shebang_line
from quality_gate.gate_result import NOT_APPLICABLE, check_result
from quality_gate.languages import BASH
from quality_gate.policy import GateError
from quality_gate.verification import _measure_exclusions

__all__ = ()


def noqa_source() -> str:
    return "VALUE_0 = 0  # noqa: E501\n"


def _field[Value](value: object, expected: type[Value]) -> Value:
    assert isinstance(value, expected), value
    return value


def _rows[Item](value: object, expected: type[Item]) -> list[Item]:
    assert isinstance(value, list) and all(isinstance(item, expected) for item in value), value
    return value


def verification_with_crap_config() -> str:
    text = verification_config()
    block = (
        "[checks.crap]\n"
        'adapter = "crap"\n'
        'requires = "tests"\n'
        "[checks.crap.python]\n"
        "\n"
    )
    return text.replace("[checks.verification]", block + "[checks.verification]", 1)


def crap_check_block(identifier: str) -> str:
    return (
        f"[checks.{identifier}]\n"
        'adapter = "crap"\n'
        'requires = "tests"\n'
        f"[checks.{identifier}.python]\n"
        "\n"
    )


def verification_with_crap_after_config() -> str:
    """A verification policy whose Python CRAP check is declared after it."""
    text = verification_config()
    text = text.replace("[checks.verification]", "[checks.audit]")
    return text.replace(
        "[[rule]]",
        crap_check_block("risk") + "[[rule]]",
        1,
    )


def verification_with_later_tests_and_crap_config() -> str:
    """A policy whose verification is followed by a test and a CRAP check."""
    text = verification_config(requires=None)
    text = text.replace("[checks.verification]", "[checks.audit]")
    tests2 = (
        "[checks.tests2]\n"
        'adapter = "tests"\n'
        "[checks.tests2.python]\n"
        'run = ["{python}", "-m", "unittest", "discover", "-s", "tests"]\n'
        f"tests_pattern = {json.dumps(r'^Ran (\d+) tests? in')}\n"
        f"skipped_pattern = {json.dumps(r'skipped=(\d+)')}\n\n"
    )
    crap = crap_check_block("risk").replace(
        'requires = "tests"', 'requires = "tests2"'
    )
    return text.replace("[[rule]]", tests2 + crap + "[[rule]]", 1)


def verification_with_two_crap_config() -> str:
    text = verification_with_crap_config()
    return text.replace(
        "[checks.verification]",
        crap_check_block("crap2")
        + "[checks.verification]",
        1,
    )


def with_crap_only_class(text: str) -> str:
    classes = (
        "[classes.crap-only]\n"
        "code = true\n"
        'description = "Measured only by CRAP"\n'
        "\n"
    )
    rule = (
        "[[rule]]\n"
        'pattern = "lib/*.py"\n'
        'class = "crap-only"\n'
        'reason = "only CRAP measures it"\n'
        "\n"
    )
    text = text.replace("[classes.config]", classes + "[classes.config]", 1)
    text = text.replace(
        '[checks.verification]\nadapter = "verification"',
        '[checks.verification]\nadapter = "verification"\nclasses = ["python", "test"]',
        1,
    )
    return text.replace("[[rule]]", rule + "[[rule]]", 1)


def with_pyw_pattern(text: str) -> str:
    text = text.replace(
        'patterns = ["*.py"]', 'patterns = ["*.py", "*.pyw"]', 1
    )
    rule = (
        "[[rule]]\n"
        'pattern = "*.pyw"\n'
        'class = "python"\n'
        'reason = "windowed Python program"\n'
        "\n"
    )
    return text.replace("[[rule]]", rule + "[[rule]]", 1)










class VerificationTests(FixtureCase):
    def finding(
        self, check: dict[str, object], subject: str
    ) -> dict[str, object]:
        for item in _rows(check["findings"], dict):
            if item["subject"] == subject:
                return item
        raise AssertionError(f"no finding {subject!r} in {check['findings']!r}")

    def setUp(self) -> None:
        super().setUp()
        (self.repo / "a.py").unlink()
        self.add_file("pkg/__init__.py", "")
        self.add_file("pkg/mod.py", "VALUE = 1\n")
        self.write_config(verification_config())

    def add_test(self) -> None:
        self.add_file(
            "tests/test_sample.py",
            PYTHON_TEST_HEADER
            + "\nclass Sample(unittest.TestCase):\n"
            "    def test_0(self):\n"
            "        self.assertTrue(True)\n\n",
        )



    def enable_crap(self, config: str | None = None) -> None:
        self.write_config(
            verification_with_crap_config() if config is None else config
        )

    def run_verification(
        self, *args: str
    ) -> tuple[subprocess.CompletedProcess[str], dict[str, object], dict[str, object]]:
        result, document = self.run_json(
            *args, env=self.default_tool_env()
        )
        return result, document, self.check_by_id(document, "verification")

    def failed_verification(
        self, *args: str
    ) -> tuple[subprocess.CompletedProcess[str], dict[str, object], dict[str, object]]:
        result, document, check = self.run_verification(*args)
        self.assertEqual(result.returncode, 1, output(result))
        self.assertEqual(document["decision"], "rejected")
        self.assertEqual(check["outcome"], "fail")
        return result, document, check

    def command_producer(self, summary: str, *, requires: str | None = None) -> None:
        self.add_test()
        text = verification_config(requires=requires).replace(
            'adapter = "tests"', 'adapter = "command"'
        ).replace("[checks.tests.python]\n", "").replace(
            'run = ["{python}", "-m", "unittest", "discover", "-s", "tests"]',
            f"run = {json.dumps([sys.executable, '-c', f'print({summary!r})'])}",
        )
        self.write_config(text)



    def test_command_producer_counts_are_carried_into_verification(self) -> None:
        self.command_producer("Ran 10 tests in 0.1s\nskipped=2")
        result, document, check = self.run_verification()
        self.assertEqual(self.check_by_id(document, "tests")["outcome"], "pass")
        skipped = self.finding(check, "tests:tests:skipped")
        self.assertEqual(skipped["value"], 2)
        self.assertEqual(skipped.get("measurement"), {"ran": 10, "skipped": 2})
        subjects = [str(row["subject"]) for row in report_rows(check, "findings")]
        self.assertFalse(any(":not-run:" in subject for subject in subjects))
        self.assertIn("check: verification: tests: not measured (no test source)", result.stderr)
        self.assertIn(
            {"language": None, "driver": "test source", "paths": []},
            report_rows(check, "measurement", "missing_readers"),
        )

    def test_verification_requires_accepts_command_producer(self) -> None:
        self.command_producer("Ran 1 test in 0.1s", requires="tests")
        result, _document, check = self.run_verification()
        self.assertEqual(result.returncode, 0, output(result))
        self.assertEqual(self.finding(check, "tests:tests:skipped")["value"], 0)

    def test_command_count_survives_bounded_output(self) -> None:
        self.command_producer("Ran 3 tests in 0.1s")
        self.add_file(
            "tests/long_summary.py",
            "print('x' * (1024 * 1024 + 1))\n"
            "print('Ran 3 tests in 0.1s')\n",
        )
        config = self.repo / "quality-gate.toml"
        text = config.read_text(encoding="utf-8")
        self.write_config(text.replace(
            json.dumps([sys.executable, "-c", "print('Ran 3 tests in 0.1s')"]),
            json.dumps([sys.executable, "tests/long_summary.py"]),
        ))
        result, document, _check = self.run_verification()
        self.assertEqual(result.returncode, 0, output(result))
        producer = self.check_by_id(document, "tests")
        self.assertEqual(producer["measurement"], {"tests": 3})

    def test_unmatched_command_summary_leaves_verification_unmeasured(self) -> None:
        self.command_producer("no test summary")
        result, document, check = self.run_verification()
        self.assertEqual(result.returncode, 1, output(result))
        producer = self.check_by_id(document, "tests")
        self.assertEqual(producer["outcome"], "unsupported")
        self.assertIn("tests_pattern", report_text(producer, "reason"))
        self.assertIn("did not match", report_text(producer, "reason"))
        self.assertNotIn("measurement", producer)
        self.assertEqual(check["outcome"], "unsupported")
        self.assertEqual(check["findings"], [])
        self.assertNotIn("measurement", check)
        self.assertIn("test counts unreliable: tests did not pass", _field(check["reason"], str))


    def test_a_test_check_without_test_flagged_files_is_not_measured(self) -> None:
        self.write_config(verification_config().replace(
            "test = true\n", "",
        ))
        self.add_test()
        result, _document, check = self.run_verification()
        self.assertEqual(result.returncode, 0, output(result))
        self.assertNotIn(":not-run:", json.dumps(check["findings"]))
        self.assertIn("check: verification: tests: not measured (no suite file)", result.stderr)
        self.assertIn(
            {"language": "python", "driver": "suite file", "paths": []},
            report_rows(check, "measurement", "missing_readers"),
        )


    def test_python_suite_files_come_from_test_flagged_classes(self) -> None:
        self.write_config(verification_config())
        self.add_test()
        self.add_file("tests/support_helper.py", "VALUE = 1\n")
        result, _document, check = self.run_verification()
        not_run = [
            row["subject"] for row in _rows(check["findings"], dict)
            if ":not-run:" in _field(row["subject"], str)
        ]
        self.assertEqual(not_run, ["tests:tests:not-run:tests/support_helper.py"], output(result))

    def test_reached_follows_a_cycle_with_the_shared_traversal(self) -> None:
        config = load_config(self.repo)
        with cycle_traversal() as (paths, _extraction, traverse):
            context = fixture_context(
                root=self.repo,
                config=config,
                check=config.checks["verification"],
                sources=_FixtureSources(files=paths, inventory_files=paths),
            )
            reached = verification._reached(context, paths, {"a.py"})
        self.assertEqual(reached, {"a.py", "b.py", "leaf.py"})
        self.assertEqual(traverse.call_count, 1)
        self.assertEqual(str(traverse.call_args.args[2]), "forward")


    def test_a_selected_test_file_missed_by_discovery_is_reported(self) -> None:
        self.add_file("tests/helper.py", "VALUE = True\n")
        self.add_file("tests/test_sample.py", "import unittest\nfrom helper import VALUE\n\n"
                      "class Sample(unittest.TestCase):\n"
                      "    def test_value(self):\n        self.assertTrue(VALUE)\n")
        self.add_file("tests/check_missed.py", "import unittest\n\n"
                      "class Missed(unittest.TestCase):\n"
                      "    def test_one(self):\n        self.assertTrue(True)\n")
        completed, _document, check = self.failed_verification()
        subject = "tests:tests:not-run:tests/check_missed.py"
        missed = [(row["subject"], row["value"]) for row in report_rows(check, "findings")
                  if ":not-run:" in report_text(row, "subject")]
        self.assertEqual(missed, [(subject, 1)])
        self.assertIn(f"{subject}: value 1 exceeds threshold 0", completed.stderr)


    def test_a_new_skip_is_reported_above_zero(self) -> None:
        self.add_file(
            "tests/test_sample.py",
            PYTHON_TEST_HEADER + "\nclass Sample(unittest.TestCase):\n"
            "    @unittest.skip('deliberate')\n"
            "    def test_0(self):\n        self.assertTrue(True)\n\n"
            "    def test_1(self):\n        self.assertTrue(True)\n",
        )
        result, _document, check = self.failed_verification()
        measured = [
            (row["subject"], row["value"]) for row in report_rows(check, "findings")
        ]
        exclusions = [(f"exclusions:{path}:{kind}", 0)
                      for path in ("pkg/__init__.py", "pkg/mod.py", "tests/test_sample.py")
                      for kind in ("file-suppression", "noqa")]
        self.assertEqual(measured, [*exclusions, ("tests:tests:skipped", 1)])
        self.assertIn("tests:tests:skipped: value 1 exceeds threshold 0", result.stderr)



    def test_no_cover_counts_only_files_a_crap_check_measures(self) -> None:
        self.enable_crap()
        self.add_test()
        self.add_file(
            "pkg/mod.py",
            "VALUE = 1\n"
            "COMMENT = 2  # pragma: no cover\n"
            "TEXT = 'pragma: no cover'\n",
        )
        self.add_file(
            "tests/test_sample.py",
            self.read_file("tests/test_sample.py").replace(
                "class Sample",
                "MARKER = '# pragma: no cover'\n"
                "TEXT = 'pragma: no cover'\n\n"
                "class Sample",
            ),
        )
        result, _document, check = self.failed_verification()
        self.assertIn("exclusions:pkg/mod.py:no-cover", result.stderr)
        self.assertEqual(
            self.finding(check, "exclusions:pkg/mod.py:no-cover")["value"], 1
        )
        self.assertFalse(
            [
                item
                for item in _rows(check["findings"], dict)
                if item["subject"] == "exclusions:tests/test_sample.py:no-cover"
            ]
        )

    def test_a_production_string_with_the_pragma_is_counted(self) -> None:
        self.enable_crap()
        self.add_test()
        self.add_file(
            "pkg/mod.py",
            "VALUE = 1\n"
            'MARKER = "# pragma: no cover"\n',
        )
        result, _document, check = self.failed_verification()
        self.assertIn("exclusions:pkg/mod.py:no-cover", result.stderr)
        self.assertEqual(
            self.finding(check, "exclusions:pkg/mod.py:no-cover")["value"], 1
        )

    def test_the_exclusion_pattern_does_not_match_its_own_definition(self) -> None:
        from quality_gate import coverage_tool

        definition = next(
            line
            for line in Path(coverage_tool.__file__).read_text(
                encoding="utf-8"
            ).splitlines()
            if line.startswith("PRAGMA_NO_COVER =")
        )
        self.assertIsNone(re.search(coverage_tool.PRAGMA_NO_COVER, definition))

    def test_the_exclusion_pattern_stays_on_one_line(self) -> None:
        from quality_gate.coverage_tool import PRAGMA_NO_COVER

        source = 'VALUE = """#\npragma: no cover"""\n'
        self.assertIsNone(re.search(PRAGMA_NO_COVER, source))
        self.assertIsNotNone(
            re.search(PRAGMA_NO_COVER, "VALUE = 1  # pragma: no cover\n")
        )

    def test_a_multiline_string_does_not_cross_the_exclusion_pattern(self) -> None:
        self.enable_crap()
        self.add_file(
            "pkg/blocks.py",
            "def with_block():\n"
            "    value = 1\n"
            '    text = """#\npragma: no cover"""\n'
            "    return value + len(text)\n",
        )
        self.add_file(
            "tests/test_sample.py",
            PYTHON_TEST_HEADER + "\nclass Sample(unittest.TestCase):\n"
            "    def test_block(self):\n"
            "        import pkg.blocks\n"
            "        self.assertTrue(pkg.blocks.with_block())\n",
        )
        result, document, check = self.run_verification()
        excluded = sorted({
            report_field(line, int)
            for finding in report_rows(self.check_by_id(document, "crap"), "findings")
            for line in report_array(report_object(finding.get("measurement", {})).get("excluded_lines", []))
        })
        finding = self.finding(check, "exclusions:pkg/blocks.py:no-cover")
        self.assertEqual(finding["value"], len(excluded))
        if excluded:
            self.assertEqual(result.returncode, 1, output(result))
            self.assertIn("exclusions:pkg/blocks.py:no-cover", result.stderr)
        else:
            self.assertEqual(result.returncode, 0, output(result))


    def test_crap_only_files_count_no_cover_but_not_noqa(self) -> None:
        self.enable_crap(with_crap_only_class(verification_with_crap_config()))
        self.add_test()
        self.add_file(
            "lib/secret.py",
            "def secret():\n"
            "    marker = 1  # noqa: E501\n"
            "    return marker  # pragma: no cover\n",
        )
        result, _document, check = self.failed_verification()
        self.assertEqual(self.finding(check, "exclusions:lib/secret.py:no-cover")["value"], 1)
        subjects = {row["subject"] for row in report_rows(check, "findings")}
        self.assertNotIn("exclusions:lib/secret.py:noqa", subjects)
        self.assertIn("exclusions:lib/secret.py:no-cover", result.stderr)

    def test_a_pyw_file_counts_its_no_cover_lines(self) -> None:
        self.enable_crap(with_pyw_pattern(verification_with_crap_config()))
        self.add_test()
        self.add_file(
            "pkg/windowed.pyw",
            "def windowed():\n"
            "    value = 1  # noqa: E501\n"
            "    return value  # pragma: no cover\n",
        )
        result, _document, check = self.failed_verification()
        finding = self.finding(check, "exclusions:pkg/windowed.pyw:no-cover")
        self.assertEqual(finding["value"], 1)
        self.assertIn("exclusions:pkg/windowed.pyw:no-cover", result.stderr)
        noqa = self.finding(check, "exclusions:pkg/windowed.pyw:noqa")
        self.assertEqual(noqa["value"], 1)

    def test_a_crap_check_declared_after_verification_is_refused(self) -> None:
        for config in (
            verification_with_crap_after_config(),
            verification_with_later_tests_and_crap_config(),
        ):
            with self.subTest(config=config):
                self.write_config(config)
                result = self.run_qg("check")
                text = output(result)
                self.assertEqual(result.returncode, 2, text)
                self.assertIn("risk", text)
                self.assertIn("audit", text)
                self.assertIn("every python crap check before every verification check", text)
                self.assertIn(
                    "verification counts the exclusions of every CRAP check, "
                    "so it must come after them",
                    text,
                )

    def test_a_crap_check_declared_before_verification_loads(self) -> None:
        self.enable_crap()
        config = load_config(self.repo)
        self.assertEqual(
            list(config.checks), ["tests", "crap", "verification"]
        )

    def test_a_crap_check_without_a_measurement_leaves_no_cover_unmeasured(
        self,
    ) -> None:
        self.enable_crap()
        self.add_test()
        self.add_file(
            "pkg/broken.py",
            "def same():\n    return 1\n\n\ndef same():\n    return 2\n",
        )
        result, _document, check = self.run_verification()
        self.assertEqual(result.returncode, 1, output(result))
        self.assertEqual(check["outcome"], "error")
        self.assertIn("crap reported no measurement", _field(check["reason"], str))

    def test_two_crap_checks_count_an_excluded_line_once(self) -> None:
        self.enable_crap(verification_with_two_crap_config())
        self.add_file(
            "tests/test_sample.py",
            PYTHON_TEST_HEADER
            + "\nclass Sample(unittest.TestCase):\n"
            "    def test_0(self):\n"
            "        from pkg.mod import covered\n"
            "        self.assertEqual(covered(), 1)\n\n",
        )
        self.add_file(
            "pkg/mod.py",
            "def covered():\n"
            "    value = 1\n"
            "    return value  # pragma: no cover\n",
        )
        result, document, check = self.failed_verification()
        for identifier in ("crap", "crap2"):
            with self.subTest(identifier=identifier):
                crap = self.check_by_id(document, identifier)
                self.assertEqual(crap["outcome"], "pass")
                self.assertEqual(
                    _field(self.finding(crap, "pkg/mod.py:covered")["measurement"], dict)["excluded_lines"],
                    [3],
                )
        finding = self.finding(check, "exclusions:pkg/mod.py:no-cover")
        self.assertEqual(finding["value"], 1)
        self.assertIn("exclusions:pkg/mod.py:no-cover", result.stderr)

    def test_only_verification_runs_the_crap_prerequisite(self) -> None:
        self.enable_crap()
        self.add_test()
        self.add_file("pkg/mod.py", "VALUE = 1\nMARKER = '# pragma: no cover'\n")
        result, document, check = self.run_verification(
            "--only", "verification"
        )
        self.assertEqual(result.returncode, 1, output(result))
        self.assertEqual(self.check_by_id(document, "crap")["outcome"], "pass")
        identifiers = [item["id"] for item in _rows(document["checks"], dict)]
        self.assertEqual(
            [
                identifier
                for identifier in identifiers
                if identifier in ("tests", "crap", "verification")
            ],
            ["tests", "crap", "verification"],
        )
        finding = self.finding(check, "exclusions:pkg/mod.py:no-cover")
        self.assertEqual(finding["value"], 1)
        self.assertIn("exclusions:pkg/mod.py:no-cover", result.stderr)

    def test_without_a_crap_check_nothing_is_coverage_measured(self) -> None:
        self.add_test()
        self.add_file("pkg/mod.py", "VALUE = 1\nMARKER = '# pragma: no cover'\n")
        result, _document, check = self.run_verification()
        self.assertEqual(result.returncode, 0, output(result))
        self.assertFalse(
            [
                item
                for item in _rows(check["findings"], dict)
                if _field(item["subject"], str).endswith(":no-cover")
            ]
        )

    def shell_config(self) -> str:
        """Add a class of Bash production sources to the verification policy."""
        return verification_config().replace(
            'patterns = ["*.py"]', 'patterns = ["*.py", "*.sh"]', 1
        ).replace(
            "[classes.config]",
            '[classes.shell]\ncode = true\ndescription = "Bash source"\n\n[classes.config]',
            1,
        ).replace(
            "[[rule]]",
            '[[rule]]\npattern = "*.sh"\nclass = "shell"\n'
            'reason = "shell source"\n\n[[rule]]',
            1,
        )

    def test_bash_suppressions_are_counted_by_their_scope(self) -> None:
        self.write_config(self.shell_config())
        self.add_test()
        self.add_file(
            "one.sh",
            "#!/bin/bash\n# shellcheck disable=SC2034\nunused=1\n"
            "# shellcheck source=/dev/null disable=SC2086\necho $1\n"
            "#shellcheck extended-analysis=false\necho '# shellcheck disable=SC2086'\n",
        )
        self.add_file("two.sh", "#!/bin/bash\n# shellcheck shell=bash\nexit 0\n")
        _result, _document, check = self.failed_verification()
        inline = self.finding(check, "exclusions:one.sh:noqa")
        self.assertEqual((inline["value"], inline["location"]), (2, "one.sh:4"))
        file_wide = self.finding(check, "exclusions:one.sh:file-suppression")
        self.assertEqual(
            (file_wide["value"], file_wide["location"]), (1, "one.sh:2 (# shellcheck disable=SC2034)"),
        )
        for kind in ("noqa", "file-suppression"):
            self.assertEqual(self.finding(check, f"exclusions:two.sh:{kind}")["value"], 0)

    def test_an_unreadable_bash_file_is_an_error_naming_it(self) -> None:
        self.write_config(self.shell_config())
        self.add_test()
        self.add_file("one.sh", "#!/bin/bash\nif true; then\n")
        result, _document, check = self.run_verification()
        self.assertEqual((result.returncode, check["outcome"]), (1, "error"), output(result))
        self.assertIn("cannot read one.sh: shfmt parse failed", report_text(check, "reason"))

    def test_a_language_without_a_suppressions_reader_is_reported_not_measured(self) -> None:
        drivers = dict(language_drivers())
        drivers[BASH] = replace(drivers[BASH], suppressions=None)
        self.enterContext(mock.patch.object(checks, "language_drivers", return_value=drivers))
        self.write_config(self.shell_config())
        self.add_file("one.sh", "#!/bin/bash\nexit 0\n")
        self.add_file("two.sh", "#!/bin/bash\nexit 0\n")
        self.add_test()

        notice = "bash: not measured (no suppressions reader)"
        notice_line = f"check: verification: {notice}"
        missing = [{"language": "bash", "driver": "suppressions", "paths": ["one.sh", "two.sh"]}]
        with self.subTest(outcome="unsupported"):
            result, _document, check = self.run_verification()
            self.assertEqual(result.returncode, 1, output(result))
            self.assertEqual(check["outcome"], "unsupported")
            self.assertEqual(check["reason"], "bash: no suppressions reader")
            self.assertEqual(result.stderr.splitlines().count(notice_line), 1)
            self.assertEqual(report_array(check, "measurement", "missing_readers"), missing)

        with self.subTest(outcome="error"):
            self.add_file("pkg/mod.py", "VALUE = (\n")
            result, _document, check = self.run_verification()
            self.assertEqual(result.returncode, 1, output(result))
            self.assertEqual(check["outcome"], "error")
            self.assertIn("cannot tokenize pkg/mod.py", report_text(check, "reason"))
            self.assertEqual(result.stderr.splitlines().count(notice_line), 1)
            self.assertEqual(report_array(check, "measurement", "missing_readers"), missing)
            self.assertEqual(result.stderr.splitlines().count(notice_line), 1)

    def test_measure_exclusions_names_file_when_tokenization_fails(self) -> None:
        from quality_gate.python_lang import measure_suppressions

        with self.assertRaisesRegex(GateError, r"cannot tokenize pkg/mod\.py: .*multi-line statement"):
            measure_suppressions("pkg/mod.py", "VALUE = (\n")

    def test_measure_exclusions_numbers_lines_at_newline_only(self) -> None:
        from quality_gate.python_lang import measure_suppressions

        source = '"""doc\u2028more"""\nVALUE = 1  # noqa: E501\n'
        findings = {
            finding.subject.rsplit(":", 1)[-1]: finding
            for finding in _measure_exclusions("pkg/mod.py", measure_suppressions("pkg/mod.py", source))
        }
        finding = findings["noqa"]
        assert finding.locations is not None
        self.assertEqual(finding.value, 1)
        self.assertEqual(
            [
                (location.start_line, location.end_line)
                for location in finding.locations
            ],
            [(2, 2)],
        )

    def add_rule(self, *patterns: str) -> None:
        self.write_config(
            verification_config()
            + "".join(
                f'\n[[rule]]\npattern = "{pattern}"\n'
                'class = "python"\nreason = "selected program"\n'
                for pattern in patterns
            )
        )



    def test_shebang_python_programs_without_a_suffix_are_scanned(self) -> None:
        self.add_test()
        interpreters = {
            "launcher": "/usr/bin/env python3.13.1",
            "wrapper": "/usr/bin/env python3.13",
            "runner": "/usr/bin/python3.12",
        }
        for name, interpreter in interpreters.items():
            self.add_file(name, f"#!{interpreter}\nimport os  # noqa: F401\nVALUE = 1\n")
        self.add_rule(*interpreters)
        result, _document, check = self.failed_verification()
        counts = {row["subject"]: row["value"] for row in report_rows(check, "findings")}
        for name in interpreters:
            with self.subTest(name=name):
                self.assertEqual(counts[f"exclusions:{name}:noqa"], 1)
                self.assertIn(f"exclusions:{name}:noqa", result.stderr)

    def assert_no_suppression(self, name: str) -> None:
        """Require a file read in its own language to carry no suppression of another language."""
        result, _document, check = self.run_verification()
        self.assertEqual((result.returncode, check["outcome"]), (0, "pass"), output(result))
        self.assertEqual(self.finding(check, f"exclusions:{name}:noqa")["value"], 0)

    def assert_not_scanned(self, *names: str) -> None:
        """Require the files to leave the check unmeasured without any finding about them."""
        result, _document, check = self.run_verification()
        self.assertEqual((result.returncode, check["outcome"]), (1, "unsupported"), output(result))
        subjects = [item["subject"] for item in _rows(check["findings"], dict)]
        self.assertFalse(
            [subject for subject in subjects if any(name in subject for name in names)], output(result),
        )

    def test_a_shell_script_holds_no_python_suppression(self) -> None:
        self.add_test()
        self.add_file(
            "harness.sh",
            "#!/bin/sh\n# noqa: E501\nVALUE=1\n",
        )
        self.add_rule("harness.sh")
        self.assert_no_suppression("harness.sh")

    def test_a_shell_polyglot_with_a_python_suffix_is_read_as_shell(self) -> None:
        self.add_test()
        self.add_rule()
        self.add_file(
            "pkg/polyglot.py",
            '#!/bin/sh\n""":"\nexit 0\n":"""\nimport os  # noqa: F401\n',
        )
        self.assert_no_suppression("pkg/polyglot.py")

    def test_a_config_interpreter_is_not_a_python_program(self) -> None:
        self.add_test()
        self.add_file(
            "configure",
            "#!/usr/bin/env python3-config\nimport os  # noqa: F401\nVALUE = 1\n",
        )
        self.add_file(
            "windowed",
            "#!/usr/bin/env pythonw\nimport os  # noqa: F401\nVALUE = 1\n",
        )
        self.add_rule("configure", "windowed")
        self.assert_not_scanned("configure", "windowed")

    def test_an_unreadable_selected_program_is_an_error_naming_it(self) -> None:
        self.add_test()
        program = self.add_file(
            "pkg/unreadable.py",
            "#!/usr/bin/env python3.12\nVALUE = 1  # noqa: E501\n",
        )
        self.add_rule()
        read_text = Path.read_text

        def deny_program_read(path: Path, *args: str | None, **kwargs: str | None) -> str:
            if path == program:
                raise PermissionError("fixture denied the program read")
            return read_text(path, *args, **kwargs)

        with mock.patch.object(Path, "read_text", new=deny_program_read):
            result, _document, check = self.run_verification()
        self.assertEqual(result.returncode, 1, output(result))
        self.assertEqual(check["outcome"], "error")
        self.assertIn("cannot read pkg/unreadable.py", _field(check["reason"], str))
        self.assertIn("cannot read pkg/unreadable.py", result.stderr)

    def test_an_unreadable_selected_symlink_target_is_a_shebang_error(self) -> None:
        self.add_test()
        target = self.base / "target"
        target.write_text("#!/usr/bin/env python3\nVALUE = 1\n", encoding="utf-8")
        program = self.repo / "program"
        program.symlink_to(target)
        self.add_rule("program")

        def deny_program_shebang(path: Path) -> str:
            if path == program:
                raise PermissionError("fixture denied the shebang read")
            return _shebang_line(path)

        with mock.patch("quality_gate.files._shebang_line", side_effect=deny_program_shebang):
            result, _document, check = self.run_verification()
        self.assertEqual(result.returncode, 1, output(result))
        self.assertEqual(check["outcome"], "error")
        self.assertIn("cannot read shebang of program", _field(check["reason"], str))
        self.assertIn("cannot read shebang of program", result.stderr)



    def test_ruff_file_noqa_spellings_are_each_counted(self) -> None:
        self.add_test()
        for spelling in ("# ruff: noqa", "# ruff: noqa: E501", "#\u00a0ruff:\u00a0noqa:\u00a0E501"):
            with self.subTest(spelling=spelling):
                self.add_file("pkg/mod.py", f"{spelling}\nVALUE = 1\n")
                result, _document, check = self.failed_verification()
                counted = self.finding(check, "exclusions:pkg/mod.py:file-suppression")
                self.assertEqual(counted["value"], 1)
                self.assertEqual(self.finding(check, "exclusions:pkg/mod.py:noqa")["value"], 0)
                self.assertIn("pkg/mod.py:1", result.stderr)
                self.assertIn(spelling, result.stderr)

    def test_inline_noqa_is_counted_as_a_finding(self) -> None:
        self.add_test()
        self.add_file("pkg/mod.py", "import os  # noqa: F401\nVALUE = 1\n")
        completed, _document, check = self.failed_verification()
        subject = "exclusions:pkg/mod.py:noqa"
        self.assertEqual(self.finding(check, subject)["value"], 1)
        self.assertIn(subject, completed.stderr)


    def test_file_suppression_syntax_and_multiple_directives(self) -> None:
        self.add_test()
        self.add_file(
            "pkg/mod.py",
            "# note # ruff: NoQa: E501 # ruff: noqa: F401\n"
            "# flake8 : NOQA: E501\n"
            "# FLAKE8=NoQA # ruff: noqa: F401\n"
            "# ruff: file-ignore[F401, E501]\n"
            "# RUFF: noqa\n"
            "# ruff: noquality\n"
            "# ruff: noqa:\n"
            "# ruff: file-ignore[]\n"
            "VALUE = 1  # ruff: noqa\n"
            "if True:\n"
            "    # ruff: file-ignore[F401]\n"
            "    pass\n",
        )
        result, _document, check = self.failed_verification()
        finding = self.finding(check, "exclusions:pkg/mod.py:file-suppression")
        self.assertEqual(finding["value"], 5)
        self.assertEqual(
            [location["start_line"] for location in _rows(finding["locations"], dict)],
            [1, 2, 3, 3, 4],
        )
        self.assertIn("# ruff: NoQa", result.stderr)

    def test_file_directive_in_string_is_not_a_suppression(self) -> None:
        self.add_test()
        self.add_file(
            "pkg/mod.py",
            'A = "# ruff: noqa"\n'
            "B = '# flake8: noqa'\n"
            'C = """\n# ruff: noqa: E501\n# ruff: file-ignore[F401]\n"""\n'
            "D = '# isort: skip_file'\n",
        )
        result, _document, check = self.run_verification()
        self.assertEqual(result.returncode, 0, output(result))
        self.assertEqual(self.finding(check, "exclusions:pkg/mod.py:file-suppression")["value"], 0)
        self.assertEqual(self.finding(check, "exclusions:pkg/mod.py:noqa")["value"], 0)

    def test_isort_file_skips_count_on_comment_tokens(self) -> None:
        self.add_test()
        self.add_file(
            "pkg/mod.py",
            "# isort: skip_file\n"
            "# ruff: isort: skip_file\n"
            "VALUE = 1  # isort:skip_file\n",
        )
        result, _document, check = self.failed_verification()
        finding = self.finding(check, "exclusions:pkg/mod.py:file-suppression")
        self.assertEqual(finding["value"], 3)
        self.assertIn("pkg/mod.py:1", result.stderr)
        self.assertIn("isort: skip_file", result.stderr)
        self.assertEqual(self.finding(check, "exclusions:pkg/mod.py:noqa")["value"], 0)


    def test_flake8_file_noqa_is_counted_once_at_line_one(self) -> None:
        self.add_test()
        self.add_file("pkg/mod.py", "# flake8: noqa\nVALUE = 1\n")
        _result, _document, check = self.failed_verification()
        finding = self.finding(check, "exclusions:pkg/mod.py:file-suppression")
        self.assertEqual(finding["value"], 1)
        self.assertEqual(finding["locations"], [
            {"path": "pkg/mod.py", "start_line": 1, "end_line": 1},
        ])



    def test_ruff_config_ignores_are_counted_as_verification_findings(self) -> None:
        text = verification_config().replace(
            "[checks.verification]",
            '[checks.lint]\nadapter = "lint"\n\n[checks.verification]',
            1,
        )
        self.write_config(text)
        self.add_test()
        self.add_file(
            "ruff.toml",
            "[lint]\n"
            'ignore = ["E501", 1, "F401", "E501"]\n'
            'extend-ignore = "F401"\n'
            'per-file-ignores = { "a.py" = ["F821", 2], "b.py" = "W291" }\n'
            'extend-per-file-ignores = { "c.py" = ["D103"] }\n',
        )

        def config_ignores(check: dict[str, object]) -> dict[str, object]:
            return {
                report_text(row, "subject"): row["value"]
                for row in report_rows(check, "findings")
                if ":config-ignore:" in report_text(row, "subject")
            }

        result, _document, check = self.run_verification("--only", "verification")
        self.assertEqual(result.returncode, 1, output(result))
        self.assertEqual(
            config_ignores(check),
            {
                "exclusions:ruff.toml:config-ignore:ignore:E501": 1,
                "exclusions:ruff.toml:config-ignore:ignore:F401": 1,
                "exclusions:ruff.toml:config-ignore:per-file-ignores:a.py:F821": 1,
                "exclusions:ruff.toml:config-ignore:extend-per-file-ignores:c.py:D103": 1,
            },
            output(result),
        )
        (self.repo / "ruff.toml").unlink()
        result, _document, check = self.run_verification("--only", "verification")
        self.assertEqual(config_ignores(check), {}, output(result))
        self.assertEqual(result.returncode, 0, output(result))
        self.write_config(text.replace(
            '[checks.lint]\nadapter = "lint"\n',
            '[checks.lint]\nadapter = "lint"\nruff_config = "pyproject.toml"\n',
        ))
        self.add_file("pyproject.toml", '[tool.ruff.lint]\nignore = ["E501"]\n')
        result, _document, check = self.run_verification("--only", "verification")
        self.assertEqual(result.returncode, 1, output(result))
        self.assertEqual(
            config_ignores(check),
            {"exclusions:pyproject.toml:config-ignore:ignore:E501": 1},
            output(result),
        )
        self.add_file(
            "pyproject.toml",
            '[tool.ruff]\nignore = ["E501"]\nper-file-ignores = { "a.py" = ["F401"] }\n',
        )
        result, _document, check = self.run_verification("--only", "verification")
        self.assertEqual(
            config_ignores(check),
            {
                "exclusions:pyproject.toml:config-ignore:ignore:E501": 1,
                "exclusions:pyproject.toml:config-ignore:per-file-ignores:a.py:F401": 1,
            },
            output(result),
        )
        self.add_file("pyproject.toml", "[tool.ruff]\nlint = 1\n")
        result, _document, check = self.run_verification("--only", "verification")
        self.assertEqual(config_ignores(check), {}, output(result))
        self.assertEqual(result.returncode, 0, output(result))

    def test_no_test_producer_leaves_the_counts_unmeasured(self) -> None:
        text = """\
schema = 2



[classes.python]
code = true
description = "Python source"

[classes.config]
code = false
description = "Configuration"

[classes.doc]
code = false
description = "Documentation"

[checks.verification]
adapter = "verification"

[[rule]]
pattern = "pkg/*.py"
class = "python"
reason = "source"
"""
        self.write_config(text + "\n".join(PYTHON_COMMON_RULE_LINES))
        result, _document, check = self.run_verification()
        self.assertEqual(check["outcome"], "unsupported")
        self.assertIn("no test adapter check to measure", _field(check["reason"], str))
        self.assertIn("no test adapter check to measure", result.stderr)













class CrapExclusionUnitTests(unittest.TestCase):
    def test_add_merges_measured_exclusions_and_refuses_incomplete_evidence(self) -> None:
        check = fixture_check("crap", "crap")
        exclusions = verification._CrapExclusions()
        exclusions._add("crap", check_result(check, None, NOT_APPLICABLE))
        self.assertEqual(exclusions.files, {})
        with self.assertRaisesRegex(GateError, "crap reported no measurement"):
            exclusions._add("crap", check_result(check, None, "pass"))
        exclusions._add("crap", check_result(check, None, "pass", excluded_lines={"a.py": (1, 3)}))
        exclusions._add(
            "crap2", check_result(check, None, "pass", excluded_lines={"a.py": (3, 5), "b.py": (2,)}),
        )
        self.assertEqual(exclusions.files, {"a.py": {1, 3, 5}, "b.py": {2}})


if __name__ == "__main__":
    unittest.main()
