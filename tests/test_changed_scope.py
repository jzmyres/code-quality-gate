"""Check trusted changed-scope behavior across dependency kinds."""

from __future__ import annotations

import subprocess

import hashlib
import random
import string

from support import (
    BASE_CONFIG,
    FixtureCase,
    _add_check_to_class,
    baseline_text,
    output,
    report_rows,
    report_value,
)


__all__ = ()


SOURCE_BASELINE = "quality-gate-source-chars.toml"
SOURCE_CONFIG = _add_check_to_class(
    _add_check_to_class(BASE_CONFIG, "python", "source-chars"), "python", "tests",
) + f"""
[checks.tests]
adapter = "python_tests"
tier = 1
enforcement = "enforced"
coverage = "pytest"
run = ["{{python}}", "-m", "pytest", "tests"]

[checks.source-chars]
adapter = "source_chars"
tier = 1
enforcement = "enforced"
baseline = "{SOURCE_BASELINE}"
"""


class FullArchiveFixture(FixtureCase):
    def run_json(
        self, *args: str, env: dict[str, str] | None = None,
    ) -> tuple[subprocess.CompletedProcess[str], dict[str, object]]:
        result = self.run_qg_process("check", "--json", *args, env=env)
        return result, self.parse_json(result)

    def source_base(
        self, source: bytes, *, baseline: list[dict[str, object]], config: str = SOURCE_CONFIG,
    ) -> list[str]:
        self.write_config(config)
        self.add_file(
            SOURCE_BASELINE,
            baseline_text(baseline, check="source-chars", metric_version="source-chars/1"),
        )
        self.add_file("pkg/mod.py", source)
        self.add_file("tests/test_source.py", "def test_source():\n    assert 1 + 1 == 2\n")
        self.commit_all()
        base = self.git("rev-parse", "HEAD").stdout.strip()
        trusted = self.trusted_directory(base)
        archive = self.base / "full.zip"
        full, _ = self.run_json(
            "--full", "--policy-from", str(trusted), "--coverage-export", str(archive),
            env=self.default_tool_env(),
        )
        self.assertEqual(full.returncode, 0, output(full))
        digest = hashlib.sha256(archive.read_bytes()).hexdigest()
        return ["--base", base, "--policy-from", str(trusted), "--test-impact", f"{digest}:{archive}"]


class FileScopeTests(FullArchiveFixture):
    def test_unchanged_finding_is_only_reported_by_full_scope(self) -> None:
        arguments = self.source_base(
            "VALUE = 1  # \u202e\n".encode(),
            baseline=[{"subject": "pkg/mod.py:U+202E", "bound": 1, "reason": "Prior test debt"}],
        )
        self.add_file("pkg/other.py", "OTHER = 2\n")
        self.commit_all()
        focused, document = self.run_json(*arguments, env=self.default_tool_env())
        self.assertEqual(focused.returncode, 0, output(focused))
        check = self.check_by_id(document, "source-chars")
        self.assertEqual(report_value(check, "measurement_scope", "mode"), "changed")
        self.assertEqual(check["findings"], [])
        self.assertEqual(check["unmeasured_baseline_entries"], ["pkg/mod.py:U+202E"])
        self.assertEqual(check["resolved_baseline_entries"], [])
        preflight = self.run_qg_process(
            "preflight", "--json", "--only", "source-chars", *arguments[2:],
            env=self.default_tool_env(),
        )
        self.assertEqual(preflight.returncode, 0, output(preflight))
        report = self.parse_json(preflight)
        self.assertEqual(report["decision"], "partial")
        self.assertFalse(report_value(report, "preflight", "acceptance"))
        self.assertEqual(
            self.check_by_id(report, "source-chars")["measurement_scope"],
            check["measurement_scope"],
        )
        full, document = self.run_json("--full", *arguments[2:], env=self.default_tool_env())
        self.assertEqual(full.returncode, 0, output(full))
        check = self.check_by_id(document, "source-chars")
        self.assertEqual(report_value(check, "measurement_scope", "mode"), "full")
        self.assertTrue(check["findings"])

    def test_new_finding_is_rejected_in_changed_scope(self) -> None:
        arguments = self.source_base(b"VALUE = 1\n", baseline=[])
        self.add_file("pkg/mod.py", "VALUE = 1  # \u202e\n")
        self.commit_all()
        focused, document = self.run_json(*arguments, env=self.default_tool_env())
        self.assertEqual(focused.returncode, 1, output(focused))
        check = self.check_by_id(document, "source-chars")
        self.assertEqual(report_value(check, "measurement_scope", "mode"), "changed")
        self.assertTrue(check["findings"])

    def test_reviewed_policy_change_widens_and_rechecks_unchanged_source(self) -> None:
        arguments = self.source_base(
            "VALUE = 1  # \u202e\n".encode(),
            baseline=[{"subject": "pkg/mod.py:U+202E", "bound": 1, "reason": "Prior test debt"}],
        )
        self.write_config(SOURCE_CONFIG.replace("Python source", "Python code"))
        self.commit_all()
        result, document = self.run_json(
            *arguments, "--allow-protected", "quality-gate.toml", env=self.default_tool_env(),
        )
        self.assertEqual(result.returncode, 0, output(result))
        check = self.check_by_id(document, "source-chars")
        self.assertEqual(report_value(check, "measurement_scope", "mode"), "full")
        self.assertIn("quality-gate.toml: protected input changed",
                      str(report_value(check, "measurement_scope", "reason")))
        self.assertTrue(check["findings"])


    def test_explicit_full_widens_legacy_changed_source_policy(self) -> None:
        config = SOURCE_CONFIG.replace(
            'adapter = "source_chars"', 'adapter = "source_chars"\nscope = "changed"\nbase = "HEAD"',
        )
        self.write_config(config)
        self.add_file(
            SOURCE_BASELINE,
            baseline_text([], check="source-chars", metric_version="source-chars/1"),
        )
        self.add_file("pkg/mod.py", "VALUE = 1  # \u202e\n")
        self.add_file("tests/test_source.py", "def test_source():\n    assert 1 + 1 == 2\n")
        self.commit_all()
        trusted = self.trusted_directory("HEAD")
        full, document = self.run_json("--full", "--policy-from", str(trusted), env=self.default_tool_env())
        check = self.check_by_id(document, "source-chars")
        self.assertEqual(full.returncode, 1, output(full))
        self.assertEqual(report_value(check, "measurement_scope", "mode"), "full")
        self.assertTrue(check["findings"])

    def test_prune_refuses_an_explicit_changed_scope_before_writing(self) -> None:
        arguments = self.source_base(b"VALUE = 1\n", baseline=[])
        before = self.read_file(SOURCE_BASELINE)
        refused, document = self.run_json(
            "--prune", "source-chars", *arguments[:4], env=self.default_tool_env(),
        )
        self.assertEqual(refused.returncode, 2, output(refused))
        self.assertIn("cannot be combined with --prune", str(document.get("error")))
        self.assertEqual(self.read_file(SOURCE_BASELINE), before)


class GraphScopeTests(FixtureCase):
    def test_new_cycle_retains_findings_on_unchanged_imports(self) -> None:
        self.write_config(_add_check_to_class(BASE_CONFIG, "python", "cycles") + """
[checks.cycles]
adapter = "module_tree"
tier = 1
enforcement = "enforced"
""")
        self.add_file("first.py", "import second\n")
        self.add_file("second.py", "import third\n")
        self.add_file("third.py", "VALUE = 1\n")
        self.commit_all()
        base = self.git("rev-parse", "HEAD").stdout.strip()
        trusted = str(self.trusted_directory(base))
        self.add_file("third.py", "import first\n")
        self.commit_all()
        result, document = self.run_json("--base", base, "--policy-from", trusted)
        self.assertEqual(result.returncode, 1, output(result))
        check = self.check_by_id(document, "cycles")
        self.assertEqual(report_value(check, "measurement_scope", "mode"), "full")
        locations = [str(row["location"]) for row in report_rows(check, "findings")]
        self.assertTrue(any(location.startswith("first.py:") for location in locations), locations)
        self.assertTrue(any(location.startswith("second.py:") for location in locations), locations)


class CommandScopeTests(FullArchiveFixture):
    def test_declared_input_removal_runs_command_after_disjoint_change(self) -> None:
        config = _add_check_to_class(SOURCE_CONFIG, "python", "derived") + """
[checks.derived]
adapter = "command"
tier = 1
enforcement = "enforced"
inputs = ["pkg/input.py"]
run = ["python3", "-c", "from pathlib import Path; assert Path('pkg/input.py').is_file(); print('checked')"]
"""
        self.add_file("pkg/input.py", "VALUE = 1\n")
        arguments = self.source_base(b"VALUE = 1\n", baseline=[], config=config)
        self.add_file("pkg/other.py", "OTHER = 2\n")
        self.commit_all()
        result, document = self.run_json(*arguments, env=self.default_tool_env())
        self.assertEqual(result.returncode, 0, output(result))
        check = self.check_by_id(document, "derived")
        self.assertEqual(report_value(check, "measurement_scope", "mode"), "skipped")
        self.git("rm", "pkg/input.py")
        self.commit_all()
        result, document = self.run_json(*arguments, env=self.default_tool_env())
        self.assertEqual(result.returncode, 1, output(result))
        check = self.check_by_id(document, "derived")
        self.assertEqual(report_value(check, "measurement_scope", "mode"), "changed")
        self.assertEqual(check["execution"], "completed")


class SecretScopeTests(FullArchiveFixture):
    def test_secret_in_changed_file_still_rejects(self) -> None:
        config = SOURCE_CONFIG + """
[checks.secrets]
adapter = "secrets"
tier = 1
enforcement = "enforced"
"""
        arguments = self.source_base(b"VALUE = 1\n", baseline=[], config=config)
        random_bytes = random.Random(4321)
        token = "ghp_" + "".join(random_bytes.choices(string.ascii_letters + string.digits, k=36))
        self.add_file("pkg/fake.py", f"TOKEN = {token!r}\n")
        self.commit_all()
        result, document = self.run_json(*arguments, env=self.default_tool_env())
        check = self.check_by_id(document, "secrets")
        self.assertEqual(result.returncode, 1, document.get("decision"))
        self.assertEqual(report_value(check, "measurement_scope", "mode"), "changed")
        self.assertEqual(check["outcome"], "fail")


class HygieneScopeTests(FullArchiveFixture):
    def test_changed_file_size_rejects(self) -> None:
        config = SOURCE_CONFIG + "\n[hygiene]\nmax_bytes = 2048\n"
        arguments = self.source_base(b"VALUE = 1\n", baseline=[], config=config)
        self.add_file("oversized.md", "a" * 2500)
        self.commit_all()
        result, document = self.run_json(*arguments, env=self.default_tool_env())
        self.assertEqual(result.returncode, 1, output(result))
        hygiene = self.check_by_id(document, "hygiene")
        self.assertEqual(report_value(hygiene, "measurement_scope", "mode"), "changed")
        self.assertEqual(report_value(hygiene, "measurement_scope", "measured_subjects"), 1)
        self.assertIn("oversized.md: 2500 bytes exceeds max_bytes 2048", result.stderr)


class LintScopeTests(FullArchiveFixture):
    def test_python_lint_checks_modified_file_and_widens_on_inventory_change(self) -> None:
        config = _add_check_to_class(SOURCE_CONFIG, "python", "lint") + """
[checks.lint]
adapter = "lint"
tier = 1
enforcement = "enforced"
"""
        self.add_file("ruff.toml", '[lint]\nselect = ["F"]\n')
        arguments = self.source_base(b"VALUE = 1\n", baseline=[], config=config)
        self.add_file("pkg/mod.py", "VALUE = undefined\n")
        self.commit_all()
        rejected, document = self.run_json(*arguments, env=self.default_tool_env())
        self.assertEqual(rejected.returncode, 1, output(rejected))
        lint = self.check_by_id(document, "lint")
        self.assertEqual(report_value(lint, "measurement_scope", "mode"), "changed")
        self.assertIn("F821", str(lint["findings"]))
        self.add_file("pkg/other.py", "OTHER = 2\n")
        self.commit_all()
        rejected, document = self.run_json(*arguments, env=self.default_tool_env())
        self.assertEqual(rejected.returncode, 1, output(rejected))
        lint = self.check_by_id(document, "lint")
        self.assertEqual(report_value(lint, "measurement_scope", "mode"), "full")
