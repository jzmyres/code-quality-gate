"""Command-line interface tests."""
from __future__ import annotations

import tomllib
from subprocess import CompletedProcess

from support import BASE_CONFIG, FixtureCase, baseline_text, output, report_rows, report_value
from support_crap import crap_config

__all__ = ()


CHECK = "swallowed_errors"
SWALLOWED_BASELINE = "quality-gate-swallowed-errors.toml"


class CpuUnitCliTests(FixtureCase):
    """Validate the caller's worker sizing unit."""

    def test_cpu_unit_rejects_unknown_value(self) -> None:
        result = self.run_qg("check", "--cpu-unit", "cores")
        self.assertEqual(result.returncode, 2, output(result))
        for text in ("--cpu-unit", "'cores'", "logical", "physical"):
            self.assertIn(text, result.stderr)


class StaleBaselineCliTests(FixtureCase):
    def swallowed_baseline(self, *paths: str) -> list[str]:
        config = BASE_CONFIG.replace('checks = ["smoke"]', f'checks = ["smoke", "{CHECK}"]')
        self.write_config(config + f"""
[checks.{CHECK}]
adapter = "{CHECK}"
enforcement = "enforced"
baseline = "{SWALLOWED_BASELINE}"
""")
        subjects = [f"{path}:swallowed-error/{'a' * 64}" for path in paths]
        self.add_file(SWALLOWED_BASELINE, baseline_text(
            [{"subject": subject, "reason": "existing exception"} for subject in subjects],
            check=CHECK, metric_version="swallowed-errors/1",
        ))
        self.commit_all()
        return subjects

    def crap_baseline(self) -> str:
        (self.repo / "a.py").unlink()
        self.add_file("pkg/__init__.py", "")
        self.add_file("tests/test_sample.py", "import unittest\n\n"
                      "class Sample(unittest.TestCase):\n"
                      "    def test_ok(self):\n"
                      "        self.assertEqual(1, 1)\n")
        self.write_config(crap_config(baseline="quality-gate-crap.toml"))
        subject = "pkg/deleted.py:removed"
        self.add_file("quality-gate-crap.toml", baseline_text(
            [{"subject": subject, "reason": "removed function"}],
            check="crap", metric_version="python-lines/1",
        ))
        self.commit_all()
        return subject

    def test_crap_blocks_on_a_deleted_file(self) -> None:
        subject = self.crap_baseline()
        result, document = self.run_json("--only", "crap", env=self.default_tool_env())
        self.assert_stale(
            result, document, "crap", ("quality-gate-crap.toml", [subject]),
        )

    def assert_record_refuses_stale_entries(self, subjects: list[str]) -> None:
        record, _ = self.run_json("--full", "--record", "shape", "--reason", "seed shape debt")
        self.assertEqual(record.returncode, 1, output(record))
        diagnostic = next(line for line in record.stderr.splitlines()
                          if line.startswith("check: record shape:"))
        self.assertIn("prune stale baseline entries before recording", diagnostic)
        self.assertIn(f"{CHECK} (", diagnostic)
        self.assertIn(SWALLOWED_BASELINE, diagnostic)
        self.assertIn("expected zero stale entries, found 2", diagnostic)
        for subject in subjects:
            self.assertIn(subject, diagnostic)

    def assert_stale(
        self, result: CompletedProcess[str], document: dict[str, object], check_id: str,
        baseline: tuple[str, list[str]],
    ) -> None:
        name, subjects = baseline
        stderr = result.stderr
        self.assertEqual(result.returncode, 1, stderr)
        self.assertIn("stale baseline entry", stderr)
        self.assertIn(name, stderr)
        for subject in subjects:
            self.assertIn(subject, stderr)
        self.assertIn(f"python3 -I qg.py check --prune {check_id}", stderr)
        check = self.check_by_id(document, check_id)
        self.assertFalse(check["satisfied"])
        findings = report_rows(check, "findings")
        self.assertCountEqual([finding["subject"] for finding in findings], subjects)
        self.assertTrue(all(finding["blocking"] for finding in findings))

    def test_prune_drops_stale_entries(self) -> None:
        self.crap_baseline()
        name = "quality-gate-crap.toml"
        original = self.read_file(name)
        for target in ("crap", "all"):
            with self.subTest(target=target):
                self.add_file(name, original)
                result, document = self.run_json("--prune", target, env=self.default_tool_env())
                self.assertEqual(result.returncode, 0, output(result))
                self.assertNotIn("entry", tomllib.loads(self.read_file(name)))
                self.assertEqual(self.check_by_id(document, "crap")["resolved_baseline_entries"],
                                 ["pkg/deleted.py:removed"])

    def test_existing_unselected_file_stays_unmeasured_after_prune(self) -> None:
        subject, = self.swallowed_baseline("README.md")
        result, document = self.run_json("--prune", CHECK)
        self.assertEqual(result.returncode, 0, output(result))
        self.assertEqual(self.check_by_id(document, CHECK)["unmeasured_baseline_entries"], [subject])
        loaded = tomllib.loads(self.read_file(SWALLOWED_BASELINE))
        self.assertEqual([entry["subject"] for entry in loaded["entry"]], [subject])

    def test_prune_refuses_when_the_check_has_another_failure(self) -> None:
        self.swallowed_baseline("deleted.py")
        self.add_file("a.py", "try:\n    work()\nexcept:\n    pass\n")
        original = self.read_file(SWALLOWED_BASELINE)
        result, document = self.run_json("--prune", CHECK)
        self.assertEqual(result.returncode, 1, output(result))
        self.assertFalse(self.check_by_id(document, CHECK)["satisfied"])
        self.assertIn("stale baseline entry", result.stderr)
        self.assertIn("prune refused", result.stderr)
        self.assertEqual(self.read_file(SWALLOWED_BASELINE), original)

    def test_prune_can_remove_the_last_selected_file_entry(self) -> None:
        removed, kept = self.swallowed_baseline("a.py", "README.md")
        (self.repo / "a.py").unlink()
        config = self.read_file("quality-gate.toml")
        python_class = config[config.index("[classes.python]"):config.index("[classes.doc]")]
        self.write_config(config.replace(python_class, "").replace(
            '[[rule]]\npattern = "*.py"\nclass = "python"\nreason = "Python source"\n\n', "",
        ))
        result, document = self.run_json("--prune", CHECK)
        self.assertEqual(result.returncode, 0, output(result))
        check = self.check_by_id(document, CHECK)
        self.assertEqual(check["resolved_baseline_entries"], [removed])
        self.assertEqual(check["unmeasured_baseline_entries"], [kept])
        loaded = tomllib.loads(self.read_file(SWALLOWED_BASELINE))
        self.assertEqual([entry["subject"] for entry in loaded["entry"]], [kept])

    def test_advisory_stale_entry_blocks_and_prunes_with_earlier_debt(self) -> None:
        *stale, _resolved = self.swallowed_baseline("deleted.py", "also-deleted.py", "a.py")
        self.write_config(self.read_file("quality-gate.toml").replace(
            f'adapter = "{CHECK}"\nenforcement = "enforced"',
            f'adapter = "{CHECK}"\nenforcement = "advisory"',
        ).replace(
            "tests_pattern = ", 'layer = "architecture"\nbaseline = "earlier.toml"\ntests_pattern = ',
        ))
        self.add_file("earlier.toml", baseline_text(
            [{"subject": "command", "reason": "existing debt"}],
            check="smoke", metric_version="command-exit/1",
        ))
        self.commit_all()

        result, document = self.run_json("--only", CHECK)
        self.assert_stale(result, document, CHECK, (SWALLOWED_BASELINE, stale))
        self.assertEqual(self.check_by_id(document, CHECK)["enforcement"], "advisory")
        self.assert_record_refuses_stale_entries(stale)
        result, document = self.run_json("--prune", CHECK)
        self.assertEqual(result.returncode, 0, output(result))
        self.assertTrue(report_value(document, "prune", "performed"))
        self.assertEqual(document["active_layer"], "architecture")
        loaded = tomllib.loads(self.read_file(SWALLOWED_BASELINE))
        self.assertNotIn("entry", loaded)
        result, document = self.run_json("--only", CHECK)
        self.assertEqual(result.returncode, 0, output(result))


class RepoMapCliTests(FixtureCase):
    def test_map_is_an_unknown_command(self) -> None:
        source = self.add_file("result.json", "{}")
        result = self.run_qg("map", str(source), include_repo=False)
        self.assertEqual(result.returncode, 2, output(result))
        self.assertIn("argument command: invalid choice: 'map'", result.stderr)
        self.assertEqual(result.stdout, "")


class RecordCliTests(FixtureCase):
    def test_record_usage_errors(self) -> None:
        request = ("--record", "detail", "--reason", "seed debt")
        cases = (
            (request, "--full"),
            (("--full", "--record", "detail"), "--reason"),
            (("--full", "--record", "detail", "--reason", "  "), "non-empty --reason"),
            (("--full", "--reason", "seed"), "requires --record"),
            (
                ("--full", "--record", "no_debt", "--reason", "seed"),
                "elimination, architecture, interface, shape, detail",
            ),
            (("--full", *request, "--base", "HEAD"), "cannot be combined with --base"),
            (("--full", *request, "--only", "smoke"), "cannot be combined with --only"),
            (("--full", *request, "--policy-from", "/unused"), "cannot be combined with --policy-from"),
            (("--full", *request, "--prune", "all"), "cannot be combined with --prune"),
        )
        for args, diagnostic in cases:
            with self.subTest(args=args):
                result = self.run_qg("check", *args)
                self.assertEqual(result.returncode, 2, output(result))
                self.assertIn(diagnostic, result.stderr)
