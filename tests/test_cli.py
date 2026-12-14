"""Command-line interface tests."""
from __future__ import annotations

import json

from support import BASE_CONFIG, FixtureCase, output
from support_crap import crap_config

__all__ = ()


class CpuUnitCliTests(FixtureCase):
    """Validate the caller's worker sizing unit."""

    def test_cpu_unit_rejects_unknown_value(self) -> None:
        result = self.run_qg("check", "--cpu-unit", "cores")
        self.assertEqual(result.returncode, 2, output(result))
        for text in ("--cpu-unit", "'cores'", "logical", "physical"):
            self.assertIn(text, result.stderr)


class RemovedInputTests(FixtureCase):
    def test_check_prune_flag_is_refused(self) -> None:
        config = BASE_CONFIG.replace(
            '[checks.smoke]\nadapter = "command"\nenforcement = "enforced"\n',
            '[checks.smoke]\nadapter = "command"\nenforcement = "enforced"\n'
            'baseline = "smoke-baseline.toml"\n',
        )
        self.write_config(config)
        self.add_file(
            "smoke-baseline.toml",
            'check = "smoke"\nmetric_version = "command-exit/1"\n',
        )
        result = self.run_qg("check", "--prune", "smoke")
        self.assertEqual(result.returncode, 2, output(result))
        self.assertIn("unrecognized arguments", result.stderr)
        self.assertIn("--prune", result.stderr)

    def test_debt_command_is_refused(self) -> None:
        result = self.run_qg("debt")
        self.assertEqual(result.returncode, 2, output(result))
        self.assertIn("invalid choice: 'debt'", result.stderr)

    def test_debt_json_command_is_refused(self) -> None:
        result = self.run_qg("debt", "--json")
        self.assertEqual(result.returncode, 2, output(result))
        self.assertIn("invalid choice: 'debt'", result.stderr)
        document = json.loads(result.stdout)
        self.assertIn("debt", document["error"])

    def test_record_and_reason_flags_are_refused(self) -> None:
        result = self.run_qg("check", "--full", "--record", "detail", "--reason", "fixture")
        self.assertEqual(result.returncode, 2, output(result))
        self.assertIn("--record", result.stderr)
        self.assertIn("--reason", result.stderr)

    def test_baseline_policy_key_is_refused(self) -> None:
        self.write_config(crap_config().replace(
            '[checks.crap]\n', '[checks.crap]\nbaseline = "quality-gate-crap.toml"\n',
        ))
        self.add_file(
            "quality-gate-crap.toml", 'check = "crap"\nmetric_version = "python-lines/1"\n',
        )
        result = self.run_qg("inventory")
        self.assertEqual(result.returncode, 2, output(result))
        self.assertIn("baseline", result.stderr)
        self.assertIn("unknown key", result.stderr)

    def test_direction_policy_key_is_refused(self) -> None:
        self.write_config(BASE_CONFIG.replace(
            'enforcement = "enforced"\nrun', 'enforcement = "enforced"\ndirection = "max"\nrun',
        ))
        result = self.run_qg("inventory")
        self.assertEqual(result.returncode, 2, output(result))
        self.assertIn("direction", result.stderr)
        self.assertIn("unknown key", result.stderr)






class RepoMapCliTests(FixtureCase):
    def test_map_is_an_unknown_command(self) -> None:
        source = self.add_file("result.json", "{}")
        result = self.run_qg("map", str(source), include_repo=False)
        self.assertEqual(result.returncode, 2, output(result))
        self.assertIn("argument command: invalid choice: 'map'", result.stderr)
        self.assertEqual(result.stdout, "")
