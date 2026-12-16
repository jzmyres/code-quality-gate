"""Command-line interface tests."""
from __future__ import annotations

import json

from support import BASE_CONFIG, FixtureCase, output

__all__ = ()


class CpuUnitCliTests(FixtureCase):
    """Validate the caller's worker sizing unit."""

    def test_cpu_unit_rejects_unknown_value(self) -> None:
        result = self.run_qg("check", "--cpu-unit", "cores")
        self.assertEqual(result.returncode, 2, output(result))
        for text in ("--cpu-unit", "'cores'", "logical", "physical"):
            self.assertIn(text, result.stderr)


class RemovedInputTests(FixtureCase):
    def write_smoke_baseline_policy(self) -> None:
        self.write_config(BASE_CONFIG.replace(
            '[checks.smoke]\n', '[checks.smoke]\nlayer = "detail"\nbaseline = "smoke-baseline.toml"\n',
        ))
        self.add_file(
            "smoke-baseline.toml",
            'check = "smoke"\nmetric_version = "command-exit/1"\n',
        )

    def test_check_prune_flag_is_refused(self) -> None:
        self.write_smoke_baseline_policy()
        result = self.run_qg_process("check", "--prune", "smoke")
        self.assertEqual(result.returncode, 2, output(result))
        self.assertIn("unrecognized arguments", result.stderr)
        self.assertIn("--prune", result.stderr)

    def test_debt_command_is_refused(self) -> None:
        result = self.run_qg_process("debt")
        self.assertEqual(result.returncode, 2, output(result))
        self.assertIn("invalid choice: 'debt'", result.stderr)

    def test_debt_json_command_is_refused(self) -> None:
        result = self.run_qg_process("debt", "--json")
        self.assertEqual(result.returncode, 2, output(result))
        self.assertIn("invalid choice: 'debt'", result.stderr)
        document = json.loads(result.stdout)
        self.assertIn("debt", document["error"])

    def test_record_and_reason_flags_are_refused(self) -> None:
        result = self.run_qg_process("check", "--full", "--record", "detail", "--reason", "fixture")
        self.assertEqual(result.returncode, 2, output(result))
        self.assertIn("--record", result.stderr)
        self.assertIn("--reason", result.stderr)

    def test_baseline_policy_key_is_refused(self) -> None:
        self.write_smoke_baseline_policy()
        result = self.run_qg_process("inventory")
        self.assertEqual(result.returncode, 2, output(result))
        self.assertIn("baseline", result.stderr)
        self.assertIn("unknown key", result.stderr)

    def test_direction_policy_key_is_refused(self) -> None:
        self.write_config(BASE_CONFIG.replace(
            'classes = ["python"]\nrun',
            'classes = ["python"]\ndirection = "max"\nrun',
        ))
        result = self.run_qg_process("inventory")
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
