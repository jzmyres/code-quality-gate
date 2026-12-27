"""Command-line interface tests."""
from __future__ import annotations

import argparse
import contextlib
import json
import unittest
from pathlib import Path
from unittest import mock

from support import BASE_CONFIG, FixtureCase, output

from quality_gate import checks, cli, runner
from quality_gate.files import CheckScope, Repository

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
            '[checks.smoke]\n', '[checks.smoke]\nbaseline = "smoke-baseline.toml"\n',
        ))
        self.add_file(
            "smoke-baseline.toml",
            'check = "smoke"\nmetric_version = "source-chars/1"\n',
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
        result = self.run_qg_process("standard")
        self.assertEqual(result.returncode, 2, output(result))
        self.assertIn("baseline", result.stderr)
        self.assertIn("unknown key", result.stderr)

    def test_direction_policy_key_is_refused(self) -> None:
        self.write_config(BASE_CONFIG.replace(
            'adapter = "source_chars"\n',
            'adapter = "source_chars"\ndirection = "max"\n',
        ))
        result = self.run_qg_process("standard")
        self.assertEqual(result.returncode, 2, output(result))
        self.assertIn("direction", result.stderr)
        self.assertIn("unknown key", result.stderr)

    def test_separate_inventory_hygiene_and_base_are_refused(self) -> None:
        for command in ("inventory", "hygiene"):
            with self.subTest(command=command):
                result = self.run_qg_process(command)
                self.assertEqual(result.returncode, 2, output(result))
                self.assertIn(f"invalid choice: {command!r}", result.stderr)
        check = self.run_qg_process("check", "--base", "HEAD")
        self.assertEqual(check.returncode, 2, output(check))
        self.assertIn("unrecognized arguments: --base HEAD", check.stderr)


class CliOptionOccurrenceTests(unittest.TestCase):
    """Check how every declared option handles repeated occurrences."""

    def _declared_options(self) -> list[tuple[tuple[str, ...], argparse.Action]]:
        found: list[tuple[tuple[str, ...], argparse.Action]] = []

        def walk(parser: argparse.ArgumentParser, path: tuple[str, ...]) -> None:
            for action in parser._actions:
                if isinstance(action, argparse._SubParsersAction):
                    for name, child in action.choices.items():
                        walk(child, (*path, name))
                elif action.option_strings and action.dest != "help":
                    found.append((path, action))

        walk(cli._build_parser(), ())
        return found

    def test_every_list_option_collects_repeated_values(self) -> None:
        cases = [
            (path, action)
            for path, action in self._declared_options()
            if action.nargs in ("+", "*")
            or isinstance(action.nargs, int) and action.nargs > 1
        ]
        self.assertTrue(cases)
        for path, action in cases:
            with self.subTest(option=action.option_strings[-1]):
                option = action.option_strings[-1]
                values = ["first", "second"]
                args = [*path, option, values[0], option, values[1]]
                if not path:
                    args.append("check")
                options, error = cli._read_options(args)
                self.assertIsNone(error)
                self.assertEqual(vars(options)[action.dest], values)

    def test_every_single_value_option_refuses_a_second_value(self) -> None:
        cases = [
            (path, action)
            for path, action in self._declared_options()
            if action.nargs in (None, "?")
        ]
        self.assertTrue(cases)
        for path, action in cases:
            with self.subTest(option=action.option_strings[-1]):
                option = action.option_strings[-1]
                value = (
                    str(next(iter(action.choices))) if action.choices
                    else "1" if action.type in (int, float)
                    else "value"
                )
                args = [*path, option, value, option, value]
                if not path:
                    args.append("check")
                _, error = cli._read_options(args)
                self.assertIsNotNone(error)
                self.assertIn(option, str(error))
                self.assertIn("expected one value", str(error))


class RepoMapCliTests(FixtureCase):
    def test_policy_scope_and_base_keys_are_refused(self) -> None:
        cases = (
            ("source_chars", 'scope = "changed"\n', "scope"),
            ("source_chars", 'base = "HEAD"\n', "base"),
            ("shape", 'scope = "tree"\nbase = "HEAD"\n', "scope"),
            ("shape", 'base = "HEAD"\n', "base"),
            ("variant_dispatch", 'scope = "changed"\n', "scope"),
            ("variant_dispatch", 'base = "HEAD"\n', "base"),
        )
        for adapter, settings, key in cases:
            with self.subTest(adapter=adapter, key=key):
                self.write_config(
                    BASE_CONFIG
                    + f'\n[checks.probe]\nadapter = "{adapter}"\n{settings}'
                )
                result = self.run_qg("standard")
                self.assertEqual(result.returncode, 2, output(result))
                self.assertIn(f"checks.probe.{key}: unknown key", result.stderr)

    def test_the_removed_mutation_adapter_is_refused(self) -> None:
        self.write_config(BASE_CONFIG + '\n[checks.probe]\nadapter = "mutation"\n')
        result = self.run_qg("standard")
        self.assertEqual(result.returncode, 2, output(result))
        self.assertIn("checks.probe.adapter: expected one of", result.stderr)
        self.assertIn("got str 'mutation'", result.stderr)

    def test_command_adapter_is_refused(self) -> None:
        self.write_config(BASE_CONFIG.replace(
            'adapter = "source_chars"',
            'adapter = "command"\nrun = ["python3", "-c", "print(1)"]\ntests_pattern = \'(\\d+)\'',
        ))
        result = self.run_qg_process("standard")
        self.assertEqual(result.returncode, 2, output(result))
        self.assertIn("checks.smoke.adapter: expected one of", result.stderr)
        self.assertIn("got str 'command'", result.stderr)

    def test_map_is_an_unknown_command(self) -> None:
        source = self.add_file("result.json", "{}")
        result = self.run_qg("map", str(source), include_repo=False)
        self.assertEqual(result.returncode, 2, output(result))
        self.assertIn("argument command: invalid choice: 'map'", result.stderr)
        self.assertEqual(result.stdout, "")

    def test_worklist_and_outline_commands_are_refused(self) -> None:
        snapshot = self.base / "snapshot.json"
        checked = self.run_qg("check", "--map", str(snapshot))
        self.assertEqual(checked.returncode, 0, output(checked))
        for name, args in (("worklist", ()), ("outline", (str(snapshot),))):
            with self.subTest(command=name):
                result = self.run_qg(name, *args)
                self.assertEqual(result.returncode, 2, output(result))
                self.assertIn(f"invalid choice: {name!r}", result.stderr)


class CliHelperContractTests(unittest.TestCase):
    def test_resolve_check_scope_resolves_only_a_selected_scope(self) -> None:
        root = Path("/fixture")
        args = cli._Options(command="check", diff_base="origin/main")
        invocation = cli._Invocation()
        with mock.patch.object(CheckScope, "resolve", autospec=True) as resolve:
            cli._resolve_check_scope(root, args, invocation)
            resolve.assert_not_called()
            invocation.scope = CheckScope("partial")
            cli._resolve_check_scope(root, args, invocation)
            resolve.assert_called_once_with(invocation.scope, root, "origin/main")

    def test_run_recorded_command_dispatches_standard_only(self) -> None:
        """Dispatch the standard command and leave gate commands to the caller."""
        from types import SimpleNamespace

        self.assertTrue("_run_recorded_command" in vars(cli))
        standard_args = cli._Options(command="standard", repo="/fixture")
        root = SimpleNamespace(root=Path("/fixture"))
        try:
            with (
                mock.patch.object(Repository, "resolve", return_value=root),
                mock.patch.object(checks, "command_standard", return_value=0) as command_standard,
            ):
                self.assertEqual(cli._run_recorded_command(standard_args), 0)
                command_standard.assert_called_once_with(Path("/fixture"))
            self.assertIsNone(cli._run_recorded_command(cli._Options(command="check")))
        except NotImplementedError as error:
            self.fail(f"the CLI does not dispatch the standard command: {error}")

    def test_run_without_repository_dispatches_tools_and_catalog(self) -> None:
        tools_args = cli._Options(
            command="tools", tools_command="path", lock="/lock.toml", name="ruff",
        )
        with mock.patch.object(cli, "_run_tools", return_value=7) as run_tools:
            self.assertEqual(cli._run_without_repository(tools_args), 7)
            run_tools.assert_called_once_with(tools_args)
        catalog_args = cli._Options(
            command="catalog", fixtures="fixtures", gate="/gate", complete=True,
        )
        with (
            mock.patch.object(runner.Scratch, "run", return_value=contextlib.nullcontext()),
            mock.patch.object(checks, "command_catalog", return_value=8) as command_catalog,
        ):
            self.assertEqual(cli._run_without_repository(catalog_args), 8)
            command_catalog.assert_called_once_with("fixtures", "/gate", complete=True)
