"""Verify the gate's interface table, command help, README list, use audit and one door."""
from __future__ import annotations

import argparse
import os
import re
import shlex
import subprocess
import tomllib
from collections.abc import Mapping
from pathlib import Path
from typing import Protocol
from unittest import TestCase

from support import GATE

from quality_gate import adapters, cli, policy

__all__ = ()

_USERS = frozenset({"editor", "harness", "maintainer", "person", "worker"})
_PYTHON_VALUE_FLAGS = frozenset({"-W", "-X"})


class _EntryView(Protocol):
    """Expose the fields of one gate interface table entry."""

    @property
    def kind(self) -> str: ...

    @property
    def question(self) -> str: ...

    @property
    def user(self) -> str: ...

    @property
    def purpose(self) -> str: ...


class InterfaceTests(TestCase):
    def table(self) -> Mapping[str, _EntryView]:
        try:
            from quality_gate import interface
        except ImportError as error:
            raise AssertionError(f"the gate interface table is missing: {error}") from error
        values = interface.TABLE
        assert isinstance(values, Mapping), "the gate interface table is not a mapping"
        return values

    def parser(self) -> argparse.ArgumentParser:
        return cli._build_parser()

    def offered(self) -> tuple[set[str], dict[str, str]]:
        kinds: dict[str, str] = {}
        commands: set[str] = set()

        def walk(parser: argparse.ArgumentParser, prefix: str) -> None:
            for action in parser._actions:
                if isinstance(action, argparse._SubParsersAction):
                    for name, subparser in action.choices.items():
                        key = f"{prefix}{name}".strip()
                        kinds[key] = "command"
                        walk(subparser, f"{key} ")
                elif action.option_strings:
                    for option in action.option_strings:
                        if option not in ("-h", "--help"):
                            kinds[option] = "option"
                elif action.dest != "help":
                    metavar = action.metavar or action.dest.upper()
                    kinds[f"{prefix}{metavar}".strip()] = "option"

        walk(self.parser(), "")
        commands.update(kinds)
        for name, descriptor in adapters.ADAPTERS.items():
            if not descriptor.profile_rule.required:
                kinds[name] = "check"
        module = vars(policy)
        groups = [
            module[name] for name in ("_HYGIENE_KEYS", "NAMES_KEYS", "_API_SHAPE_KEYS")
            if isinstance(module.get(name), tuple)
        ]
        key_names = {
            *(str(key) for key in policy._TOP_LEVEL_KEYS),
            *(key for group in groups for key in group),
            *policy.CheckDef.COMMON_KEYS,
            *(key for descriptor in adapters.ADAPTERS.values() for key in descriptor.keys),
            *(
                key for driver in adapters.language_drivers().values()
                if driver.suite is not None for key in driver.suite.keys
            ),
        }
        for key in key_names:
            kinds[key] = "policy"
        return set(kinds), kinds

    def repository_uses(self, offered: set[str]) -> set[str]:
        used: set[str] = set()
        root = GATE / "quality-gate.toml"
        document = tomllib.loads(root.read_text(encoding="utf-8"))
        keys: set[str] = set()

        def collect(table: dict[str, object]) -> None:
            for key, value in table.items():
                keys.add(key)
                if isinstance(value, dict):
                    collect(value)

        collect(document)
        used.update(key for key in offered if key in keys)
        if isinstance(document.get("checks"), dict):
            used.update(
                str(value["adapter"]) for value in document["checks"].values()
                if isinstance(value, dict) and isinstance(value.get("adapter"), str)
            )
        for path in (
            GATE / "Makefile",
            *(GATE / ".github" / "workflows").glob("*.yml"),
            *(GATE / "scripts").iterdir(),
            GATE / "quality_gate" / "checks.py",
            GATE / "quality_gate" / "gate_result.py",
            GATE / "quality_gate" / "policy.py",
            GATE / "quality_gate" / "covrun.py",
            GATE / "quality_gate" / "coverage_tool.py",
        ):
            if not path.is_file():
                continue
            text = path.read_text(encoding="utf-8")
            used.update(
                key for key in offered
                if key.startswith("-") and re.search(rf"(?<![\w-]){re.escape(key)}(?![\w-])", text)
            )
            for command in ("check", "mutate", "tools", "survey", "catalog", "standard"):
                if re.search(rf"qg\.py[^\n]*\b{re.escape(command)}\b", text):
                    used.add(command)
        return used

    def missing_entries(
        self, offered: set[str], table: Mapping[str, _EntryView], used: set[str],
    ) -> list[str]:
        return sorted(
            key for key in offered
            if key not in used and (
                key not in table
                or not table[key].user.strip()
                or not table[key].purpose.strip()
            )
        )

    def test_every_offered_entry_is_used_or_in_the_table(self) -> None:
        table = self.table()
        offered, kinds = self.offered()
        used = self.repository_uses(offered)
        self.assertEqual(self.missing_entries(offered, table, used), [])
        self.assertEqual(set(table), offered)
        self.assertEqual(
            self.missing_entries(offered | {"--new-option"}, table, used), ["--new-option"],
        )
        self.assertEqual(self.missing_entries(offered | {"used-option"}, table, used | {"used-option"}), [])
        for key in sorted(offered):
            entry = table[key]
            with self.subTest(key=key):
                self.assertEqual(entry.kind, kinds[key])
                self.assertTrue(entry.question.strip())
                self.assertIn(entry.user, _USERS)
                self.assertTrue(entry.purpose.strip())

    def test_every_table_question_is_unique(self) -> None:
        table = self.table()
        questions = [entry.question for entry in table.values()]
        self.assertEqual(len(questions), len(set(questions)))
        for key, entry in table.items():
            with self.subTest(key=key):
                self.assertTrue(entry.question.endswith("?"), entry.question)
                self.assertNotIn("repository", entry.user.lower())
                self.assertNotIn("repo", entry.user.lower())

    def test_command_help_and_readme_commands_come_from_the_table(self) -> None:
        table = self.table()
        parser = self.parser()
        texts = [parser.format_help()]

        def collect_help(current: argparse.ArgumentParser) -> None:
            texts.append(current.format_help())
            for action in current._actions:
                if isinstance(action, argparse._SubParsersAction):
                    for subparser in action.choices.values():
                        collect_help(subparser)

        collect_help(parser)
        normalized = re.sub(r"-\s+", "-", re.sub(r"\s+", " ", "\n".join(texts)))
        for key, entry in table.items():
            if entry.kind in ("command", "option"):
                with self.subTest(key=key):
                    self.assertIn(re.sub(r"-\s+", "-", re.sub(r"\s+", " ", entry.question)), normalized)
        readme = (GATE / "README.md").read_text(encoding="utf-8")
        lines = readme.splitlines()
        marker = "The gate's commands are:"
        start = next(index for index, line in enumerate(lines) if marker in line) + 1
        rows: list[str] = []
        for line in lines[start:]:
            if line.startswith("| `"):
                rows.append(line)
            elif rows:
                break
        expected = [
            f"| `{key}` | {entry.question} | {entry.user} | {entry.purpose} |"
            for key, entry in table.items() if entry.kind == "command"
        ]
        self.assertEqual(rows, expected)

    def test_a_direct_gate_program_launch_outside_qg_is_named(self) -> None:
        table = self.table()
        self.assertTrue(table)
        tracked = {
            item for item in subprocess.check_output(
                ["git", "ls-files", "-z"], cwd=GATE,
            ).decode().split("\0") if item
        }
        tracked.add("qg.py")
        workflow = GATE / ".github" / "workflows" / "check.yml"
        scripts = {
            f"scripts/{path.name}": path.read_text(encoding="utf-8")
            for path in (GATE / "scripts").iterdir() if path.is_file()
        }
        programs = {
            "Makefile": (GATE / "Makefile").read_text(encoding="utf-8"),
            ".github/workflows/check.yml": self.workflow_runs(
                workflow.read_text(encoding="utf-8"),
            ),
            **scripts,
        }
        found = [
            row for path, text in programs.items()
            for row in launch_violations(path, text, tracked)
        ]
        self.assertEqual(found, [])
        planted = "run:\n\tpython3 -I quality_gate/test_shards.py -s tests\n"
        self.assertEqual(
            launch_violations("Makefile", planted, tracked),
            [(
                "Makefile", 2, "python3 -I quality_gate/test_shards.py -s tests",
                "quality_gate/test_shards.py",
            )],
        )
        self.assertEqual(
            launch_violations("scripts/check", "#!/bin/sh\npython3 -I qg.py check\n", tracked), [],
        )
        self.assertEqual(
            launch_violations("scripts/check", "#!/bin/sh\npython3 -m quality_gate.test_shards\n", tracked),
            [(
                "scripts/check", 2, "python3 -m quality_gate.test_shards",
                "quality_gate/test_shards.py",
            )],
        )

    def workflow_runs(self, text: str) -> str:
        lines = text.splitlines()
        runs: list[str] = []
        index = 0
        while index < len(lines):
            line = lines[index]
            matched = re.match(r"^(\s*)run:\s*(.*)$", line)
            if matched:
                indent = len(matched[1])
                body = matched[2]
                if body in ("|", ">"):
                    index += 1
                    block: list[str] = []
                    while index < len(lines) and (
                        not lines[index].strip() or len(lines[index]) - len(lines[index].lstrip()) > indent
                    ):
                        block.append(lines[index])
                        index += 1
                    runs.append("\n".join(block))
                    continue
                runs.append(body)
            index += 1
        return "\n".join(runs)


def _variable_substitutions(text: str) -> list[str]:
    values = {
        match[1]: match[2]
        for match in re.finditer(
            r"(?m)^([A-Za-z_][A-Za-z0-9_]*)\s*(?:\?=|:=|\+=|=)\s*(.*)$", text,
        )
    }
    expanded = text
    for _ in range(4):
        for name, value in values.items():
            expanded = expanded.replace(f"$({name})", value)
    return expanded.splitlines()


def _words(line: str) -> list[str]:
    try:
        return shlex.split(line, posix=True)
    except ValueError:
        return line.split()


def _program_operand(words: list[str]) -> tuple[str, str]:
    while words:
        head = os.path.basename(words[0]).rstrip("0123456789.")
        if head == "runuser":
            separator = words.index("--") + 1 if "--" in words else len(words)
            words = words[separator:]
            continue
        if head == "env":
            words = [word for word in words[1:] if not word.startswith("-") and "=" not in word]
            continue
        break
    if not words:
        return "", ""
    command = " ".join(words)
    head = os.path.basename(words[0]).rstrip("0123456789.")
    if head in ("python", "bash", "sh"):
        rest = words[1:]
        if head == "python":
            index = 0
            while index < len(rest):
                word = rest[index]
                if word == "-m" or word == "-c" or word == "-":
                    return command, ""
                if word.startswith("-"):
                    index += 2 if word in _PYTHON_VALUE_FLAGS else 1
                    continue
                return command, word
            return command, ""
        index = 0
        while index < len(rest):
            word = rest[index]
            if word == "-c":
                return command, ""
            if word.startswith("-") and word != "--":
                index += 2 if word in ("-c", "-o", "+o") else 1
                continue
            if word == "--":
                index += 1
                continue
            return command, word
        return command, ""
    if "/" in words[0] or words[0].endswith((".py", ".sh")):
        return command, words[0]
    return command, ""


def launch_violations(path: str, text: str, tracked: set[str]) -> list[tuple[str, int, str, str]]:
    violations: list[tuple[str, int, str, str]] = []
    lines = _variable_substitutions(text)
    joined: list[tuple[int, str]] = []
    index = 0
    while index < len(lines):
        source = lines[index]
        line_number = index + 1
        if source.rstrip().endswith("\\"):
            parts = [source.rstrip()[:-1]]
            while index + 1 < len(lines) and lines[index + 1].rstrip().endswith("\\"):
                index += 1
                parts.append(lines[index].rstrip()[:-1])
            if index + 1 < len(lines):
                index += 1
                parts.append(lines[index])
            source = " ".join(parts)
        joined.append((line_number, source))
        index += 1
    for line_number, source in joined:
        for command in re.split(r"\s*(?:&&|\|\||;)\s*", source):
            command = command.strip()
            if not command or command.startswith((
                "#", "if ", "then", "else", "fi", "while ", "done", "trap ", "cleanup()",
                "{", "}", "(",
            )):
                continue
            if command.startswith(("run:",)):
                command = command.removeprefix("run:").strip()
            words = _words(command)
            if not words:
                continue
            text_command, operand = _program_operand(words)
            candidates: list[str] = []
            if operand:
                candidate = re.sub(
                    r"^(?:\$(?:\{[A-Za-z_][A-Za-z0-9_]*\}|[A-Za-z_][A-Za-z0-9_]*)/)+", "", operand,
                ).removeprefix("./")
                candidates.append(candidate)
            for index, word in enumerate(words):
                if word == "-m" and index + 1 < len(words):
                    candidates.append(f"{words[index + 1].replace('.', '/')}.py")
            for candidate in candidates:
                if candidate in tracked and Path(candidate).name != "qg.py":
                    violations.append((path, line_number, text_command, candidate))
    return violations
