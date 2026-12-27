"""Verify the gate's interface table, command help, README list, use audit and one door."""
from __future__ import annotations

import argparse
import ast
import os
import re
import shlex
import subprocess
import tomllib
from collections import deque
from collections.abc import Iterator, Mapping
from pathlib import Path
from typing import Protocol
from unittest import TestCase

from support import GATE

from quality_gate import adapters, cli, languages, policy, profile

__all__ = ()

_USERS = frozenset({"editor", "harness", "maintainer", "person", "worker"})
_PYTHON_VALUE_FLAGS = frozenset({"-W", "-X"})
_SHELL_VALUE_FLAGS = frozenset({"-o", "+o"})
_CONTROL_PREFIX = re.compile(r"^(?:(?:if|elif|then|else|do|while|until|!)\s+)+")
_ENV_ASSIGN = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=.*$")
_BLOCK_HEADER = re.compile(r"^[|>][+-]?\d*$")
_MAKE_VAR = re.compile(r"(?m)^([A-Za-z_][A-Za-z0-9_]*)\s*(?:\?=|:=|\+=|=)\s*(.*)$")
_VAR_PREFIX = re.compile(r"^(?:\$(?:\{[A-Za-z_][A-Za-z0-9_]*\}|[A-Za-z_][A-Za-z0-9_]*)/)+")
_RUN_LINE = re.compile(r"^(\s*(?:-\s+)?)run:\s*(.*)$")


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


def _entry_files() -> dict[str, str]:
    files: dict[str, str] = {"Makefile": (GATE / "Makefile").read_text(encoding="utf-8")}
    workflows = GATE / ".github" / "workflows"
    for path in sorted(workflows.iterdir()):
        if path.is_file() and path.suffix in (".yml", ".yaml"):
            files[path.relative_to(GATE).as_posix()] = workflow_runs(path.read_text(encoding="utf-8"))
    for path in sorted((GATE / "scripts").rglob("*")):
        if path.is_file():
            files[path.relative_to(GATE).as_posix()] = path.read_text(encoding="utf-8")
    return files


def _run_block(lines: list[str], index: int, indent: int) -> tuple[str, int]:
    block: list[str] = []
    while index < len(lines):
        line = lines[index]
        if line.strip() and len(line) - len(line.lstrip()) <= indent:
            break
        block.append(line)
        index += 1
    return "\n".join(block), index


def _strip_yaml_quotes(body: str) -> str:
    if len(body) >= 2 and body[0] == body[-1] and body[0] in ("'", '"'):
        return body[1:-1]
    return body


def workflow_runs(text: str) -> str:
    lines = text.splitlines()
    runs: list[str] = []
    index = 0
    while index < len(lines):
        matched = _RUN_LINE.match(lines[index])
        if not matched:
            index += 1
            continue
        indent = len(matched[1])
        body = matched[2].strip()
        if _BLOCK_HEADER.match(body):
            block, index = _run_block(lines, index + 1, indent)
            runs.append(block)
            continue
        runs.append(_strip_yaml_quotes(body))
        index += 1
    return "\n".join(runs)


def _python_qg_tokens() -> set[str]:
    tokens: set[str] = set()
    for path in sorted((GATE / "quality_gate").glob("*.py")):
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        for node in ast.walk(tree):
            if isinstance(node, ast.FunctionDef):
                tokens.update(_function_qg_tokens(node))
    return tokens


def _strings(node: ast.AST) -> set[str]:
    return {
        child.value for child in ast.walk(node)
        if isinstance(child, ast.Constant) and isinstance(child.value, str)
    }


def _function_qg_tokens(node: ast.FunctionDef) -> set[str]:
    assigned: dict[str, set[str]] = {}
    found: set[str] = set()
    for child in ast.walk(node):
        if (
            isinstance(child, ast.Assign)
            and len(child.targets) == 1
            and isinstance(child.targets[0], ast.Name)
        ):
            assigned.setdefault(child.targets[0].id, set()).update(_strings(child.value))
    for child in ast.walk(node):
        if (command := _qg_launch_command(child)) is not None:
            found.update(_launch_tokens(command, assigned))
    return found


def _qg_launch_command(node: ast.AST) -> ast.List | ast.Tuple | None:
    if not isinstance(node, ast.Call) or not node.args or not isinstance(node.args[0], (ast.List, ast.Tuple)):
        return None
    func = node.func
    name = func.attr if isinstance(func, ast.Attribute) else (func.id if isinstance(func, ast.Name) else "")
    if name == "run" and "qg.py" in _strings(node.args[0]):
        return node.args[0]
    return None


def _launch_tokens(command: ast.List | ast.Tuple, assigned: dict[str, set[str]]) -> set[str]:
    tokens = _strings(command)
    for element in command.elts:
        if isinstance(element, ast.Starred) and isinstance(element.value, ast.Name):
            tokens.update(assigned.get(element.value.id, ()))
    return tokens


def _policy_keys() -> set[str]:
    module = vars(policy)
    groups = [
        module[name] for name in ("_HYGIENE_KEYS", "NAMES_KEYS", "_API_SHAPE_KEYS")
        if isinstance(module.get(name), tuple)
    ]
    return {
        *(str(key) for key in policy._TOP_LEVEL_KEYS),
        *(key for group in groups for key in group),
        *policy.CheckDef.COMMON_KEYS,
        *(key for descriptor in adapters.ADAPTERS.values() for key in descriptor.keys),
        *(
            key for driver in adapters.language_drivers().values()
            if driver.suite is not None for key in driver.suite.keys
        ),
    }


def _collect_table_keys(table: dict[str, object], keys: set[str]) -> None:
    for key, value in table.items():
        keys.add(key)
        if isinstance(value, dict):
            _collect_table_keys(value, keys)


def _match_text_uses(text: str, offered: set[str], command_names: set[str]) -> set[str]:
    used: set[str] = set()
    active_lines = [line for line in text.splitlines() if not line.lstrip().startswith("#")]
    joined = "\n".join(active_lines)
    used.update(
        key for key in offered
        if key.startswith("-") and re.search(rf"(?<![\w-]){re.escape(key)}(?![\w-])", joined)
    )
    for command in command_names:
        if re.search(rf"qg\.py[\"']?[^\n]*\b{re.escape(command)}\b", joined):
            used.add(command)
    return used


def _variable_substitutions(path: str, text: str) -> list[str]:
    if path != "Makefile":
        return text.splitlines()
    values = {match[1]: match[2] for match in _MAKE_VAR.finditer(text)}
    expanded = text
    for _ in range(4):
        for name, value in values.items():
            expanded = expanded.replace(f"$({name})", value)
    return expanded.splitlines()


def _joined_lines(lines: list[str]) -> list[tuple[int, str]]:
    joined: list[tuple[int, str]] = []
    index = 0
    while index < len(lines):
        start = index + 1
        parts = [lines[index]]
        while parts[-1].rstrip().endswith("\\") and index + 1 < len(lines):
            parts[-1] = parts[-1].rstrip()[:-1]
            index += 1
            parts.append(lines[index])
        joined.append((start, " ".join(parts)))
        index += 1
    return joined


def _words(line: str) -> list[str]:
    try:
        return shlex.split(line, posix=True)
    except ValueError:
        return line.split()


def _strip_env(words: list[str]) -> list[str]:
    index = 1
    while index < len(words) and (words[index].startswith("-") or _ENV_ASSIGN.match(words[index])):
        index += 1
    return words[index:]


def _strip_wrappers(words: list[str]) -> list[str]:
    while words:
        head = os.path.basename(words[0]).rstrip("0123456789.")
        if head == "runuser":
            words = words[words.index("--") + 1:] if "--" in words else []
        elif head == "env":
            words = _strip_env(words)
        else:
            break
    return words


def _python_module(word: str, rest: list[str], index: int) -> str | None:
    if (
        not word.startswith("-")
        or word.startswith(("--", "-W", "-X"))
        or "m" not in word[1:]
    ):
        return None
    tail = word.split("m", 1)[1]
    return tail or (rest[index + 1] if index + 1 < len(rest) else "")


def _python_target(rest: list[str]) -> tuple[str, str, str]:
    index = 0
    while index < len(rest):
        word = rest[index]
        if word in ("-c", "-"):
            return "", "", ""
        module = _python_module(word, rest, index)
        if module is not None:
            return "", module, ""
        if word.startswith("-"):
            index += 2 if word in _PYTHON_VALUE_FLAGS else 1
            continue
        return word, "", ""
    return "", "", ""


def _shell_target(rest: list[str]) -> tuple[str, str, str]:
    index = 0
    while index < len(rest):
        word = rest[index]
        if word == "-c":
            return "", "", rest[index + 1] if index + 1 < len(rest) else ""
        if word.startswith("-") and word != "--":
            index += 2 if word in _SHELL_VALUE_FLAGS else 1
            continue
        if word == "--":
            index += 1
            continue
        return word, "", ""
    return "", "", ""


def _program_operand(words: list[str]) -> tuple[str, str, str, str]:
    words = _strip_wrappers(words)
    if not words:
        return "", "", "", ""
    command = " ".join(words)
    head = os.path.basename(words[0]).rstrip("0123456789.")
    if head == "python":
        operand, module, script = _python_target(words[1:])
        return command, operand, module, script
    if head in ("bash", "sh"):
        operand, module, script = _shell_target(words[1:])
        return command, operand, module, script
    if "/" in words[0] or words[0].endswith((".py", ".sh")):
        return command, words[0], "", ""
    return command, "", "", ""


def _extract_balanced(text: str, start: int) -> tuple[str, int]:
    depth = 1
    index = start
    while index < len(text) and depth:
        if text[index] == "(":
            depth += 1
        elif text[index] == ")":
            depth -= 1
        index += 1
    end = index - 1 if depth == 0 else index
    return text[start:end], index


def _substitutions(source: str) -> list[str]:
    found: list[str] = []
    index = 0
    while index < len(source):
        if source.startswith("$(", index):
            inner, index = _extract_balanced(source, index + 2)
            found.append(inner)
        elif source[index] == "`":
            end = source.find("`", index + 1)
            if end == -1:
                break
            found.append(source[index + 1:end])
            index = end + 1
        else:
            index += 1
    return found


def _split_separator(source: str, index: int) -> int:
    if source.startswith(("&&", "||"), index):
        return 2
    return 1 if source[index] in (";", "|") else 0


def _split_commands(source: str) -> Iterator[str]:
    quote = ""
    start = 0
    index = 0
    while index < len(source):
        char = source[index]
        if quote:
            if char == "\\" and quote == '"':
                index += 2
                continue
            if char == quote:
                quote = ""
        elif char in ("'", '"'):
            quote = char
        elif step := _split_separator(source, index):
            yield source[start:index]
            index += step
            start = index
            continue
        index += 1
    yield source[start:]


def _normalize_command(command: str) -> str:
    stripped = command.strip().removeprefix("run:").strip()
    if stripped.startswith("(") and stripped.endswith(")"):
        stripped = stripped[1:-1].strip()
    if stripped.startswith("{") and stripped.endswith("}"):
        stripped = stripped[1:-1].strip()
    stripped = _CONTROL_PREFIX.sub("", stripped).strip()
    if not stripped or stripped in ("(", ")", "{", "}") or stripped.startswith(
        ("#", "fi", "done", "esac", "trap ", "cleanup()"),
    ):
        return ""
    return stripped


def _candidates(operand: str, module: str) -> list[str]:
    found: list[str] = []
    if operand:
        found.append(_VAR_PREFIX.sub("", operand).removeprefix("./"))
    if module:
        base = module.replace(".", "/")
        found.extend((f"{base}.py", f"{base}/__main__.py"))
    return found


def _scan_fragment(
    path: str, line_number: int, fragment: str, tracked: set[str],
) -> tuple[list[tuple[str, int, str, str]], list[tuple[int, str]]]:
    cleaned = _normalize_command(fragment)
    if not cleaned:
        return [], []
    nested = [(line_number, sub) for sub in _substitutions(cleaned)]
    text_command, operand, module, script = _program_operand(_words(cleaned))
    if script:
        nested.append((line_number, script))
    violations = [
        (path, line_number, text_command, candidate)
        for candidate in _candidates(operand, module)
        if candidate in tracked and Path(candidate).name != "qg.py"
    ]
    return violations, nested


def launch_violations(path: str, text: str, tracked: set[str]) -> list[tuple[str, int, str, str]]:
    violations: list[tuple[str, int, str, str]] = []
    queue = deque(_joined_lines(_variable_substitutions(path, text)))
    while queue:
        line_number, source = queue.popleft()
        for fragment in _split_commands(source):
            found, nested = _scan_fragment(path, line_number, fragment, tracked)
            violations.extend(found)
            queue.extend(nested)
    return violations


def _probe_value(key: str) -> policy.RawValue:
    """Return a placeholder policy value that only has to reach profile validation."""
    if key in {"forbidden_paths", "load_path", "module_dirs", "programs", "settings_files", "sources"}:
        return []
    if key == "run":
        return ["python3"]
    if key in {"python", "lisp", "bash", "reasons"}:
        return {}
    if key == "schema":
        return 2
    return "value"


def _policy_candidates(key: str) -> list[tuple[dict[str, policy.RawValue], list[tuple[str, str]]]]:
    """Build accepted policy shapes that set KEY somewhere the parser allows it."""
    candidates: list[tuple[dict[str, policy.RawValue], list[tuple[str, str]]]] = []
    tables = {
        "hygiene": policy._HYGIENE_KEYS,
        "api_shape": policy._API_SHAPE_KEYS,
    }
    for table_name, children in tables.items():
        if key == table_name:
            for child in children:
                candidates.append(({"schema": 2, key: {child: _probe_value(child)}}, []))
        elif key in children:
            candidates.append(({"schema": 2, table_name: {key: _probe_value(key)}}, []))
    if key == "schema":
        candidates.append(({"schema": 2}, []))
    if key in {"module_dirs", "python_import_roots"}:
        candidates.append(({"schema": 2, key: _probe_value(key)}, []))
    if key == "checks":
        candidates.append((
            {"schema": 2, "checks": {"tests": {"adapter": "tests"}}},
            [("tests", "tests")],
        ))
    for descriptor in adapters.ADAPTERS.values():
        if key not in descriptor.allowed_keys():
            continue
        standard_id = descriptor.name.replace("_", "-")
        check_id = (
            standard_id
            if descriptor.profile_rule.required and descriptor.name not in {"tests", "crap"}
            else "probe"
        )
        fields: dict[str, policy.RawValue] = {"adapter": descriptor.name}
        if key not in policy.CheckDef.COMMON_KEYS:
            fields[key] = _probe_value(key)
        candidates.append((
            {"schema": 2, "checks": {check_id: fields}},
            [(check_id, descriptor.name)],
        ))
    for language, driver in adapters.language_drivers().items():
        if driver.suite is not None and key in driver.suite.keys:
            fields = {"adapter": "tests", language: {key: _probe_value(key)}}
            candidates.append((
                {"schema": 2, "checks": {"tests": fields}},
                [("tests", "tests")],
            ))
    return candidates


def _policy_entry_accepted(key: str, drivers: Mapping[str, languages.Language]) -> bool:
    """Report whether profile validation accepts a policy that sets KEY."""
    for declared, raw_checks in _policy_candidates(key):
        checks: dict[str, policy.CheckDef] = {}
        for identifier, adapter_name in raw_checks:
            descriptor = adapters.ADAPTERS[adapter_name]
            checks[identifier] = policy.CheckDef(
                identifier, adapter_name, "", (), None, None, descriptor=descriptor,
            )
        config = policy.Config(
            path=Path("quality-gate.toml"), root=Path("."), checks=checks,
            policy_sha256="", declared=declared,
        )
        rejected: list[str] = []
        try:
            profile.validate(None, config, drivers)
        except policy.ConfigError as error:
            rejected.append(str(error))
        else:
            return True
    return False


class InterfaceTests(TestCase):
    def table(self) -> Mapping[str, _EntryView]:
        values = cli.INTERFACE
        assert isinstance(values, Mapping), "the gate interface table is not a mapping"
        return values

    def parser(self) -> argparse.ArgumentParser:
        return cli._build_parser()

    def offered(self) -> tuple[set[str], dict[str, str]]:
        kinds: dict[str, str] = {}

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
        for name, descriptor in adapters.ADAPTERS.items():
            if not descriptor.profile_rule.required:
                kinds[name] = "check"
        for key in _policy_keys():
            kinds[key] = "policy"
        return set(kinds), kinds

    def repository_uses(self, offered: set[str], kinds: dict[str, str]) -> set[str]:
        used: set[str] = set()
        document = tomllib.loads((GATE / "quality-gate.toml").read_text(encoding="utf-8"))
        keys: set[str] = set()
        _collect_table_keys(document, keys)
        used.update(key for key in offered if key in keys)
        if isinstance(document.get("checks"), dict):
            used.update(
                str(value["adapter"]) for value in document["checks"].values()
                if isinstance(value, dict) and isinstance(value.get("adapter"), str)
            )
        command_names = {key for key, kind in kinds.items() if kind == "command"}
        for text in _entry_files().values():
            used.update(_match_text_uses(text, offered, command_names))
        used.update(_python_qg_tokens() & offered)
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
        used = self.repository_uses(offered, kinds)
        self.assertEqual(self.missing_entries(offered, table, used), [])
        self.assertEqual(set(table), offered)
        self.assertIn("tools fetch", used)
        self.assertNotIn("catalog", used)
        used_adapters = {check.adapter for check in adapters.load_config(GATE).checks.values()}
        unused_checks = sorted(
            name for name, kind in kinds.items() if kind == "check" and name not in used_adapters
        )
        self.assertEqual(unused_checks, [])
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

    def test_every_offered_policy_key_is_accepted_with_a_settable_table(self) -> None:
        table = self.table()
        drivers = adapters.language_drivers()
        unaccepted = [
            key for key, entry in table.items()
            if entry.kind == "policy" and not _policy_entry_accepted(key, drivers)
        ]
        self.assertEqual(unaccepted, [])
        empty = dict(table)
        empty["empty-table"] = table["hygiene"]
        self.assertEqual(
            [
                key for key, entry in empty.items()
                if entry.kind == "policy" and not _policy_entry_accepted(key, drivers)
            ],
            ["empty-table"],
        )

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
        found = [
            row for path, text in _entry_files().items()
            for row in launch_violations(path, text, tracked)
        ]
        self.assertEqual(found, [])
        cases: tuple[tuple[str, str, list[tuple[str, int, str, str]]], ...] = (
            (
                "Makefile",
                "PYTHON ?= python3\nrun:\n\t$(PYTHON) -I quality_gate/test_shards.py -s tests\n",
                [(
                    "Makefile", 3, "python3 -I quality_gate/test_shards.py -s tests",
                    "quality_gate/test_shards.py",
                )],
            ),
            ("scripts/check", "#!/bin/sh\npython3 -I qg.py check\n", []),
            ("scripts/check", "#!/bin/sh\nsh -c \"printf ok\"\n", []),
            ("scripts/check", "#!/bin/sh\npython3 -c 'print(1)'\n", []),
            (
                "scripts/check",
                "#!/bin/sh\npython3 -m quality_gate.test_shards\n",
                [("scripts/check", 2, "python3 -m quality_gate.test_shards", "quality_gate/test_shards.py")],
            ),
            (
                "scripts/check",
                "#!/bin/sh\npython3 -Im quality_gate.test_shards\n",
                [("scripts/check", 2, "python3 -Im quality_gate.test_shards", "quality_gate/test_shards.py")],
            ),
            (
                "scripts/check",
                "#!/bin/sh\nif true; then python3 -I quality_gate/test_shards.py; fi\n",
                [(
                    "scripts/check", 2, "python3 -I quality_gate/test_shards.py",
                    "quality_gate/test_shards.py",
                )],
            ),
            (
                "scripts/check",
                "#!/bin/sh\nfor x in a; do python3 -I quality_gate/test_shards.py; done\n",
                [(
                    "scripts/check", 2, "python3 -I quality_gate/test_shards.py",
                    "quality_gate/test_shards.py",
                )],
            ),
            (
                "scripts/check",
                '#!/bin/sh\nbash -c "python3 -I quality_gate/test_shards.py"\n',
                [(
                    "scripts/check", 2, "python3 -I quality_gate/test_shards.py",
                    "quality_gate/test_shards.py",
                )],
            ),
            (
                "scripts/check",
                "#!/bin/sh\nout=$(python3 -I quality_gate/test_shards.py)\n",
                [(
                    "scripts/check", 2, "python3 -I quality_gate/test_shards.py",
                    "quality_gate/test_shards.py",
                )],
            ),
            (
                "scripts/check",
                "#!/bin/sh\necho hi | python3 -I quality_gate/test_shards.py\n",
                [(
                    "scripts/check", 2, "python3 -I quality_gate/test_shards.py",
                    "quality_gate/test_shards.py",
                )],
            ),
            (
                "scripts/check",
                "#!/bin/sh\nout=`python3 -I quality_gate/test_shards.py`\n",
                [(
                    "scripts/check", 2, "python3 -I quality_gate/test_shards.py",
                    "quality_gate/test_shards.py",
                )],
            ),
            (
                "scripts/check",
                "#!/bin/sh\nrunuser -u gate -- env FOO=1 python3 -I quality_gate/test_shards.py\n",
                [(
                    "scripts/check", 2, "python3 -I quality_gate/test_shards.py",
                    "quality_gate/test_shards.py",
                )],
            ),
            (
                "scripts/check",
                "#!/bin/sh\npython3 -W ignore:m -m quality_gate.test_shards\n",
                [(
                    "scripts/check", 2, "python3 -W ignore:m -m quality_gate.test_shards",
                    "quality_gate/test_shards.py",
                )],
            ),
            (
                "scripts/check",
                "#!/bin/sh\npython3 -Wignore:m quality_gate/test_shards.py\n",
                [(
                    "scripts/check", 2, "python3 -Wignore:m quality_gate/test_shards.py",
                    "quality_gate/test_shards.py",
                )],
            ),
            (
                "scripts/check",
                "#!/bin/sh\nsh -o errexit -- quality_gate/shell_trace.sh\n",
                [(
                    "scripts/check", 2, "sh -o errexit -- quality_gate/shell_trace.sh",
                    "quality_gate/shell_trace.sh",
                )],
            ),
            (
                "scripts/check",
                "#!/bin/sh\nquality_gate/shell_trace.sh\n",
                [("scripts/check", 2, "quality_gate/shell_trace.sh", "quality_gate/shell_trace.sh")],
            ),
        )
        for path, script, expected in cases:
            with self.subTest(script=script):
                self.assertEqual(launch_violations(path, script, tracked), expected)
        pkg_tracked = tracked | {"quality_gate/__main__.py"}
        self.assertEqual(
            launch_violations("scripts/check", "#!/bin/sh\npython3 -m quality_gate\n", pkg_tracked),
            [("scripts/check", 2, "python3 -m quality_gate", "quality_gate/__main__.py")],
        )
        workflow = workflow_runs(
            "steps:\n"
            "  - run: |-\n"
            "      python3 -I quality_gate/test_shards.py\n"
            "  - run: \"python3 -I quality_gate/test_shards.py\"\n"
            "  - name: next\n"
        )
        self.assertEqual(
            launch_violations(".github/workflows/other.yml", workflow, tracked),
            [
                (
                    ".github/workflows/other.yml", 1, "python3 -I quality_gate/test_shards.py",
                    "quality_gate/test_shards.py",
                ),
                (
                    ".github/workflows/other.yml", 2, "python3 -I quality_gate/test_shards.py",
                    "quality_gate/test_shards.py",
                ),
            ],
        )
