"""Tests for the duplicate-code ratchet, including the real jscpd binary."""
from __future__ import annotations

import importlib
import json
import sys
import tempfile
import tomllib
import unittest
from collections.abc import Mapping
from pathlib import Path
from unittest import mock
from typing import TypedDict

from support import report_strings, report_text, report_value
from support import report_object, report_rows
from support import (
    _CloneProcess,
    GATE,
    FixtureCase,
    baseline_text,
    output,
    sarif_report,
    with_clones,
)

from quality_gate.digest_fields import RecordValue

__all__ = ()

sys.path.insert(0, str(GATE))
clones = importlib.import_module("quality_gate.clones")
policy = importlib.import_module("quality_gate.policy")
runner = importlib.import_module("quality_gate.runner")

ELISP_SOURCE = """\
;;; sample.el --- file summary -*- lexical-binding: t; -*-
(defun qg-summarize-files (paths)
  "Return a summary of PATHS."
  (let ((count 0)
        (total 0))
    (dolist (path paths)
      (when (file-regular-p path)
        (setq count (1+ count))
        (setq total (+ total (file-attribute-size (file-attributes path))))))
    (format "%d files, %d bytes" count total)))
(provide 'sample)
;;; sample.el ends here
"""

IGNORE_START = "jscpd:ignore-" + "start"
IGNORE_END = "jscpd:ignore-" + "end"
EMPTY_SCAN = b"ERROR: jscpd analyzed no files (--fail-on-empty)"

DUPLICATE_FUNCTION = """\
def summarize_files(paths):
    count = 0
    total = 0
    for path in paths:
        if path is None:
            continue
        if not path.exists():
            continue
        content = path.read_text(encoding="utf-8")
        count = count + 1
        total = total + len(content)
    if count == 0:
        return "0 files, 0 bytes"
    return f"{count} files, {total} bytes"
"""


def wrapped_in_directives(body: str) -> str:
    return f"# {IGNORE_START}\n{body}# {IGNORE_END}\n"


def unique_assignments(prefix: str) -> str:
    return "".join(
        f"{prefix}_{index} = {index + 1}\n" for index in range(30)
    )


SHELL_SOURCE = """\
#!/bin/bash
set -euo pipefail
summarize_files() {
  local count=0
  local total=0
  for path in "$@"; do
    if [[ -f "$path" ]]; then
      count=$((count + 1))
      total=$((total + $(wc -c < "$path")))
    fi
  done
  printf '%s files, %s bytes\\n' "$count" "$total"
}
summarize_files "$@"
"""


class _FakeJscpd(TypedDict, total=False):
    exit_code: int
    report: bool
    error: str
    args_file: Path | None
    json_report: Mapping[str, object] | None
    eligibility_report: object
    signal_number: int | None
    eligibility_signal_number: int | None


SOURCE_COUNT_DEFICIT = {"statistics": {"formats": {}, "total": {"sources": 1}}}


class CloneGateTests(FixtureCase):
    def clone_env(
        self,
        clones: list[tuple[str, list[tuple[str, int, int]]]],
        entries: list[dict[str, object]] | None = None,
        *,
        fake: _FakeJscpd | None = None,
    ) -> dict[str, str]:
        self.add_file("b.py", "print('b')\n")
        self.write_config(with_clones())
        self.add_file("quality-gate-clones.toml", baseline_text(entries or []))
        fake = fake or {}
        return self.install_fake_jscpd(
            sarif_report(clones), args_file=fake.get("args_file"), json_report=fake.get("json_report"),
            eligibility_report=fake.get("eligibility_report"),
            process=_CloneProcess(
                exit_code=fake.get("exit_code", 0), report=fake.get("report", True),
                error=fake.get("error", ""), signal_number=fake.get("signal_number"),
                eligibility_signal_number=fake.get("eligibility_signal_number"),
            ),
        )

    def mirror_entries(
        self,
        *,
        bound: int = 3,
        expires: str | None = None,
        reason: str = "deliberate mirror",
    ) -> list[dict[str, object]]:
        entry: dict[str, object] = {
            "fingerprint": "fp1",
            "count": bound,
            "files": ["a.py", "b.py"],
            "reason": reason,
        }
        if expires is not None:
            entry["expires"] = expires
        return [entry]

    def clone_failure(
        self, env: dict[str, str], *needles: str, prune: bool = False
    ) -> str:
        command = ("check", "--prune", "clones") if prune else ("check",)
        result = self.run_qg(*command, env=env)
        text = output(result)
        self.assertEqual(result.returncode, 1, text)
        for needle in needles:
            self.assertIn(needle, text)
        return text

    def unsupported_clone(
        self, env: dict[str, str], *needles: str
    ) -> str:
        result, document = self.run_json(env=env)
        text = output(result)
        self.assertEqual(result.returncode, 1, text)
        check = self.check_by_id(document, "clones")
        self.assertEqual(check["outcome"], "unsupported")
        self.assertIsInstance(check["reason"], str)
        for needle in needles:
            self.assertIn(needle, text)
        return text

    def single_baseline(self, reason: str) -> dict[str, object]:
        entries = tomllib.loads(
            self.read_file("quality-gate-clones.toml")
        )["entry"]
        self.assertEqual(len(entries), 1)
        entry = report_rows(entries)[0]
        self.assertEqual(entry["subject"], "fp1")
        self.assertEqual(entry["bound"], 1)
        self.assertEqual(entry["reason"], reason)
        return entry

    def test_baselined_clone_passes(self) -> None:
        env = self.clone_env(
            [("fp1", [("a.py", 1, 8), ("b.py", 1, 8)])],
            [
                {
                    "fingerprint": "fp1",
                    "files": ["a.py", "b.py"],
                    "reason": "deliberate mirror",
                }
            ],
        )
        result = self.run_qg("check", env=env)
        self.assertEqual(result.returncode, 0, output(result))
        self.assertIn("clones: 1 clone within baseline", result.stdout)

    def test_new_clone_fails_with_files_and_ranges(self) -> None:
        env = self.clone_env(
            [("fp1", [("a.py", 1, 8), ("b.py", 2, 9)])]
        )
        self.clone_failure(env, "new clone fp1", "a.py:1-8", "b.py:2-9")

    def repeated_clone_env(
        self,
        entries: list[dict[str, object]],
        extra: tuple[str, list[tuple[str, int, int]]] | None = None,
    ) -> dict[str, str]:
        clones = [
            ("fp1", [("a.py", 1, 8), ("b.py", 1, 8)]),
            ("fp1", [("a.py", 1, 8), ("c.py", 1, 8)]),
        ]
        if extra is not None:
            clones.append(extra)
        env = self.clone_env(clones, entries)
        self.add_file("c.py", "print('c')\n")
        return env

    def test_count_exceeded_fails(self) -> None:
        env = self.repeated_clone_env(
            [{"fingerprint": "fp1", "reason": "one accepted copy"}]
        )
        self.clone_failure(
            env, "occurs 2 times", "b.py:1-8", "c.py:1-8"
        )

    def test_count_allows_repeated_fingerprint(self) -> None:
        env = self.repeated_clone_env(
            [{"fingerprint": "fp1", "count": 2, "reason": "two accepted copies"}]
        )
        result = self.run_qg("check", env=env)
        self.assertEqual(result.returncode, 0, output(result))

    def test_empty_baseline_reason_covers_clone_debt(self) -> None:
        env = self.clone_env(
            [("fp1", [("a.py", 1, 8), ("b.py", 1, 8)])],
            [{"fingerprint": "fp1", "reason": "   "}],
        )
        result = self.run_qg("check", env=env)
        self.assertEqual(result.returncode, 0, output(result))

    def test_resolved_entry_is_reported_but_passes(self) -> None:
        env = self.clone_env(
            [],
            [{"fingerprint": "fp-old", "files": ["a.py"], "reason": "gone"}],
        )
        result = self.run_qg("check", env=env)
        self.assertEqual(result.returncode, 0, output(result))
        self.assertIn("resolved fp-old", result.stdout)

    def test_resolved_entry_with_empty_reason_passes(self) -> None:
        env = self.clone_env(
            [],
            [{"fingerprint": "fp-old", "files": ["a.py"], "reason": "   "}],
        )
        result = self.run_qg("check", env=env)
        self.assertEqual(result.returncode, 0, output(result))
        self.assertIn("resolved fp-old", result.stdout)

    def test_entry_outside_the_selected_files_is_unmeasured_and_kept(self) -> None:
        env = self.clone_env(
            [],
            [
                {
                    "fingerprint": "fp-other",
                    "files": ["README.md"],
                    "reason": "another class is not in this scan",
                }
            ],
        )
        result, document = self.run_json(env=env)
        self.assertEqual(result.returncode, 0, output(result))
        check = self.check_by_id(document, "clones")
        self.assertTrue(check["satisfied"])
        self.assertEqual(check["resolved_baseline_entries"], [])
        self.assertEqual(
            check["unmeasured_baseline_entries"], ["fp-other"]
        )
        self.assertIn("unmeasured fp-other", result.stderr)
        result = self.run_qg("check", "--prune", "clones", env=env)
        self.assertEqual(result.returncode, 0, output(result))
        loaded = tomllib.loads(self.read_file("quality-gate-clones.toml"))
        self.assertEqual(loaded["entry"][0]["subject"], "fp-other")

    def test_entry_whose_file_was_deleted_blocks_until_pruned(self) -> None:
        env = self.clone_env([], [
            {
                "fingerprint": "fp-old",
                "files": ["a.py", "deleted.py"],
                "reason": "the file was deleted",
            }
        ])
        result, document = self.run_json(env=env)
        self.assertEqual(result.returncode, 1, output(result))
        self.assertIn("stale baseline entry fp-old", result.stderr)
        self.assertIn("python3 -I qg.py check --prune clones", result.stderr)
        self.assertFalse(self.check_by_id(document, "clones")["satisfied"])
        result, document = self.run_json("--prune", "clones", env=env)
        self.assertEqual(result.returncode, 0, output(result))
        check = self.check_by_id(document, "clones")
        self.assertEqual(check["resolved_baseline_entries"], ["fp-old"])
        self.assertEqual(check["unmeasured_baseline_entries"], [])
        self.assertIn("resolved fp-old", result.stderr)
        self.assertNotIn("entry", tomllib.loads(self.read_file("quality-gate-clones.toml")))

    def test_entry_with_every_selected_file_resolves(self) -> None:
        env = self.clone_env([], [
            {
                "fingerprint": "fp-gone",
                "files": ["a.py", "b.py"],
                "reason": "the clone is gone",
            }
        ])
        result, document = self.run_json(env=env)
        self.assertEqual(result.returncode, 0, output(result))
        check = self.check_by_id(document, "clones")
        self.assertEqual(check["resolved_baseline_entries"], ["fp-gone"])

    def test_absent_baseline_with_no_clones_passes(self) -> None:
        env = self.clone_env([])
        result = self.run_qg("check", env=env)
        self.assertEqual(result.returncode, 0, output(result))
        self.assertIn("clones: 0 clones", result.stdout)

    def test_ignore_directives_fail_before_clone_evidence(self) -> None:
        self.write_config(with_clones())
        self.add_file(
            "quality-gate-clones.toml",
            baseline_text([], check="clones"),
        )
        (self.repo / "a.py").unlink()
        self.add_file(
            "first.py",
            "UNIQUE_FIRST = 1\n\n\n"
            + wrapped_in_directives(DUPLICATE_FUNCTION)
            + unique_assignments("FIRST"),
        )
        self.add_file(
            "second.py",
            "UNIQUE_SECOND = 2\n\n\n"
            + wrapped_in_directives(DUPLICATE_FUNCTION)
            + unique_assignments("SECOND"),
        )
        self.commit_all()
        result, document = self.run_json(env=self.default_tool_env())
        text = output(result)
        self.assertEqual(result.returncode, 1, text)
        self.assertIn("first.py:4", text)
        self.assertIn(IGNORE_START, text)
        self.assertIn("found 4 ignore directives", text)
        self.assertIn("baseline entry with a reason", text)
        check = self.check_by_id(document, "clones")
        self.assertEqual(check["outcome"], "error")
        self.assertIn("first.py:4", report_text(check, "reason"))

    def test_one_ignore_directive_fails_without_clones(self) -> None:
        env = self.clone_env([])
        self.add_file("a.py", "VALUE = 1\n# " + IGNORE_END + "\n")
        self.clone_failure(
            env,
            "a.py:2",
            IGNORE_END,
            "found 1 ignore directive",
            "baseline entry with a reason",
        )

    def test_clean_pair_of_real_sources_passes(self) -> None:
        self.write_config(with_clones())
        self.add_file(
            "quality-gate-clones.toml",
            baseline_text([], check="clones"),
        )
        (self.repo / "a.py").unlink()
        self.add_file("first.py", DUPLICATE_FUNCTION)
        self.add_file("empty.py", "")
        self.add_file("short.py", "value = 1\n")
        self.add_file(
            "second.py",
            "def count_bytes(entries):\n"
            "    counts = {}\n"
            "    for entry in entries:\n"
            "        if entry is None:\n"
            "            continue\n"
            "        name = entry.get(\"name\")\n"
            "        if name not in counts:\n"
            "            counts[name] = 0\n"
            "        counts[name] = counts[name] + len(entry.get(\"data\", \"\"))\n"
            "    if not counts:\n"
            "        return 0\n"
            "    return max(counts.values())\n",
        )
        result = self.run_qg("check", env=self.default_tool_env())
        text = output(result)
        self.assertEqual(result.returncode, 0, text)
        self.assertIn("clones: 0 clones", result.stdout)

    def test_real_scan_can_prove_all_inputs_are_below_the_minimum(self) -> None:
        self.write_config(with_clones())
        self.add_file("quality-gate-clones.toml", baseline_text([], check="clones"))
        self.add_file("a.py", "")
        self.add_file("short.py", "value = 1\n")
        self.add_file("dense.py", unique_assignments("dense").strip().replace("\n", "; "))
        result = self.run_qg("check", env=self.default_tool_env())
        self.assertEqual(result.returncode, 0, output(result))
        self.assertIn("clones: 0 clones", result.stdout)

    def test_absent_baseline_with_clone_fails(self) -> None:
        env = self.clone_env(
            [("fp1", [("a.py", 1, 8), ("b.py", 1, 8)])]
        )
        self.clone_failure(env, "new clone fp1")

    def test_jscpd_signal_is_a_raw_fail(self) -> None:
        env = self.clone_env([], fake={"signal_number": 15})
        self.assert_jscpd_signal_failure(env)

    def test_jscpd_eligibility_signal_is_a_raw_fail(self) -> None:
        env = self.clone_env([], fake={"json_report": SOURCE_COUNT_DEFICIT, "eligibility_signal_number": 15})
        check = self.assert_jscpd_signal_failure(env)
        self.assertIn("--complexity", report_strings(check, "diagnostics", "argv"))

    def assert_jscpd_signal_failure(self, env: dict[str, str]) -> dict[str, object]:
        result, document = self.run_json(env=env)
        self.assertEqual(result.returncode, 1, output(result))
        check = self.check_by_id(document, "clones")
        self.assertEqual(check["outcome"], "fail")
        self.assertEqual(check["execution"], "signal")
        self.assertEqual(report_value(check, "diagnostics", "signal"), 15)
        self.assertIn("terminated by signal", report_text(check, "reason"))
        return check

    def test_unsupported_clone_carries_the_structured_reason(self) -> None:
        env = self.clone_env([], fake={})
        sarif_path = self.base / "sarif.json"
        sarif_path.write_text('{"version": "2.1.0"}', encoding="utf-8")
        result, document = self.run_json(env=env)
        self.assertEqual(result.returncode, 1, output(result))
        check = self.check_by_id(document, "clones")
        self.assertEqual(check["outcome"], "unsupported")
        self.assertIn("no completed jscpd run", report_text(check, "reason"))

    def test_jscpd_nonzero_exit_fails(self) -> None:
        env = self.clone_env(
            [],
            fake={"exit_code": 3, "error": "boom from jscpd"},
        )
        self.clone_failure(env, "jscpd failed (exit 3)", "boom from jscpd")

    def test_jscpd_without_report_fails(self) -> None:
        env = self.clone_env([], fake={"report": False})
        self.clone_failure(env, "wrote no report")

    def test_jscpd_empty_analysis_fails(self) -> None:
        env = self.clone_env(
            [],
            fake={
                "exit_code": 1,
                "error": "ERROR: jscpd analyzed no files (--fail-on-empty)",
            },
        )
        self.clone_failure(env, "jscpd failed", "analyzed no files")

    def test_jscpd_is_invoked_with_the_gate_options_and_files(self) -> None:
        args_file = self.base / "jscpd-args.txt"
        self.add_file("a.sh", SHELL_SOURCE)
        self.write_config(
            with_clones(min_tokens=77)
            .replace('pattern = "*.py"', 'pattern = "a.*"')
            .replace(
                "[code]",
                "[hygiene]\nmax_bytes = 12345\n\n[code]",
            )
        )
        self.add_file(
            "quality-gate-clones.toml",
            baseline_text([], check="clones"),
        )
        env = self.install_fake_jscpd(
            sarif_report([]), args_file=args_file
        )
        result = self.run_qg("check", env=env)
        self.assertEqual(result.returncode, 0, output(result))
        arguments = args_file.read_text(encoding="utf-8").split("\n")
        self.assertIn("--fail-on-empty", arguments)
        self.assertIn("--reporters", arguments)
        self.assertIn("json,sarif", arguments)
        self.assertIn("--no-gitignore", arguments)
        self.assertIn("--config", arguments)
        index = arguments.index("--min-tokens")
        self.assertEqual(arguments[index + 1], "77")
        index = arguments.index("--min-lines")
        self.assertEqual(arguments[index + 1], "5")
        index = arguments.index("--max-size")
        self.assertEqual(arguments[index + 1], "12345")
        index = arguments.index("--ignore")
        self.assertTrue(arguments[index + 1])
        index = arguments.index("--format")
        self.assertEqual(arguments[index + 1], "bash,python")
        separator = arguments.index("--")
        self.assertEqual(arguments[separator + 1:], ["a.py", "a.sh"])

    def test_jscpd_refuses_a_selected_file_without_an_inventory_language(self) -> None:
        args_file = self.base / "jscpd-args.txt"
        self.add_file("a.xml", "<root />\n")
        self.write_config(with_clones().replace("*.py", "a.*"))
        self.add_file("quality-gate-clones.toml", baseline_text([]))
        env = self.install_fake_jscpd(args_file=args_file)
        self.clone_failure(env, "a.xml", "inventory language", "None")
        self.assertFalse(args_file.exists())

    def test_unmapped_inventory_language_refuses_the_input(self) -> None:
        self.add_file("a.xml", "<root />\n")
        with mock.patch.object(clones, "_jscpd_binary") as binary:
            result = clones._measure_clones(self.repo, {"a.xml": "xml"}, min_tokens=50)
        binary.assert_not_called()
        self.assertIn("a.xml", result.error)
        self.assertIn("inventory language 'xml'", result.error)

    def test_jscpd_source_count_mismatch_is_unsupported(self) -> None:
        env = self.clone_env([], fake={"json_report": SOURCE_COUNT_DEFICIT})
        self.unsupported_clone(env, "not analysed", "b.py")

    def test_jscpd_deficit_of_eligible_files_is_unsupported(self) -> None:
        paths = ("a.py", "b.py")
        eligibility = {"summary": {"totalFiles": len(paths), "files": [
            {"path": str((self.repo / path).resolve()), "tokens": 100, "format": "python"}
            for path in paths
        ]}}
        env = self.clone_env(
            [], fake={"json_report": SOURCE_COUNT_DEFICIT, "eligibility_report": eligibility},
        )
        for path in paths:
            self.add_file(path, "print(1)\n" * 5)
        text = self.unsupported_clone(env, "analysed 1 of 2 selected files", "not analysed: a.py, b.py")
        self.assertNotIn("eligibility scan failed", text)

    def test_jscpd_eligibility_report_requires_objects(self) -> None:
        cases: tuple[tuple[object, str], ...] = (
            ([], "expected a JSON object"),
            ({"summary": []}, "summary is not an object"),
        )
        for report, reason in cases:
            with self.subTest(report=report):
                env = self.clone_env(
                    [], fake={"json_report": SOURCE_COUNT_DEFICIT, "eligibility_report": report},
                )
                self.unsupported_clone(env, "eligibility scan failed", "jscpd-complexity.json", reason)

    def test_malformed_jscpd_json_is_unsupported(self) -> None:
        cases = [
            ({"statistics": "x"}, "statistics is not an object"),
            (
                {"statistics": {"total": "x"}},
                "statistics.total is not an object",
            ),
            (
                {"statistics": {"total": {"sources": "2"}}},
                "statistics.total.sources is not an integer",
            ),
            (
                {"statistics": {"formats": "x", "total": {"sources": 1}}},
                "not analysed",
            ),
            (
                {
                    "statistics": {
                        "formats": {"python": "x"},
                        "total": {"sources": 1},
                    }
                },
                "not analysed",
            ),
            (
                {
                    "statistics": {
                        "formats": {"python": {"sources": True}},
                        "total": {"sources": 1},
                    }
                },
                "not analysed",
            ),
            (
                {
                    "statistics": {
                        "formats": {"python": {"sources": "2"}},
                        "total": {"sources": 1},
                    }
                },
                "not analysed",
            ),
            (
                {
                    "statistics": {
                        "formats": {"python": {"sources": 2}},
                        "total": {"sources": 1},
                    }
                },
                "not analysed: a.py, b.py",
            ),
        ]
        for report, needle in cases:
            with self.subTest(report=report):
                fake: _FakeJscpd = {"json_report": report_object(report)}
                env = self.clone_env([], fake=fake)
                self.unsupported_clone(env, needle)

    def test_invalid_sarif_is_unsupported(self) -> None:
        env = self.clone_env([], fake={})
        sarif_path = self.base / "sarif.json"
        sarif_path.write_text('{"version": "2.1.0"}', encoding="utf-8")
        self.unsupported_clone(env, "no completed jscpd run")

    def test_sarif_without_fingerprint_is_unsupported(self) -> None:
        env = self.clone_env([], fake={})
        sarif_path = self.base / "sarif.json"
        sarif_path.write_text(
            '{"version": "2.1.0", "runs": ['
            '{"tool": {"driver": {"name": "jscpd"}}, "results": [{}]}]}',
            encoding="utf-8",
        )
        self.unsupported_clone(
            env, "no completed jscpd run", "jscpdCloneHash/v1"
        )

    def test_sarif_needs_exactly_one_jscpd_run_with_results(self) -> None:
        cases = [
            '{"version": "2.1.0", "runs": []}',
            '{"version": "2.1.0", "runs": [{}]}',
            '{"version": "2.1.0", "runs": ['
            '{"tool": {"driver": {"name": "other"}}, "results": []}]}',
            '{"version": "2.1.0", "runs": ['
            '{"tool": {"driver": {"name": "jscpd"}}}]}',
            '{"version": "2.1.0", "runs": ['
            '{"tool": {"driver": {"name": "jscpd"}}, "results": []},'
            '{"tool": {"driver": {"name": "jscpd"}}, "results": []}]}',
        ]
        for report in cases:
            with self.subTest(report=report):
                env = self.clone_env([], fake={})
                sarif_path = self.base / "sarif.json"
                sarif_path.write_text(report, encoding="utf-8")
                self.clone_failure(env, "no completed jscpd run")

    def test_prune_removes_resolved_entries_and_lowers_count(self) -> None:
        env = self.clone_env(
            [("fp1", [("a.py", 1, 8), ("b.py", 1, 8)])],
            self.mirror_entries()
            + [{"fingerprint": "fp-old", "files": ["old.py"], "reason": "gone"}],
        )
        result = self.run_qg("check", "--prune", "clones", env=env)
        self.assertEqual(result.returncode, 0, output(result))
        entry = self.single_baseline("deliberate mirror")
        self.assertEqual(entry["files"], ["a.py", "b.py"])

    def test_prune_to_an_empty_baseline_keeps_the_file(self) -> None:
        env = self.clone_env(
            [],
            [{"fingerprint": "fp-old", "reason": "gone"}],
        )
        result = self.run_qg("check", "--prune", "clones", env=env)
        self.assertEqual(result.returncode, 0, output(result))
        self.assertIn("baseline is now empty", result.stdout)
        loaded = tomllib.loads(self.read_file("quality-gate-clones.toml"))
        self.assertEqual(loaded["check"], "clones")
        self.assertEqual(loaded["metric_version"], "jscpd-clone-occurrences/1")
        self.assertNotIn("entry", loaded)
        result = self.run_qg("check", env=env)
        self.assertEqual(result.returncode, 0, output(result))

    def test_prune_with_an_absent_baseline_key_creates_nothing(self) -> None:
        self.write_config(
            with_clones().replace(
                'baseline = "quality-gate-clones.toml"\n', ""
            )
        )
        env = self.install_fake_jscpd(sarif_report([]))
        result = self.run_qg("check", "--prune", "clones", env=env)
        self.assertEqual(result.returncode, 2, output(result))
        self.assertIn("no baseline to prune", result.stderr)
        self.assertFalse((self.repo / "quality-gate-clones.toml").exists())
        self.assertNotIn("baseline is now empty", result.stdout)

    def test_prune_never_adds_or_raises_an_entry(self) -> None:
        env = self.repeated_clone_env(
            [{"fingerprint": "fp1", "reason": "one accepted copy"}],
            extra=("fp-new", [("d.py", 1, 8), ("e.py", 1, 8)]),
        )
        self.add_file("d.py", "print('d')\n")
        self.add_file("e.py", "print('e')\n")
        text = self.clone_failure(env, "new clone fp-new", prune=True)
        unchanged = tomllib.loads(
            self.read_file("quality-gate-clones.toml")
        )["entry"]
        self.assertEqual(unchanged[0]["subject"], "fp1")
        self.assertEqual(unchanged[0]["bound"], 1)
        self.assertNotIn("fp-new", self.read_file("quality-gate-clones.toml"))
        self.assertIn("occurs 2 times", text)
        self.assertIn("prune refused", text)

    def test_prune_rewrites_a_baseline_with_an_empty_reason(self) -> None:
        env = self.clone_env(
            [("fp1", [("a.py", 1, 8), ("b.py", 1, 8)])],
            [
                {"fingerprint": "fp1", "reason": ""},
                {"fingerprint": "fp-old", "reason": "gone"},
            ],
        )
        result = self.run_qg("check", "--prune", "clones", env=env)
        self.assertEqual(result.returncode, 0, output(result))
        pruned = tomllib.loads(self.read_file("quality-gate-clones.toml"))
        self.assertEqual(pruned["entry"], [{"subject": "fp1", "bound": 1}])

    def test_missing_tool_names_tools_fetch(self) -> None:
        self.write_config(with_clones())
        self.add_file(
            "quality-gate-clones.toml",
            baseline_text([], check="clones"),
        )
        self.use_tool_cache(self.base / "empty-tools")
        env: dict[str, str] = {}
        self.clone_failure(env, "tools fetch")

    def test_no_files_in_clone_classes_fails(self) -> None:
        self.write_config(with_clones(classes='["empty"]'))
        self.add_file(
            "quality-gate-clones.toml",
            baseline_text([], check="clones"),
        )
        self.clone_failure({}, "no files selected")

    def test_expired_entry_no_longer_covers(self) -> None:
        env = self.clone_env(
            [("fp1", [("a.py", 1, 8), ("b.py", 1, 8)])],
            [
                {
                    "fingerprint": "fp1",
                    "expires": "2000-01-01",
                    "reason": "expired exception",
                }
            ],
        )
        self.clone_failure(env, "expired baseline entry", "2000-01-01")

    def test_check_prune_lowers_a_passing_baseline(self) -> None:
        env = self.clone_env(
            [("fp1", [("a.py", 1, 8), ("b.py", 1, 8)])],
            self.mirror_entries(bound=3, reason="lower me"),
        )
        result = self.run_qg("check", "--prune", "clones", env=env)
        self.assertEqual(result.returncode, 0, output(result))
        entry = self.single_baseline("lower me")
        self.assertEqual(entry["files"], ["a.py", "b.py"])

    def test_check_prune_reports_refusal_in_json(self) -> None:
        env = self.repeated_clone_env(
            [{"fingerprint": "fp1", "bound": 1, "reason": "only one"}]
        )
        result, document = self.run_json("--prune", "clones", env=env)
        self.assertEqual(result.returncode, 1, output(result))
        self.assertEqual(document["decision"], "rejected")
        self.assertEqual(report_value(document, "prune", "requested"), ["clones"])
        self.assertFalse(report_value(document, "prune", "performed"))
        self.assertIn("did not pass", report_text(document, "prune", "reason"))
        check = self.check_by_id(document, "clones")
        self.assertFalse(check["satisfied"])

    def test_prune_round_trips_expiry_files_and_headers(self) -> None:
        env = self.clone_env(
            [("fp1", [("a.py", 1, 8), ("b.py", 1, 8)])],
            self.mirror_entries(expires="2999-01-01"),
        )
        result, document = self.run_json("--prune", "clones", env=env)
        self.assertEqual(result.returncode, 0, output(result))
        self.assertEqual(
            document["prune"],
            {"requested": ["clones"], "performed": True, "reason": None},
        )
        loaded = tomllib.loads(self.read_file("quality-gate-clones.toml"))
        self.assertEqual(loaded["check"], "clones")
        self.assertEqual(
            loaded["metric_version"], "jscpd-clone-occurrences/1"
        )
        entry = loaded["entry"][0]
        self.assertEqual(entry["subject"], "fp1")
        self.assertEqual(entry["bound"], 1)
        self.assertEqual(entry["files"], ["a.py", "b.py"])
        self.assertEqual(str(entry["expires"]), "2999-01-01")
        self.assertEqual(entry["reason"], "deliberate mirror")

    def test_check_prune_refuses_while_the_check_fails(self) -> None:
        env = self.clone_env(
            [
                ("fp1", [("a.py", 1, 8), ("b.py", 1, 8)]),
                ("fp1", [("a.py", 1, 8), ("c.py", 1, 8)]),
            ],
            [{"fingerprint": "fp1", "bound": 1, "reason": "only one"}],
        )
        self.add_file("c.py", "print('c')\n")
        before = self.read_file("quality-gate-clones.toml")
        result = self.run_qg("check", "--prune", "clones", env=env)
        text = output(result)
        self.assertEqual(result.returncode, 1, text)
        self.assertIn("prune refused", text)
        self.assertEqual(self.read_file("quality-gate-clones.toml"), before)

    def test_check_prune_unknown_id_exits_2(self) -> None:
        result = self.run_qg("check", "--prune", "mystery")
        text = output(result)
        self.assertEqual(result.returncode, 2, text)
        self.assertIn("unknown check 'mystery'", text)

    def test_invalid_baseline_toml_fails(self) -> None:
        env = self.clone_env([])
        self.add_file("quality-gate-clones.toml", "[clone\n")
        self.clone_failure(env, "invalid baseline")

    def test_invalid_baseline_bound_fails(self) -> None:
        env = self.clone_env([])
        self.add_file(
            "quality-gate-clones.toml",
            'check = "clones"\nmetric_version = '
            '"jscpd-clone-occurrences/1"\n'
            '[[entry]]\nsubject = "fp1"\nbound = "high"\n'
            'reason = "never valid"\n',
        )
        self.clone_failure(env, "bound", "finite number")

    def test_non_finite_baseline_bound_fails(self) -> None:
        for value in ("inf", "-inf", "nan"):
            with self.subTest(value=value):
                env = self.clone_env([])
                self.add_file(
                    "quality-gate-clones.toml",
                    f'check = "clones"\nmetric_version = '
                    '"jscpd-clone-occurrences/1"\n'
                    f'[[entry]]\nsubject = "fp1"\nbound = {value}\n'
                    'reason = "never valid"\n',
                )
                result, document = self.run_json(env=env)
                self.assertEqual(result.returncode, 1, output(result))
                self.assertNotIn("Infinity", result.stdout)
                self.assertNotIn("NaN", result.stdout)
                self.assertEqual(document["decision"], "rejected")
                check = self.check_by_id(document, "clones")
                self.assertEqual(check["outcome"], "error")
                self.assertIn("finite number", result.stderr)

    def test_zero_count_rejects_an_occurrence(self) -> None:
        env = self.clone_env(
            [("fp1", [("a.py", 1, 8), ("b.py", 1, 8)])],
            [{"fingerprint": "fp1", "count": 0, "reason": "nothing accepted"}],
        )
        self.clone_failure(
            env, "occurs 1 time", "baseline bound 0"
        )

    def test_real_jscpd_reports_elisp_and_bash_clone_pairs(self) -> None:
        self.write_config(
            """\
schema = 2

[code]
patterns = ["*.el", "*.sh"]
shebangs = ["sh", "bash"]

[levels]
required_tiers = [1]

[classes.lisp]
code = true
description = "Emacs Lisp"
checks = ["clones", "tests"]

[classes.shell]
code = true
description = "Bash"
checks = ["clones", "tests"]

[classes.config]
code = false
description = "Configuration"

[[rule]]
pattern = "*.el"
class = "lisp"
reason = "Emacs Lisp source"

[[rule]]
pattern = "*.sh"
class = "shell"
reason = "Bash source"

[[rule]]
pattern = "*.toml"
class = "config"
reason = "Configuration"

[[rule]]
pattern = ".gitignore"
class = "config"
reason = "Ignore rules"

[checks.clones]
adapter = "clones"
tier = 1
enforcement = "enforced"
min_tokens = 50
reasons.min_tokens = "exercise the standard minimum clone size"
baseline = "quality-gate-clones.toml"

[checks.tests]
adapter = "command"
tier = 1
enforcement = "enforced"
run = ["python3", "-c", "print('Ran 1 test in 0.001s')"]
tests_pattern = "^Ran (\\\\d+) tests? in"
"""
        )
        self.add_file(
            "quality-gate-clones.toml",
            baseline_text([], check="clones"),
        )
        (self.repo / "a.py").unlink()
        (self.repo / "README.md").unlink()
        self.add_file("a.el", ELISP_SOURCE)
        self.add_file("b.el", ELISP_SOURCE)
        self.add_file("a.sh", SHELL_SOURCE)
        self.add_file("b.sh", SHELL_SOURCE)

        result = self.run_qg("check", env=self.default_tool_env())
        text = output(result)
        if "not installed" in text and "tools fetch" in text:
            self.fail(
                "real jscpd is not installed; run python3 -I qg.py tools fetch: "
                + text
            )
        self.assertEqual(result.returncode, 1, text)
        for name in ("a.el", "b.el", "a.sh", "b.sh"):
            self.assertIn(name, text)
        self.assertIn("new clone", text)
        new_clone_lines = [
            line for line in text.splitlines() if "new clone" in line
        ]
        self.assertTrue(
            any(
                "a.el" in line and "b.el" in line
                for line in new_clone_lines
            ),
            text,
        )
        self.assertTrue(
            any(
                "a.sh" in line and "b.sh" in line
                for line in new_clone_lines
            ),
            text,
        )


class CloneOutcomeTests(unittest.TestCase):
    def measurement(
        self, *, execution: str, unsupported: bool
    ) -> object:
        return clones._CloneMeasurement(
            [], clones.Diagnostics(), execution, "detail", unsupported=unsupported
        )

    def test_budget_and_signal_are_raw_failures(self) -> None:
        for execution in ("budget", "signal"):
            with self.subTest(execution=execution):
                self.assertEqual(
                    clones._clone_outcome(
                        self.measurement(
                            execution=execution, unsupported=True
                        )
                    ),
                    "fail",
                )
        self.assertEqual(
            clones._clone_outcome(
                self.measurement(execution="error", unsupported=True)
            ),
            "unsupported",
        )
        self.assertEqual(
            clones._clone_outcome(
                self.measurement(execution="error", unsupported=False)
            ),
            "error",
        )

    def test_empty_jscpd_run_requires_both_reports_and_the_expected_exit(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            sarif = Path(temporary) / "report.sarif"
            statistics = Path(temporary) / "report.json"
            exit_result = runner.RunResult((), "completed", 1, stderr=EMPTY_SCAN)
            self.assertFalse(clones._empty_jscpd_run(exit_result, sarif, statistics))
            sarif.touch()
            self.assertFalse(clones._empty_jscpd_run(exit_result, sarif, statistics))
            statistics.touch()
            self.assertTrue(clones._empty_jscpd_run(exit_result, sarif, statistics))
            cases = [
                ("budget", 1, EMPTY_SCAN),
                ("error", 1, EMPTY_SCAN),
                ("completed", 0, EMPTY_SCAN),
                ("completed", 1, b"other scanner failure"),
                ("completed", 1, EMPTY_SCAN + b"\na reporter failed"),
            ]
            for execution, code, stderr in cases:
                with self.subTest(execution=execution, code=code, stderr=stderr):
                    result = runner.RunResult((), execution, code, stderr=stderr)
                    self.assertFalse(clones._empty_jscpd_run(result, sarif, statistics))

    def test_empty_jscpd_exit_with_nonzero_source_count_is_unsupported(self) -> None:
        def contradictory_run(command: list[str], **_options: object) -> object:
            directory = Path(command[command.index("--output") + 1])
            (directory / "jscpd-report.sarif").write_text(
                json.dumps(sarif_report([])), encoding="utf-8",
            )
            (directory / "jscpd-report.json").write_text(
                json.dumps({"statistics": {"total": {"sources": 1}}}), encoding="utf-8",
            )
            return runner.RunResult(tuple(command), "completed", 1, stderr=EMPTY_SCAN)

        with tempfile.TemporaryDirectory() as temporary:
            with mock.patch.object(clones, "run", side_effect=contradictory_run) as run:
                with self.assertRaisesRegex(clones._CloneEvidenceError, r"jscpd failed \(exit 1\)") as error:
                    clones._run_jscpd(Path(temporary), Path("jscpd"), {"a.py": "python"}, 50, 1024)
            run.assert_called_once()
        self.assertEqual(error.exception.diagnostics.exit_code, 1)


class EligibilityInventoryTests(unittest.TestCase):
    report = Path("jscpd-complexity.json")

    def test_eligibility_row_requires_a_path_and_nonnegative_integer_tokens(self) -> None:
        row = {"path": "/repo/a.py", "format": "python", "tokens": 0}
        expected = {"/repo/a.py": "python"}
        self.assertEqual(clones._eligibility_tokens([row], expected, self.report), {"/repo/a.py": 0})
        with self.assertRaisesRegex(policy.UnsupportedError, "row is not an object"):
            clones._eligibility_tokens([[]], expected, self.report)
        for changes in ({"path": 1}, {"tokens": False}, {"tokens": "2"}, {"tokens": -1}):
            with self.subTest(changes=changes):
                with self.assertRaisesRegex(policy.UnsupportedError, "invalid source eligibility row"):
                    clones._eligibility_tokens([row | changes], expected, self.report)

    def test_eligibility_tokens_require_unique_selected_paths_with_matching_formats(self) -> None:
        expected = {"/repo/a.py": "python", "/repo/b.sh": "bash"}
        python = {"path": "/repo/a.py", "format": "python", "tokens": 1}
        bash = {"path": "/repo/b.sh", "format": "bash", "tokens": 8}
        self.assertEqual(
            clones._eligibility_tokens([bash, python], expected, self.report),
            {"/repo/b.sh": 8, "/repo/a.py": 1},
        )
        cases = [
            (python, "invalid source eligibility row"),
            (bash | {"path": "/other/b.sh"}, "unexpected source.* /other/b.sh"),
            (bash | {"format": "python"}, "unexpected source.* /repo/b.sh"),
        ]
        for row, message in cases:
            with self.subTest(row=row):
                with self.assertRaisesRegex(policy.UnsupportedError, message):
                    clones._eligibility_tokens([python, row], expected, self.report)

    def test_eligibility_summary_requires_both_reported_and_inventoried_totals(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            report = root / self.report
            row = {"path": str((root / "a.py").resolve()), "format": "python", "tokens": 0}
            cases = [
                (False, [row], "missing source eligibility inventory"),
                (1, None, "missing source eligibility inventory"),
                (1, [], "did not account for every selected input"),
                (0, [row], "did not account for every selected input"),
            ]
            for total, files, message in cases:
                with self.subTest(total=total, files=files):
                    report.write_text(
                        json.dumps({"summary": {"totalFiles": total, "files": files}}), encoding="utf-8",
                    )
                    with self.assertRaisesRegex(policy.UnsupportedError, message):
                        clones._input_summary(report, root, {"a.py": "python"})


class SarifLocationTests(unittest.TestCase):
    root = Path("/repo")
    report = Path("report.sarif")

    def test_duplicate_results_are_invalid_json(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            report = Path(temporary) / "report.sarif"
            report.write_text('{"runs":[{"tool":{"driver":{"name":"jscpd"}},'
                              '"results":[{}],"results":[]}]}', encoding="utf-8")
            with self.assertRaises(policy.UnsupportedError) as raised:
                clones._parse_sarif(report, self.root)
        message = str(raised.exception)
        self.assertIn("no completed jscpd run", message)
        self.assertIn("invalid JSON", message)
        self.assertIn("duplicate name 'results'", message)
        self.assertIn(str(report), message)

    def location(self, **physical: RecordValue) -> dict[str, RecordValue]:
        return {"physicalLocation": physical}

    def test_single_line_and_range(self) -> None:
        single = self.location(
            artifactLocation={"uri": "./a.py"},
            region={"startLine": 3},
        )
        same = self.location(
            artifactLocation={"uri": "a.py"},
            region={"startLine": 3, "endLine": 3},
        )
        span = self.location(
            artifactLocation={"uri": "a.py"},
            region={"startLine": 3, "endLine": 4},
        )
        for location, expected in ((single, "a.py:3"), (same, "a.py:3"), (span, "a.py:3-4")):
            with self.subTest(location=location):
                (resolved,), _ = clones._sarif_locations(
                    [location], self.root, "runs[0].results[0]", self.report, {},
                )
                self.assertEqual(str(resolved), expected)

        (resolved,), complete = clones._sarif_locations(
            [span, span], self.root, "runs[0].results[0]", self.report, {},
        )
        self.assertEqual(str(resolved), "a.py:3-4")
        self.assertFalse(complete)

    def test_file_uri_and_absolute_path_under_the_root_are_relative(self) -> None:
        self.assertEqual(clones._sarif_path("file:///repo/a.py", self.root), "a.py")
        self.assertEqual(clones._sarif_path("/repo/a.py", self.root), "a.py")

    def test_file_uri_and_absolute_path_outside_the_root_stay_absolute(self) -> None:
        self.assertEqual(
            clones._sarif_path("file:///elsewhere/a.py", self.root),
            "/elsewhere/a.py",
        )
        self.assertEqual(
            clones._sarif_path("/elsewhere/a.py", self.root),
            "/elsewhere/a.py",
        )

    def test_malformed_location_is_unsupported(self) -> None:
        cases: list[tuple[RecordValue, str]] = [
            (None, "has a non-object location"),
            ({}, "missing location data"),
            ({"physicalLocation": "x"}, "missing location data"),
            (
                {"physicalLocation": {"artifactLocation": "x"}},
                "missing location data",
            ),
            (
                {"physicalLocation": {"artifactLocation": {"uri": 1}}},
                "location uri is not a string",
            ),
            (
                {
                    "physicalLocation": {
                        "artifactLocation": {"uri": "a.py"},
                        "region": "x",
                    }
                },
                "region is not an object",
            ),
            (
                self.location(
                    artifactLocation={"uri": "a.py"},
                    region={"startLine": "3"},
                ),
                "startLine is not an integer",
            ),
            (
                self.location(
                    artifactLocation={"uri": "a.py"},
                    region={"startLine": True},
                ),
                "startLine is not an integer",
            ),
            (
                self.location(
                    artifactLocation={"uri": "a.py"},
                    region={"startLine": 3, "endLine": "4"},
                ),
                "endLine is not an integer",
            ),
        ]
        for location, needle in cases:
            with self.subTest(location=location):
                with self.assertRaises(policy.UnsupportedError) as raised:
                    clones._sarif_locations(
                        [location],
                        self.root,
                        "runs[0].results[0]",
                        self.report,
                        {},
                    )
                self.assertIn(needle, str(raised.exception))

        with self.assertRaisesRegex(policy.UnsupportedError, "has no locations"):
            clones._sarif_locations(
                [], self.root, "runs[0].results[0]", self.report, {},
            )


if __name__ == "__main__":
    unittest.main()
