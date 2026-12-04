"""Tests for the source-character lint adapter and its ratcheted findings."""
from __future__ import annotations

import json
import subprocess


from support import report_text, report_value
from support import report_rows
from support import (
    BASE_CONFIG,
    FixtureCase,
    _add_check_to_class,
    assert_base_measurement,
    baseline_text,
    output,
)

from quality_gate.policy import GateError
from quality_gate.ratchet import Finding
from quality_gate.source_chars import _measure_source_chars

__all__ = ()


BASELINE = "quality-gate-source-chars.toml"
METRIC_VERSION = "source-chars/1"
ALLOW = '["tab", "lf", "crlf", "form-feed-at-line-start"]'
DENY = '["nul", "bare-cr", "esc", "del", "c1", "bidi"]'


def source_chars_config(*, extra: str = "") -> str:
    text = _add_check_to_class(BASE_CONFIG, "python", "source-chars")
    return text + (
        "\n[checks.source-chars]\n"
        'adapter = "source_chars"\n'
        "tier = 1\n"
        'enforcement = "enforced"\n'
        f'baseline = "{BASELINE}"\n'
        f"{extra}"
    )


def source_chars_baseline(entries: list[dict[str, object]]) -> str:
    return baseline_text(
        entries, check="source-chars", metric_version=METRIC_VERSION
    )


def character_entry(subject: str) -> dict[str, object]:
    return {
        "subject": subject,
        "bound": 1,
        "reason": "measured source character at adoption",
    }


class MeasurementTests(FixtureCase):
    def findings_for(self, source_bytes: bytes) -> list[Finding]:
        self.add_file("pkg/mod.py", source_bytes)
        return _measure_source_chars(self.repo, ["pkg/mod.py"])

    def test_each_rejected_kind_reports_path_line_column_and_codepoint(self) -> None:
        cases = (
            ("nul", b"\x00", "U+0000"),
            ("bare-cr", b"\r", "U+000D"),
            ("esc", b"\x1b", "U+001B"),
            ("del", b"\x7f", "U+007F"),
            ("c1", "\u0085".encode("utf-8"), "U+0085"),
            ("bidi-embedding", "\u202e".encode("utf-8"), "U+202E"),
            ("bidi-isolate", "\u2066".encode("utf-8"), "U+2066"),
            ("other-c0", b"\x07", "U+0007"),
            ("form-feed-not-at-line-start", b"\x0c", "U+000C"),
        )
        for name, marker, label in cases:
            with self.subTest(kind=name):
                findings = self.findings_for(b"first\nab" + marker + b"cd\n")
                self.assertEqual(len(findings), 1, findings)
                finding = findings[0]
                self.assertEqual(finding.subject, f"pkg/mod.py:{label}")
                self.assertEqual(finding.value, 1)
                self.assertEqual(finding.location, "pkg/mod.py:2:3")
                self.assertEqual(
                    finding.measurement,
                    {
                        "path": "pkg/mod.py",
                        "line": 2,
                        "column": 3,
                        "codepoint": label,
                        "occurrences": [
                            {
                                "path": "pkg/mod.py",
                                "line": 2,
                                "column": 3,
                                "codepoint": label,
                            }
                        ],
                    },
                )
                self.assertEqual((finding.locations or ())[0].path, "pkg/mod.py")
                self.assertEqual((finding.locations or ())[0].start_line, 2)

    def test_repeated_code_points_are_one_counted_finding(self) -> None:
        findings = self.findings_for(b"\x00a\x00\n")
        self.assertEqual(len(findings), 1)
        finding = findings[0]
        self.assertEqual(finding.value, 2)
        self.assertEqual(finding.location, "pkg/mod.py:1:1")
        self.assertEqual(
            [item["column"] for item in report_rows(finding.measurement, "occurrences")],
            [1, 3],
        )
        self.assertEqual(len(finding.locations or ()), 2)

    def test_rejected_range_boundaries_are_exact(self) -> None:
        rejected = ("\u0080", "\u009f", "\u202a", "\u2069")
        allowed = ("\u00a0", "\u2065")
        for character in rejected:
            with self.subTest(rejected=character):
                findings = self.findings_for(character.encode("utf-8"))
                self.assertEqual(len(findings), 1, findings)
                self.assertEqual(
                    findings[0].subject,
                    f"pkg/mod.py:U+{ord(character):04X}",
                )
        for character in allowed:
            with self.subTest(allowed=character):
                self.assertEqual(
                    self.findings_for(character.encode("utf-8")), []
                )

    def test_allowed_characters_are_not_findings(self) -> None:
        source_bytes = (
            b"tab\there\n"
            b"crlf\r\n"
            b"line\n"
            b"\x0cpage\n"
            b"escape = \"\\r\"\n"
        )
        self.assertEqual(self.findings_for(source_bytes), [])

    def test_undecodable_file_is_a_decode_finding(self) -> None:
        findings = self.findings_for(b"good\nbad:\xff\n")
        self.assertEqual(len(findings), 1)
        finding = findings[0]
        self.assertEqual(finding.subject, "pkg/mod.py:decode")
        self.assertEqual(finding.value, 1)
        self.assertEqual(finding.location, "pkg/mod.py:byte 9")
        self.assertEqual(report_value(finding.measurement, "byte_offset"), 9)
        self.assertEqual(report_value(finding.measurement, "line"), 2)
        self.assertEqual(report_value(finding.measurement, "column"), 5)

    def test_undecodable_file_scans_ascii_controls_only(self) -> None:
        findings = self.findings_for(b"\x00\x85\xff\n")
        self.assertEqual(
            [finding.subject for finding in findings],
            ["pkg/mod.py:U+0000", "pkg/mod.py:decode"],
        )
        self.assertEqual(report_value(findings[0].measurement, "column"), 1)
        self.assertEqual(report_value(findings[1].measurement, "byte_offset"), 1)

    def test_unreadable_file_is_an_error_not_a_pass(self) -> None:
        with self.assertRaises(GateError):
            _measure_source_chars(self.repo, ["missing.py"])

    def test_a_symlink_out_of_the_tree_is_not_scanned_and_not_read(self) -> None:
        """The outside file contains an ESC marker that a scan would report."""
        outside = self.base / "outside.py"
        outside.write_bytes(b"MARKER = 1\x1b\n")
        (self.repo / "pkg").mkdir()
        (self.repo / "pkg" / "link.py").symlink_to(outside)
        self.commit_all()
        findings = _measure_source_chars(self.repo, ["pkg/link.py"])
        self.assertEqual(len(findings), 1, findings)
        finding = findings[0]
        self.assertEqual(finding.subject, "pkg/link.py:not-scanned")
        self.assertEqual(finding.value, 1)
        self.assertEqual(finding.location, "pkg/link.py")
        self.assertEqual(finding.measurement, {"path": "pkg/link.py"})
        self.assertIsNone(finding.locations)
        self.assertNotIn(
            "U+001B", "".join(item.subject for item in findings)
        )


class SourceCharsCheckTests(FixtureCase):
    def setUp(self) -> None:
        super().setUp()
        self.add_file(BASELINE, source_chars_baseline([]))
        self.write_config(source_chars_config())

    def run_source_check(
        self, *args: str
    ) -> tuple[subprocess.CompletedProcess[str], dict[str, object], dict[str, object]]:
        result, document = self.run_json(*args)
        return result, document, self.check_by_id(document, "source-chars")

    def finding(
        self, check: dict[str, object], subject: str
    ) -> dict[str, object]:
        for item in report_rows(check, "findings"):
            if item["subject"] == subject:
                return item
        self.fail(f"no finding {subject!r} in {check['findings']!r}")

    def test_rejected_character_fails_through_the_check(self) -> None:
        self.add_file("pkg/mod.py", b"VALUE = 1\x00\n")
        result, document, check = self.run_source_check()
        self.assertEqual(result.returncode, 1, output(result))
        self.assertEqual(document["decision"], "rejected")
        self.assertEqual(check["outcome"], "fail")
        finding = self.finding(check, "pkg/mod.py:U+0000")
        self.assertEqual(finding["location"], "pkg/mod.py:1:10")
        self.assertEqual(report_value(finding, "measurement", "codepoint"), "U+0000")

    def test_large_finding_keeps_its_full_count_and_bounded_locations(self) -> None:
        subject = "pkg/mod.py:U+0000"
        entry = {**character_entry(subject), "bound": 130}
        self.add_file(BASELINE, source_chars_baseline([entry]))
        self.add_file("pkg/mod.py", b"ab\x00\n" * 130)
        ledger = self.base / "evidence.jsonl"
        result, _document, check = self.run_source_check("--ledger", str(ledger))
        self.assertEqual(result.returncode, 0, output(result))
        finding = self.finding(check, subject)
        self.assertEqual(finding["value"], 130)
        self.assertTrue(finding["covered_by_baseline"])
        self.assertEqual([row["start_line"] for row in report_rows(finding, "locations")],
                         list(range(1, 65)))
        occurrences = report_rows(finding, "measurement", "occurrences")
        self.assertEqual([(row["line"], row["column"]) for row in occurrences],
                         [(line, 3) for line in range(1, 65)])
        self.assertEqual(finding["omitted_locations"], 66)
        self.assertEqual(check["location_coverage"], "partial")
        recorded = self.check_by_id(json.loads(ledger.read_text()), "source-chars")
        saved = self.finding(recorded, subject)
        self.assertEqual(saved["omitted_locations"], 66)
        self.assertEqual(saved["locations"], finding["locations"])

    def test_fixed_allow_and_deny_tables_are_accepted(self) -> None:
        self.write_config(
            source_chars_config(
                extra=f"allow = {ALLOW}\ndeny = {DENY}\n"
            )
        )
        self.add_file("pkg/mod.py", "VALUE = 1\t\n")
        result, document, check = self.run_source_check()
        self.assertEqual(result.returncode, 0, output(result))
        self.assertEqual(check["outcome"], "pass")

    def test_allow_or_deny_cannot_change_the_character_table(self) -> None:
        for key, value in (
            ("allow", '["tab"]'),
            ("deny", '["nul"]'),
        ):
            with self.subTest(key=key):
                self.write_config(
                    source_chars_config(extra=f"{key} = {value}\n")
                )
                result = self.run_qg("check")
                self.assertEqual(result.returncode, 2, output(result))
                self.assertIn(key, output(result))

    def test_invalid_scope_is_a_configuration_error(self) -> None:
        self.write_config(
            source_chars_config(extra='scope = "tree"\n')
        )
        result = self.run_qg("check")
        self.assertEqual(result.returncode, 2, output(result))
        self.assertIn("scope", output(result))

    def test_undecodable_file_fails_through_the_check(self) -> None:
        self.add_file("pkg/mod.py", b"VALUE = 1\n\xff\n")
        result, document, check = self.run_source_check()
        self.assertEqual(result.returncode, 1, output(result))
        self.assertEqual(document["decision"], "rejected")
        finding = self.finding(check, "pkg/mod.py:decode")
        self.assertEqual(finding["location"], "pkg/mod.py:byte 10")

    def test_baseline_entry_accepts_exactly_its_subject(self) -> None:
        self.add_file("pkg/mod.py", b"VALUE = 1\x00\n")
        self.add_file(
            BASELINE,
            source_chars_baseline([character_entry("pkg/mod.py:U+0000")]),
        )
        result, document, check = self.run_source_check()
        self.assertEqual(result.returncode, 0, output(result))
        self.assertEqual(document["decision"], "accepted_with_exceptions")
        self.assertTrue(check["satisfied"])
        nul = self.finding(check, "pkg/mod.py:U+0000")
        self.assertTrue(nul["covered_by_baseline"])

        self.add_file("pkg/mod.py", b"VALUE = 1\x00\x1b\n")
        result, document, check = self.run_source_check()
        self.assertEqual(result.returncode, 1, output(result))
        self.assertEqual(document["decision"], "rejected")
        self.assertTrue(self.finding(check, "pkg/mod.py:U+0000")["covered_by_baseline"])
        self.assertFalse(self.finding(check, "pkg/mod.py:U+001B")["covered_by_baseline"])

    def test_baseline_entry_accepts_a_decode_subject(self) -> None:
        self.add_file("pkg/mod.py", b"VALUE = 1\n\xff\n")
        self.add_file(
            BASELINE,
            source_chars_baseline([character_entry("pkg/mod.py:decode")]),
        )
        result, document, check = self.run_source_check()
        self.assertEqual(result.returncode, 0, output(result))
        self.assertEqual(document["decision"], "accepted_with_exceptions")
        finding = self.finding(check, "pkg/mod.py:decode")
        self.assertTrue(finding["covered_by_baseline"])

    def test_a_tracked_symlink_to_a_directory_is_reported_not_an_error(self) -> None:
        (self.repo / "pkg").mkdir()
        (self.repo / "pkg" / "link.py").symlink_to(self.repo / "pkg")
        self.commit_all()
        result, document, check = self.run_source_check()
        self.assertEqual(result.returncode, 1, output(result))
        self.assertEqual(check["outcome"], "fail")
        self.assertEqual(
            [item["subject"] for item in report_rows(check, "findings")],
            ["pkg/link.py:not-scanned"],
        )
        self.assertEqual(document["decision"], "rejected")

    def test_a_not_scanned_file_keeps_its_character_baseline_unmeasured(self) -> None:
        outside = self.base / "outside.py"
        outside.write_bytes(b"MARKER = 1\x1b\n")
        (self.repo / "pkg").mkdir()
        (self.repo / "pkg" / "link.py").symlink_to(outside)
        self.add_file(
            BASELINE,
            source_chars_baseline([
                character_entry("pkg/link.py:not-scanned"),
                character_entry("pkg/link.py:U+001B"),
            ]),
        )
        result, _document, check = self.run_source_check()
        self.assertEqual(result.returncode, 0, output(result))
        self.assertEqual(check["unmeasured_baseline_entries"], ["pkg/link.py:U+001B"])
        self.assertEqual(check["resolved_baseline_entries"], [])
        self.assertTrue(
            self.finding(check, "pkg/link.py:not-scanned")["covered_by_baseline"]
        )

    def test_baseline_bound_rejects_an_increased_count(self) -> None:
        self.add_file("pkg/mod.py", b"\x00\x00\n")
        self.add_file(
            BASELINE,
            source_chars_baseline([character_entry("pkg/mod.py:U+0000")]),
        )
        result, document, check = self.run_source_check()
        self.assertEqual(result.returncode, 1, output(result))
        self.assertEqual(document["decision"], "rejected")
        finding = self.finding(check, "pkg/mod.py:U+0000")
        self.assertEqual(finding["value"], 2)
        self.assertEqual(finding["bound"], 1)
        self.assertFalse(finding["covered_by_baseline"])

    def test_changed_scope_honours_tracked_and_untracked_files(self) -> None:
        self.add_file("pkg/tracked.py", "VALUE = 1\n")
        self.commit_all()
        self.add_file("pkg/tracked.py", b"VALUE = 1\x00\n")
        self.add_file("pkg/untracked.py", b"VALUE = 2\x1b\n")
        expected = {
            "false": ["pkg/tracked.py:U+0000"],
            "true": ["pkg/tracked.py:U+0000", "pkg/untracked.py:U+001B"],
        }
        for include_untracked, subjects in expected.items():
            with self.subTest(include_untracked=include_untracked):
                self.write_config(source_chars_config(
                    extra='scope = "changed"\nbase = "HEAD"\n'
                    f"include_untracked = {include_untracked}\n",
                ))
                result, _document, check = self.run_source_check()
                self.assertEqual(result.returncode, 1, output(result))
                self.assertEqual([item["subject"] for item in report_rows(check, "findings")], subjects)

    def committed_change(self) -> str:
        """A base commit without the change, then a commit that adds one NUL."""
        self.write_config(
            source_chars_config(extra='scope = "changed"\nbase = "HEAD"\n')
        )
        self.add_file("pkg/mod.py", "VALUE = 1\n")
        self.commit_all("base")
        base = self.git("rev-parse", "HEAD").stdout.strip()
        self.add_file("pkg/mod.py", b"VALUE = 1\x00\n")
        self.commit_all("change")
        return base

    def test_the_override_base_judges_a_change_the_policy_base_hides(self) -> None:
        base = self.committed_change()
        head = self.git("rev-parse", "HEAD").stdout.strip()
        cases: tuple[tuple[tuple[str, ...], str, str, int, list[str]], ...] = (
            ((), head, "base", 0, []),
            (("--diff-base", base), base, "--diff-base", 1, ["pkg/mod.py:U+0000"]),
        )
        for args, commit, source, code, subjects in cases:
            with self.subTest(source=source):
                result, _document, check = self.run_source_check(*args)
                self.assertEqual(result.returncode, code, output(result))
                self.assertEqual(
                    [item["subject"] for item in report_rows(check, "findings")], subjects
                )
                assert_base_measurement(self, check, commit, source)

    def test_an_unresolvable_value_is_a_configuration_error_naming_it(self) -> None:
        self.committed_change()
        for value in ("", "no-such-revision"):
            with self.subTest(value=value):
                result, document, check = self.run_source_check(
                    "--diff-base", value
                )
                self.assertEqual(result.returncode, 2, output(result))
                self.assertEqual(document["decision"], "error")
                self.assertIn("--diff-base", report_text(document, "error"))
                self.assertEqual(check["outcome"], "error")

    def test_malformed_baseline_is_an_error_not_a_pass(self) -> None:
        self.add_file(BASELINE, "not = a valid [ baseline\n")
        result, document, check = self.run_source_check()
        self.assertEqual(result.returncode, 1, output(result))
        self.assertEqual(document["decision"], "rejected")
        self.assertEqual(check["outcome"], "error")
        self.assertIn("invalid baseline", report_text(check, "reason"))
