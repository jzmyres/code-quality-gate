"""Unit tests for the generic ratchet's numeric and baseline decisions."""
from __future__ import annotations

from dataclasses import dataclass
import contextlib
import dataclasses
import datetime
import io
import json
import tempfile
import unittest
from pathlib import Path

from quality_gate import adapters, gate_result, policy, ratchet
from quality_gate.adapters import _evaluate, _load_baseline

__all__ = ()


@dataclass(frozen=True, kw_only=True)
class _RatchetFixtureCriteria:
    threshold: float = 0
    today: datetime.date | None = None
    direction: str = "max"
    adapter: str | adapters.AdapterDescriptor = "metric"


_DEFAULT_RATCHET_FIXTURE_CRITERIA = _RatchetFixtureCriteria()


class RatchetTests(unittest.TestCase):
    def test_location_string_formats_points_and_ranges(self) -> None:
        point = ratchet.Location("pkg/main.py", 2, 2)
        span = ratchet.Location("pkg/main.py", 2, 4)
        self.assertEqual(point.__str__(), "pkg/main.py:2")
        self.assertEqual(span.__str__(), "pkg/main.py:2-4")

    def decide(
        self,
        findings: list[tuple[str, float]],
        entries: list[tuple[str, float, str, object]],
        *,
        domain: ratchet.Domain | None = None,
        criteria: _RatchetFixtureCriteria = _DEFAULT_RATCHET_FIXTURE_CRITERIA,
    ) -> tuple[ratchet.RatchetResult, str, str]:
        threshold = criteria.threshold
        today = criteria.today
        direction = criteria.direction
        adapter = criteria.adapter
        output = io.StringIO()
        errors = io.StringIO()
        with contextlib.redirect_stdout(output), contextlib.redirect_stderr(errors):
            result = _evaluate(
                [ratchet.Finding(*item, "file:1") for item in findings],
                [
                    ratchet.BaselineEntry(
                        subject,
                        bound,
                        reason,
                        expires if isinstance(expires, datetime.date) else None,
                    )
                    for subject, bound, reason, expires in entries
                ],
                threshold=threshold,
                enforcement="enforced",
                prefix="check: metric",
                adapter=adapter,
                domain=domain or ratchet.Domain.all(),
                today=today,
                direction=direction,
            )
        return result, output.getvalue(), errors.getvalue()

    def test_subject_above_threshold_without_baseline_fails(self) -> None:
        result, _out, errors = self.decide([("new", 1)], [])
        self.assertEqual(result.outcome, "fail")
        self.assertTrue(result.findings[0].blocking)
        self.assertIn("new", errors)
        self.assertIn("threshold 0", errors)
        self.assertIn("file:1", errors)

    def test_an_excess_below_the_display_step_is_printed_exactly(self) -> None:
        _result, _out, errors = self.decide(
            [("example.py:f", 6.0004)], [],
            criteria=_RatchetFixtureCriteria(threshold=6, adapter=adapters.ADAPTERS["crap"]),
        )
        self.assertIn("value 6.0004 exceeds threshold 6.0", errors)

    def test_renamed_clone_descriptor_preserves_failure_wording(self) -> None:
        original = adapters.ADAPTERS["clones"]
        renamed = dataclasses.replace(original, name="repeated-code")
        adapters._register_adapter(renamed)
        self.addCleanup(adapters._remove_adapter, renamed.name)
        expected = (
            "check: metric: new clone added: occurs 2 times, exceeding threshold 0"
            " at file:1\n"
            "check: metric: clone existing: occurs 1 time, exceeding threshold 0"
            " and baseline bound 0 at file:1\n"
            "check: metric: clone expired: occurs 2 times, exceeding threshold 0"
            " (baseline entry expired 2000-01-01) at file:1\n"
        )
        for adapter in (original, original.name, renamed, renamed.name):
            with self.subTest(adapter=adapter):
                result, _out, errors = self.decide(
                    [("added", 2), ("existing", 1), ("expired", 2)],
                    [
                        ("existing", 0, "accepted", None),
                        ("expired", 3, "old", datetime.date(2000, 1, 1)),
                    ],
                    criteria=_RatchetFixtureCriteria(today=datetime.date(2026, 10, 30), adapter=adapter),
                )
                self.assertFalse(result.satisfied)
                self.assertEqual(errors, expected)

    def test_exactly_at_bound_passes_through_the_baseline(self) -> None:
        result, _out, _errors = self.decide(
            [("subject", 5.0)], [("subject", 5.0, "accepted", None)]
        )
        self.assertEqual(result.outcome, "fail")
        self.assertTrue(result.satisfied)
        self.assertTrue(result.exceptions)
        self.assertTrue(result.findings[0].covered_by_baseline)
        self.assertFalse(result.findings[0].blocking)

    def test_one_tenth_above_bound_fails(self) -> None:
        result, _out, errors = self.decide(
            [("subject", 5.1)], [("subject", 5.0, "accepted", None)]
        )
        self.assertEqual(result.outcome, "fail")
        self.assertIn("5.1", errors)
        self.assertIn("bound 5", errors)

    def test_accepted_exception_without_expiry_is_refused(self) -> None:
        finding = ratchet.Finding("subject", 1, "file:1")
        entry = ratchet.BaselineEntry("subject", 1, "deliberate limit", accepted=True)
        criteria = ratchet.RatchetCriteria(
            threshold=0, enforcement="enforced", prefix="check: metric", adapter="metric",
            report=False,
        )
        domain = ratchet.Domain.all()
        with self.assertRaisesRegex(
            policy.UnsupportedError, r"check: metric: .*subject.*bound 1.*threshold 0.*expires",
        ):
            ratchet.evaluate([finding], [entry], domain=domain, criteria=criteria)

        dated = dataclasses.replace(entry, expires=datetime.date(2999, 1, 1))
        result = ratchet.evaluate([finding], [dated], domain=domain, criteria=criteria)
        self.assertTrue(result.satisfied)
        self.assertTrue(result.findings[0].covered_by_baseline)

    def test_accepted_floor_looser_than_threshold_is_refused(self) -> None:
        finding = ratchet.Finding("subject", 8, "file:1", threshold=5)
        entry = ratchet.BaselineEntry("subject", 3, "deliberate floor", accepted=True)
        criteria = ratchet.RatchetCriteria(
            threshold=2, enforcement="enforced", prefix="check: metric", adapter="metric",
            direction="min", report=False,
        )
        domain = ratchet.Domain.all()
        with self.assertRaisesRegex(
            policy.UnsupportedError, r"check: metric: .*subject.*bound 3.*threshold 5.*expires",
        ):
            ratchet.evaluate([finding], [entry], domain=domain, criteria=criteria)

        for bound in (5, 8):
            with self.subTest(bound=bound):
                floor = dataclasses.replace(entry, bound=bound)
                result = ratchet.evaluate([finding], [floor], domain=domain, criteria=criteria)
                self.assertTrue(result.satisfied)

    def test_expired_entry_no_longer_covers(self) -> None:
        result, stdout, errors = self.decide(
            [("subject", 1)],
            [("subject", 10, "old", datetime.date(2000, 1, 1))],
        )
        self.assertEqual(result.outcome, "fail")
        self.assertFalse(result.satisfied)
        self.assertTrue(result.findings[0].expired)
        self.assertIn("expired baseline entry", stdout + errors)
        self.assertIn("2000-01-01", stdout + errors)

    def test_unexpired_entry_covers(self) -> None:
        result, _out, _errors = self.decide(
            [("subject", 1)],
            [("subject", 10, "accepted", datetime.date(2999, 1, 1))],
        )
        self.assertEqual(result.outcome, "fail")
        self.assertTrue(result.satisfied)

    def test_entry_expiring_today_still_covers(self) -> None:
        result, _out, _errors = self.decide(
            [("subject", 1)],
            [("subject", 10, "accepted", datetime.date(2026, 10, 25))],
            criteria=_RatchetFixtureCriteria(today=datetime.date(2026, 10, 25)),
        )
        self.assertTrue(result.satisfied)
        self.assertFalse(result.findings[0].expired)

    def test_entry_expired_yesterday_does_not_cover(self) -> None:
        result, _out, _errors = self.decide(
            [("subject", 1)],
            [("subject", 10, "accepted", datetime.date(2026, 10, 24))],
            criteria=_RatchetFixtureCriteria(today=datetime.date(2026, 10, 25)),
        )
        self.assertFalse(result.satisfied)
        self.assertTrue(result.findings[0].expired)

    def test_entry_below_threshold_is_resolved(self) -> None:
        result, stdout, _errors = self.decide(
            [("subject", 5)],
            [("subject", 10, "old", None)],
            criteria=_RatchetFixtureCriteria(threshold=6),
        )
        self.assertEqual(result.outcome, "pass")
        self.assertEqual(result.resolved, ["subject"])
        self.assertFalse(result.exceptions)
        self.assertIn("resolved subject", stdout)

    def test_unmeasured_entry_is_resolved_only_inside_the_domain(self) -> None:
        result, stdout, _errors = self.decide(
            [], [("gone", 4, "old", None)]
        )
        self.assertEqual(result.outcome, "pass")
        self.assertEqual(result.resolved, ["gone"])
        self.assertIn("resolved gone", stdout)

    def test_file_domain_splits_subjects_at_their_last_colon(self) -> None:
        domain = ratchet.Domain.of_files(("pkg/a:b.py",))
        self.assertTrue(domain.contains("pkg/a:b.py:f"))
        self.assertFalse(domain.contains("pkg/a.py:f"))

    def test_subject_domain_lists_explicit_subjects(self) -> None:
        domain = ratchet.Domain.of_subjects(("one",))
        self.assertTrue(domain.contains("one"))
        self.assertFalse(domain.contains("two"))

    def test_entry_outside_the_measured_domain_stays_unmeasured(self) -> None:
        result, stdout, _errors = self.decide(
            [],
            [("other.py:gone", 4, "old", None)],
            domain=ratchet.Domain.of_files(("a.py",)),
        )
        self.assertEqual(result.outcome, "pass")
        self.assertTrue(result.satisfied)
        self.assertEqual(result.resolved, [])
        self.assertEqual(result.unmeasured, ["other.py:gone"])
        self.assertIn("unmeasured other.py:gone", stdout)
        self.assertEqual(
            [entry.subject for entry in ratchet.pruned_entries(result)],
            ["other.py:gone"],
        )

    def test_baseline_exception_is_reported(self) -> None:
        result, _out, _errors = self.decide(
            [("subject", 2)], [("subject", 2, "accepted", None)]
        )
        self.assertEqual(result.outcome, "fail")
        self.assertTrue(result.satisfied)
        self.assertTrue(result.exceptions)

    def test_record_refuses_to_change_an_existing_bound(self) -> None:
        result, _out, _errors = self.decide([("existing", 2)], [("existing", 1, "original", None)])
        with self.assertRaisesRegex(policy.GateError, "existing.*bound"):
            ratchet.recorded_entries(result, "new reason")

    def test_record_refuses_clone_without_files(self) -> None:
        result, _out, _errors = self.decide(
                                    [("clone", 1)],
                                    [],
                                    criteria=_RatchetFixtureCriteria(adapter="clones"))
        with self.assertRaisesRegex(policy.GateError, "clone.*files"):
            ratchet.recorded_entries(result, "new reason", extras=("files",))

    def test_record_uses_clone_locations_and_measured_value(self) -> None:
        result, _out, _errors = self.decide(
                                    [("clone", 3)],
                                    [],
                                    criteria=_RatchetFixtureCriteria(adapter="clones"))
        result.findings[0].locations = (
            ratchet.Location("b.py", 1, 2), ratchet.Location("a.py", 1, 2), ratchet.Location("b.py", 5, 6),
        )
        additions = ratchet.recorded_entries(result, "new reason", extras=("files",))
        self.assertEqual(additions, [
            ratchet.BaselineEntry("clone", 3, "new reason", extras={"files": ["a.py", "b.py"]}),
        ])

    def test_prune_lowers_but_never_raises(self) -> None:
        result, _out, _errors = self.decide(
            [("lower", 1), ("same", 3)],
            [
                ("lower", 5, "accepted", None),
                ("same", 3, "accepted", None),
            ],
        )
        self.assertTrue(result.satisfied, "a satisfied ratchet is required before pruning")
        pruned = ratchet.pruned_entries(result)
        self.assertEqual([entry.bound for entry in pruned], [1, 3])

    def test_prune_drops_resolved_entries(self) -> None:
        result, _out, _errors = self.decide(
            [("subject", 5)],
            [
                ("subject", 10, "old", None),
                ("gone", 2, "gone", None),
            ],
            criteria=_RatchetFixtureCriteria(threshold=6),
        )
        self.assertTrue(result.satisfied, "a satisfied ratchet is required before pruning")
        self.assertEqual(ratchet.pruned_entries(result), [])

    def test_prune_refuses_while_the_check_fails(self) -> None:
        result, _out, _errors = self.decide(
            [("subject", 6)], [("subject", 5, "accepted", None)]
        )
        self.assertEqual(result.outcome, "fail")
        with self.assertRaises(policy.GateError):
            ratchet.pruned_entries(result)

    def test_min_metric_passes_at_or_above_its_floor(self) -> None:
        result, _out, _errors = self.decide(
            [("subject", 5.0)],
            [("subject", 5.0, "floor", None)],
            criteria=_RatchetFixtureCriteria(direction="min"),
        )
        self.assertEqual(result.outcome, "pass")
        self.assertTrue(result.satisfied)
        self.assertFalse(result.exceptions)

    def test_min_metric_below_its_floor_fails(self) -> None:
        result, _out, errors = self.decide(
            [("subject", 4.0)],
            [("subject", 5.0, "floor", None)],
            criteria=_RatchetFixtureCriteria(direction="min"),
        )
        self.assertEqual(result.outcome, "fail")
        self.assertFalse(result.satisfied)
        self.assertIn("falls below baseline bound 5", errors)
        self.assertIn("file:1", errors)

    def test_min_metric_without_a_baseline_entry_is_unmeasured(self) -> None:
        result, _out, errors = self.decide(
            [("subject", 5.0)], [], criteria=_RatchetFixtureCriteria(direction="min")
        )
        self.assertEqual(result.outcome, "fail")
        self.assertFalse(result.satisfied)
        self.assertEqual(result.unmeasured, ["subject"])
        self.assertEqual(
            result.findings[0].error,
            "unmeasured: no baseline entry for a min metric",
        )
        self.assertIn("unmeasured: no baseline entry", errors)

    def test_prune_raises_a_min_floor_but_never_lowers_it(self) -> None:
        result, _out, _errors = self.decide(
            [("raise", 7), ("same", 3)],
            [
                ("raise", 5, "floor", None),
                ("same", 3, "floor", None),
            ],
            criteria=_RatchetFixtureCriteria(direction="min"),
        )
        self.assertTrue(result.satisfied, "a satisfied ratchet is required before pruning")
        pruned = ratchet.pruned_entries(result)
        self.assertEqual([entry.bound for entry in pruned], [7, 3])

    def test_python_crap_prune_lowers_a_max_bound(self) -> None:
        result, _out, _errors = self.decide(
            [("subject", 1)],
            [("subject", 5, "accepted", None)],
            criteria=_RatchetFixtureCriteria(adapter="crap"),
        )
        self.assertTrue(result.satisfied)
        self.assertEqual(
            [entry.bound for entry in ratchet.pruned_entries(result)], [1]
        )

    def test_verification_entries_take_their_subject_direction(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "verification.toml"
            path.write_text(
                'check = "verification"\n'
                'metric_version = "verification/1"\n'
                '[[entry]]\nsubject = "tests:tests:executed"\n'
                'bound = 4\nreason = "floor"\n'
                '[[entry]]\nsubject = "exclusions:a.py:noqa"\n'
                'bound = 2\nreason = "ceiling"\n',
                encoding="utf-8",
            )
            entries = _load_baseline(
                path,
                check_id="verification",
                metric_version="verification/1",
                adapter="verification",
                direction="max",
            )
        self.assertEqual(
            {entry.subject: entry.direction for entry in entries},
            {"tests:tests:executed": "min", "exclusions:a.py:noqa": "max"},
        )
        result = _evaluate(
            [
                ratchet.Finding(
                    "tests:tests:executed", 7, "test summary", kind="executed"
                ),
                ratchet.Finding(
                    "exclusions:a.py:noqa", 1, "a.py:1", kind="exclusion"
                ),
            ],
            entries,
            threshold=0,
            enforcement="enforced",
            prefix="check: verification",
            adapter="verification",
            domain=ratchet.Domain.of_files(("a.py",)),
        )
        self.assertTrue(result.satisfied)
        self.assertEqual(
            {entry.subject: entry.bound for entry in ratchet.pruned_entries(result)},
            {"tests:tests:executed": 7, "exclusions:a.py:noqa": 1},
        )

    def evaluate_invalid_value(self, value: object) -> None:
        finding = ratchet.Finding("subject", 1, "file:1")
        object.__setattr__(finding, "value", value)
        _evaluate(
            [finding], [], threshold=0, enforcement="enforced",
            prefix="check: metric", adapter="metric", domain=ratchet.Domain.all(),
        )

    def test_non_numeric_measured_value_is_unsupported(self) -> None:
        for value in (True, "1"):
            with self.subTest(value=value):
                with self.assertRaisesRegex(
                    policy.UnsupportedError, "metric: subject: expected a measured number for bound"
                ):
                    self.evaluate_invalid_value(value)

    def test_non_finite_measured_value_is_unsupported(self) -> None:
        for value in (float("inf"), float("-inf"), float("nan")):
            with self.subTest(value=value):
                with self.assertRaises(policy.UnsupportedError):
                    self.evaluate_invalid_value(value)

    def test_non_finite_baseline_bound_is_unsupported(self) -> None:
        for value in (float("inf"), float("-inf"), float("nan")):
            with self.subTest(value=value):
                with self.assertRaises(policy.UnsupportedError):
                    self.decide(
                        [("subject", 1)],
                        [("subject", value, "accepted", None)],
                    )


class BaselineFileTests(unittest.TestCase):
    def load_metric_baseline(self, raw: bytes) -> list[policy.BaselineEntry]:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "baseline.toml"
            path.write_bytes(raw)
            return _load_baseline(path, check_id="metric", metric_version="metric/1")

    def test_reasonless_debt_loads_and_bounds_its_subject(self) -> None:
        for reason in (b"", b'reason = ""\n', b'reason = "   "\n'):
            with self.subTest(reason=reason):
                entries = self.load_metric_baseline(
                    b'check = "metric"\nmetric_version = "metric/1"\n'
                    b'[[entry]]\nsubject = "debt"\nbound = 2\n' + reason
                )
                result = _evaluate(
                    [ratchet.Finding("debt", 2, "fixture")], entries, threshold=0,
                    enforcement="enforced", prefix="check: metric", adapter="metric",
                    domain=ratchet.Domain.all(),
                )
                self.assertTrue(result.satisfied)
                self.assertTrue(result.findings[0].covered_by_baseline)

    def test_accepted_entry_requires_reason_and_literal_true(self) -> None:
        header = (
            b'check = "metric"\nmetric_version = "metric/1"\n'
            b'[[entry]]\nsubject = "accepted-subject"\nbound = 2\n'
        )
        location = r"baseline\.toml: entry\[0\].*accepted-subject"
        for data, field in (
            (b"accepted = true\n", "reason"),
            (b'accepted = true\nreason = "   "\n', "reason"),
            (b"accepted = true\nreason = 42\n", "reason"),
            (b'accepted = false\nreason = "deliberate"\n', "accepted"),
            (b'accepted = "true"\nreason = "deliberate"\n', "accepted"),
        ):
            with self.subTest(data=data):
                with self.assertRaisesRegex(policy.GateError, f"{location}.*{field}"):
                    self.load_metric_baseline(header + data)

    def test_baseline_bytes_round_trips_both_entry_kinds_after_prune(self) -> None:
        debt = ratchet.BaselineEntry("debt", 1, "")
        debt_bytes = ratchet.baseline_bytes([debt], check_id="metric", metric_version="metric/1")
        self.assertNotIn(b"reason =", debt_bytes)
        entries = self.load_metric_baseline(
            debt_bytes + b'\n[[entry]]\nsubject = "retained"\nbound = 2\n'
            b'reason = "deliberate limit"\naccepted = true\n'
        )
        result = _evaluate(
            [ratchet.Finding("debt", 2, "fixture"), ratchet.Finding("retained", 3, "fixture")],
            entries, threshold=0, enforcement="enforced", prefix="check: metric",
            adapter="metric", domain=ratchet.Domain.all(), direction="min",
        )
        pruned = ratchet.pruned_entries(result)
        raw = ratchet.baseline_bytes(pruned, check_id="metric", metric_version="metric/1")
        pruned = [dataclasses.replace(entry, direction="max") for entry in pruned]
        self.assertEqual(
            raw,
            b'check = "metric"\nmetric_version = "metric/1"\n\n'
            b'[[entry]]\nsubject = "debt"\nbound = 2\n\n'
            b'[[entry]]\nsubject = "retained"\nbound = 3\nreason = "deliberate limit"\naccepted = true\n',
        )
        self.assertEqual(self.load_metric_baseline(raw), pruned)

    def test_advisory_documents_hide_only_findings_covered_by_accepted_entries(self) -> None:
        entries = self.load_metric_baseline(
            b'check = "metric"\nmetric_version = "metric/1"\n'
            b'[[entry]]\nsubject = "covered"\nbound = 2\nreason = "deliberate"\n'
            b'expires = 2999-01-01\naccepted = true\n'
            b'[[entry]]\nsubject = "regressed"\nbound = 2\nreason = "deliberate"\n'
            b'expires = 2999-01-01\naccepted = true\n'
            b'[[entry]]\nsubject = "debt"\nbound = 2\n'
        )
        scored = _evaluate(
            [ratchet.Finding(subject, value, "fixture")
             for subject, value in (("covered", 2), ("regressed", 3), ("debt", 2))],
            entries, threshold=0, enforcement="advisory", prefix="check: metric",
            adapter="metric", domain=ratchet.Domain.all(),
        )
        documents = gate_result._advisory_documents(list(scored.findings), scored)
        self.assertCountEqual([document["subject"] for document in documents], ["regressed", "debt"])

    def test_scope_keeps_existing_unselected_entries(self) -> None:
        selected = ratchet.BaselineEntry("selected.py:func", 4, "selected")
        unselected = ratchet.BaselineEntry("unselected.py:func", 4, "unselected")
        missing = ratchet.BaselineEntry("missing.py:func", 4, "missing")
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "selected.py").touch()
            (root / "unselected.py").touch()
            scope = ratchet.baseline_scope(
                root, adapters.ADAPTERS["crap"],
                [selected, unselected, missing], {"selected.py"},
            )
        self.assertEqual(scope.entries, [selected, unselected])
        self.assertEqual(scope.stale, [missing])
        self.assertEqual(scope.unselected, {unselected.subject})
        self.check_file_bound_subject_formats()

    def test_stale_finding_has_baseline_location_and_prune_command(self) -> None:
        check = policy.CheckDef(
            "crap", "crap", 1, "advisory", "python-lines/1",
            (), None, 6, Path("baseline.toml"),
        )
        entry = ratchet.BaselineEntry("missing.py:func", 7, "existing exception")
        errors = io.StringIO()
        with contextlib.redirect_stderr(errors):
            finding, = ratchet.stale_findings(check, "check: crap", [entry])
        self.assertTrue(finding.blocking)
        self.assertEqual(finding.subject, entry.subject)
        self.assertEqual(finding.location, "baseline.toml")
        self.assertEqual(finding.error, "stale baseline entry")
        self.assertIn("baseline.toml: stale baseline entry missing.py:func", errors.getvalue())
        self.assertIn("python3 -I qg.py check --prune crap", errors.getvalue())

    def test_resolving_stale_entries_preserves_unmeasured_entries(self) -> None:
        kept = ratchet.BaselineEntry("kept.py:func", 7, "unmeasured")
        removed = ratchet.BaselineEntry("missing.py:func", 7, "missing")
        result = ratchet.RatchetResult(
            [], [], [kept.subject], [kept], {}, "pass", satisfied=True, exceptions=True,
        )
        with contextlib.redirect_stdout(io.StringIO()):
            ratchet.resolve_stale(result, [removed], "check: crap")
        self.assertEqual(result.stale, (removed.subject,))
        self.assertEqual(result.resolved, [removed.subject])
        self.assertEqual(ratchet.pruned_entries(result), [kept])

    def check_file_bound_subject_formats(self) -> None:
        from support_crap import crap_descriptor

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "part:name.el").touch()
            cases: tuple[tuple[str, str, dict[str, list[str]], bool], ...] = (
                ("verification", "exclusions:deleted.py:noqa", {}, True),
                ("verification", "tests:unit:executed", {}, False),
                ("command", "command", {}, False),
                ("crap", "part:name.el:pkg:choose", {}, False),
                ("crap", "deleted.el:pkg:choose", {}, True),
                ("clones", "fingerprint", {"files": ["part:name.el", "deleted.el"]}, True),
                ("clones", "fingerprint", {}, False),
            )
            for adapter, subject, extras, missing in cases:
                with self.subTest(adapter=adapter, subject=subject):
                    entry = ratchet.BaselineEntry(subject, 1, "existing exception", extras=extras)
                    descriptor = crap_descriptor("lisp") if adapter == "crap" else adapters.ADAPTERS[adapter]
                    scope = ratchet.baseline_scope(root, descriptor, [entry], set())
                    self.assertEqual(bool(scope.stale), missing)

    def test_toml_value_covers_scalar_types(self) -> None:
        self.assertEqual(ratchet._toml_value(value=True), "true")
        self.assertEqual(ratchet._toml_value(value=False), "false")
        self.assertEqual(ratchet._toml_value(2), "2")
        self.assertEqual(ratchet._toml_value(2.5), "2.5")
        self.assertEqual(
            ratchet._toml_value(datetime.datetime(2026, 1, 2, 3, 4, 5)),
            "2026-01-02T03:04:05",
        )
        self.assertEqual(
            ratchet._toml_value(datetime.date(2026, 1, 2)), "2026-01-02"
        )
        self.assertEqual(
            ratchet._toml_value("a\n"), json.dumps("a\n", ensure_ascii=False)
        )
        self.assertEqual(ratchet._toml_value(["a", "b"]), '["a", "b"]')

    def test_toml_list_formatter_accepts_only_strings(self) -> None:
        self.assertEqual(ratchet._toml_list(["a", "b"]), '["a", "b"]')
        with self.assertRaises(policy.GateError):
            ratchet._toml_list(["a", 1])

    def test_toml_value_rejects_non_finite_and_unknown_values(self) -> None:
        for value in (float("inf"), float("-inf"), float("nan")):
            with self.subTest(value=value):
                with self.assertRaises(policy.GateError):
                    ratchet._toml_value(value)
        with self.assertRaises(policy.GateError):
            ratchet._toml_value(object())

    def test_number_formats_what_it_formatted_before(self) -> None:
        cases = (
            (float("inf"), "inf"),
            (float("-inf"), "-inf"),
            (float("nan"), "nan"),
            (10**400, str(10**400)),
        )
        display = adapters.ADAPTERS["command"].display
        for value, expected in cases:
            with self.subTest(value=repr(value)[:20]):
                self.assertEqual(ratchet.baseline_number(value), expected)
                self.assertEqual(display(value), expected)

    def test_write_baseline_refuses_a_non_finite_value(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "baseline.toml"
            with self.assertRaises(policy.GateError) as raised:
                ratchet.write_baseline(
                    path,
                    [
                        ratchet.BaselineEntry(
                            "subject", float("inf"), "reason"
                        )
                    ],
                    check_id="metric",
                    metric_version="metric/1",
                )
        self.assertEqual(
            str(raised.exception), "cannot write a non-finite baseline value"
        )

    def test_baseline_bytes_writes_headers_one_blank_line_and_no_comments(self) -> None:
        raw = ratchet.baseline_bytes(
            [ratchet.BaselineEntry("subject", 2, "reason")], check_id="metric", metric_version="metric/1",
        )
        self.assertEqual(
            raw,
            b'check = "metric"\nmetric_version = "metric/1"\n\n'
            b'[[entry]]\nsubject = "subject"\nbound = 2\nreason = "reason"\n',
        )

    def test_write_and_load_round_trip(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "baseline.toml"
            ratchet.write_baseline(
                path,
                [
                    ratchet.BaselineEntry(
                        "subject",
                        2,
                        "reason",
                        datetime.date(2999, 1, 1),
                        {"files": ["a.py", "b.py"]},
                    )
                ],
                check_id="metric",
                metric_version="metric/1",
            )
            entries = _load_baseline(
                path,
                check_id="metric",
                metric_version="metric/1",
                allowed_extras=("files",),
            )
        self.assertEqual(len(entries), 1)
        self.assertEqual(entries[0].subject, "subject")
        self.assertEqual(entries[0].expires, datetime.date(2999, 1, 1))
        self.assertEqual(entries[0].extras["files"], ["a.py", "b.py"])

    def test_a_missing_baseline_file_is_an_error_naming_its_path(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "missing.toml"
            with self.assertRaises(policy.GateError) as raised:
                _load_baseline(
                    path, check_id="metric", metric_version="metric/1"
                )
        self.assertIn(str(path), str(raised.exception))
        self.assertIn("cannot read baseline", str(raised.exception))

    def test_an_empty_baseline_round_trips_as_no_entries(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "baseline.toml"
            text = ratchet.write_baseline(
                path, [], check_id="metric", metric_version="metric/1"
            )
            self.assertTrue(path.is_file())
            self.assertEqual(path.read_text(encoding="utf-8"), text.decode())
            entries = _load_baseline(
                path, check_id="metric", metric_version="metric/1"
            )
        self.assertEqual(entries, [])

    def test_atomic_write_replaces_the_existing_file(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "baseline.toml"
            path.write_text("old\n", encoding="utf-8")
            ratchet._write_atomic(path, "new\n")
            self.assertEqual(path.read_text(encoding="utf-8"), "new\n")

    def test_header_mismatch_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "baseline.toml"
            path.write_text(
                'check = "other"\nmetric_version = "metric/1"\n',
                encoding="utf-8",
            )
            with self.assertRaises(policy.GateError) as raised:
                _load_baseline(
                    path, check_id="metric", metric_version="metric/1"
                )
        self.assertIn("check", str(raised.exception))

    def test_missing_header_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "baseline.toml"
            path.write_text("[[entry]]\n", encoding="utf-8")
            with self.assertRaises(policy.GateError) as raised:
                _load_baseline(
                    path, check_id="metric", metric_version="metric/1"
                )
        self.assertIn("check", str(raised.exception))

    def test_invalid_files_extra_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "baseline.toml"
            path.write_text(
                'check = "metric"\nmetric_version = "metric/1"\n'
                '[[entry]]\nsubject = "s"\nbound = 1\n'
                'reason = "r"\nfiles = "not a list"\n',
                encoding="utf-8",
            )
            with self.assertRaises(policy.GateError) as raised:
                _load_baseline(
                    path,
                    check_id="metric",
                    metric_version="metric/1",
                    allowed_extras=("files",),
                )
        self.assertIn("list of strings", str(raised.exception))


class BaselineExtrasTests(unittest.TestCase):
    def load_extras(self, extra_lines: str) -> list[policy.BaselineEntry]:
        descriptor = dataclasses.replace(
            adapters.ADAPTERS["clones"], extras=("tags", "files")
        )
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "baseline.toml"
            path.write_text(
                'check = "metric"\nmetric_version = "metric/1"\n'
                '[[entry]]\nsubject = "s"\nbound = 1\nreason = ""\n'
                + extra_lines,
                encoding="utf-8",
            )
            return _load_baseline(
                path,
                check_id="metric",
                metric_version="metric/1",
                allowed_extras=descriptor.extras,
                adapter=descriptor,
            )

    def empty_reason_errors(self, extra_lines: str) -> str:
        with self.assertRaises(policy.GateError) as raised:
            self.load_extras("accepted = true\n" + extra_lines)
        return str(raised.exception)

    def test_non_files_extra_must_be_a_list(self) -> None:
        with self.assertRaisesRegex(
            policy.GateError, r"entry\[0\]\.tags: expected a list of strings"
        ):
            self.load_extras('files = ["a.py"]\ntags = "not a list"\n')

    def test_non_files_extra_members_must_be_strings(self) -> None:
        with self.assertRaisesRegex(
            policy.GateError, r"entry\[0\]\.tags: expected a list of strings"
        ):
            self.load_extras('files = ["a.py"]\ntags = ["review", 1]\n')

    def test_empty_reason_lists_extras_in_declaration_order(self) -> None:
        errors = self.empty_reason_errors(
            'files = ["a.py", "b.py"]\ntags = ["review", "legacy"]\n'
        )
        self.assertTrue(errors.endswith(
            "baseline.toml: entry[0] (s).reason: expected a non-empty reason for an accepted entry, "
            "got empty reason (tags: review, legacy) (files: a.py, b.py)"
        ), errors)

    def test_empty_reason_omits_empty_extra_lists(self) -> None:
        for extra_lines, detail in (
            ('files = ["a.py"]\ntags = []\n', " (files: a.py)"),
            ('files = []\ntags = ["review"]\n', " (tags: review)"),
            ('files = []\ntags = []\n', ""),
        ):
            with self.subTest(extra_lines=extra_lines):
                error = self.empty_reason_errors(extra_lines)
                self.assertTrue(error.endswith(f"got empty reason{detail}"), error)


if __name__ == "__main__":
    unittest.main()
