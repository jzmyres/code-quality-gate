"""Exercise the shared-file check against committed fixture changes."""
from __future__ import annotations

from support import (
    BASE_CONFIG, FixtureCase, baseline_text, output, report_array, report_rows, report_text, report_value,
)

__all__ = ()

_CHECK = """
[checks.shared-files]
adapter = "shared_files"
tier = 1
enforcement = "enforced"
"""


class SharedFilesTests(FixtureCase):
    def test_window_counts_distinct_other_modules_with_declared_owners_and_folders(self) -> None:
        self.write_config(BASE_CONFIG + _CHECK + """
window = 2
modules = 4
sweep = 8

[modules.registration]
files = ["central/*.py", "own/*.py"]
entry_points = []
allowed_dependencies = []

[modules.declared]
files = ["feature_a/*.py", "feature_b/*.py"]
entry_points = []
allowed_dependencies = []
""")
        self.commit_all("fixture setup")
        self.add_file("central/wiring.py", "VALUE = 1\n")
        self.add_file("central/smaller.py", "VALUE = 1\n")
        self.add_file("older/feature.py", "VALUE = 1\n")
        self.commit_all("edit outside both file windows")
        self.add_file("central/smaller.py", "VALUE = 2\n")
        self.add_file("feature_a/test_feature.py", "VALUE = 1\n")
        self.add_file("fallback_a/test_feature.py", "VALUE = 1\n")
        self.add_file("own/registration.py", "VALUE = 1\n")
        self.commit_all("edit smaller file")
        self.add_file("central/wiring.py", "VALUE = 2\n")
        self.add_file("feature_b/test_feature.py", "VALUE = 1\n")
        self.add_file("fallback_b/test_feature.py", "VALUE = 1\n")
        self.add_file("fallback_c/test_feature.py", "VALUE = 1\n")
        self.commit_all("edit wiring file")
        self.add_file("central/wiring.py", "VALUE = 3\n")
        self.add_file("central/smaller.py", "VALUE = 3\n")
        self.add_file("fallback_a/test_feature.py", "VALUE = 2\n")
        self.add_file("fallback_b/test_feature.py", "VALUE = 2\n")
        self.commit_all("co-edit central files")
        self.add_file("README.md", "# unrelated documentation edit\n")
        self.commit_all("unrelated newer change")

        result, document = self.run_json("--only", "shared-files")

        self.assertEqual(result.returncode, 1, output(result))
        check = self.check_by_id(document, "shared-files")
        layers = {row["name"]: row["checks"] for row in report_rows(document, "layers")}
        self.assertIn("shared-files", report_array(layers, "architecture"))
        finding, = report_rows(check, "findings")
        self.assertEqual(finding["subject"], "central/wiring.py:shared-file")
        self.assertEqual(finding["value"], 4)
        self.assertEqual(report_value(finding, "measurement", "threshold"), 4)
        self.assertEqual(report_value(finding, "measurement", "modules"), [
            "declared", "fallback_a", "fallback_b", "fallback_c",
        ])
        self.assertIn("registration beside each module", report_text(finding, "location"))

        self.write_config(self.read_file("quality-gate.toml").replace(
            "window = 2", 'window = 2\nbaseline = "shared.toml"',
        ))
        self.add_file("shared.toml", baseline_text(
            [{"subject": finding["subject"], "bound": 4, "reason": "fixture debt"}],
            check="shared-files", metric_version="shared-files/1",
        ))
        accepted, document = self.run_json("--only", "shared-files")
        self.assertEqual(accepted.returncode, 0, output(accepted))
        self.assertTrue(self.check_by_id(document, "shared-files")["satisfied"])

    def test_sweep_cutoff_excludes_only_commits_above_it(self) -> None:
        config = BASE_CONFIG + _CHECK + "window = 2\nmodules = 4\n"
        self.write_config(config + "sweep = 8\n")
        self.commit_all("fixture setup")
        self.add_file("central/wiring.py", "VALUE = 1\n")
        self.commit_all("add wiring")
        self.add_file("central/wiring.py", "VALUE = 2\n")
        for module in range(8):
            self.add_file(f"sweep_{module}/test_feature.py", "VALUE = 1\n")
        self.commit_all("edit nine modules")

        excluded, document = self.run_json("--only", "shared-files")
        self.assertEqual(excluded.returncode, 0, output(excluded))
        self.assertEqual(report_rows(self.check_by_id(document, "shared-files"), "findings"), [])
        self.assertEqual(report_value(document, "layer_order", "status"), "pass")

        self.write_config(config + "sweep = 9\n")
        included, document = self.run_json("--only", "shared-files")
        self.assertEqual(included.returncode, 1, output(included))
        finding, = report_rows(self.check_by_id(document, "shared-files"), "findings")
        self.assertEqual(finding["subject"], "central/wiring.py:shared-file")
        self.assertEqual(finding["value"], 8)

    def test_sweeps_leave_room_for_focused_commits_and_are_reported(self) -> None:
        self.write_config(BASE_CONFIG + _CHECK + "window = 2\nmodules = 4\nsweep = 8\n")
        self.commit_all("fixture setup")
        sweep = tuple(f"sweep_{module}" for module in range(8))
        for revision, modules in enumerate((
            sweep, ("focused_0", "focused_1"), sweep, ("focused_2", "focused_3"),
        )):
            self.add_file("central/wiring.py", f"VALUE = {revision}\n")
            for module in modules:
                self.add_file(f"{module}/test_feature.py", f"VALUE = {revision}\n")
            self.commit_all(f"edit revision {revision}")

        result, document = self.run_json("--only", "shared-files")

        self.assertEqual(result.returncode, 1, output(result))
        finding, = report_rows(self.check_by_id(document, "shared-files"), "findings")
        self.assertEqual(finding["subject"], "central/wiring.py:shared-file")
        self.assertEqual(finding["value"], 4)
        self.assertIn("1 sweep skipped", report_text(finding, "location"))
        self.assertEqual(report_value(finding, "measurement", "sweeps_skipped"), 1)
        self.assertEqual(report_value(finding, "measurement", "modules"), [
            "focused_0", "focused_1", "focused_2", "focused_3",
        ])

    def test_window_modules_and_sweep_are_required(self) -> None:
        self.commit_all("fixture setup")
        for missing, configured in (
            ("window", "modules = 4\nsweep = 8"),
            ("modules", "window = 2\nsweep = 8"),
            ("sweep", "window = 2\nmodules = 4"),
        ):
            with self.subTest(missing=missing):
                self.write_config(BASE_CONFIG + _CHECK + configured + "\n")

                result = self.run_qg("check", "--only", "shared-files")

                self.assertEqual(result.returncode, 2, output(result))
                self.assertRegex(result.stderr, rf"checks\.shared-files\.{missing}: .*missing")

    def test_committed_policy_requires_sweep(self) -> None:
        config = BASE_CONFIG + _CHECK + "window = 2\nmodules = 4\n"
        self.write_config(config)
        self.commit_all("policy without sweep")
        self.write_config(config + "sweep = 8\n")

        result = self.run_qg("debt", "--revision", "HEAD")

        self.assertEqual(result.returncode, 2, output(result))
        self.assertRegex(result.stderr, r"checks\.shared-files\.sweep: .*missing")

    def test_sweep_must_be_an_integer_greater_than_modules(self) -> None:
        for sweep, expected in (
            ("4", "an integer >= 5"), ("3", "an integer >= 5"), ("0", "an integer >= 5"),
            ("-1", "an integer >= 5"), ("8.0", "an integer"), ("true", "an integer"),
            ('"8"', "an integer"),
        ):
            with self.subTest(sweep=sweep):
                self.write_config(BASE_CONFIG + _CHECK + f"window = 2\nmodules = 4\nsweep = {sweep}\n")

                result = self.run_qg("check", "--only", "shared-files")

                self.assertEqual(result.returncode, 2, output(result))
                self.assertIn(f"checks.shared-files.sweep: expected {expected},", result.stderr)
