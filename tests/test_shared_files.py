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

    def test_window_and_module_threshold_are_both_required(self) -> None:
        for missing, configured in (("window", "modules = 4"), ("modules", "window = 2")):
            with self.subTest(missing=missing):
                self.write_config(BASE_CONFIG + _CHECK + configured + "\n")

                result = self.run_qg("check", "--only", "shared-files")

                self.assertEqual(result.returncode, 2, output(result))
                self.assertRegex(result.stderr, rf"checks\.shared-files\.{missing}: .*missing")
