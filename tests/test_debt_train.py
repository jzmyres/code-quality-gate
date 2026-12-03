"""Exercise the documented train procedure on independent fixture commits."""
from __future__ import annotations

import json
from pathlib import Path
import shlex
import subprocess

from support import BASE_CONFIG, _add_check_to_class, output, report_rows, report_text
from support_trust import TrustCase

__all__ = ()

_TRAIN_CHECKS = """
[checks.chars]
adapter = "source_chars"
tier = 1
enforcement = "enforced"

[checks.module-tree]
adapter = "module_tree"
tier = 1
enforcement = "enforced"
"""

_README = Path(__file__).resolve().parents[1] / "README.md"


class DebtTrainTests(TrustCase):
    def setUp(self) -> None:
        super().setUp()
        config = _add_check_to_class(BASE_CONFIG, "python", "chars")
        self.write_config(_add_check_to_class(config, "python", "module-tree") + _TRAIN_CHECKS)
        self.add_file("a.py", "value = 0\n")
        self.add_file("b.py", "value = 0\n")

    def packet(self, path: str, text: str | bytes) -> str:
        self.git("switch", "--detach", self.admitted)
        self.add_file(path, text)
        self.commit_all(f"Packet for {path}")
        return self.git("rev-parse", "HEAD").stdout.strip()

    def freeze_base(self) -> str:
        trusted = self.directory_revision()
        self.admitted = self.git("rev-parse", "HEAD").stdout.strip()
        return trusted

    def compose(self, *packets: str) -> str:
        self.git("switch", "--detach", self.admitted)
        for packet in packets:
            self.git("cherry-pick", packet)
        return self.git("rev-parse", "HEAD").stdout.strip()

    def preflight(
        self, trusted: str, *checks: str,
    ) -> tuple[subprocess.CompletedProcess[str], dict[str, object]]:
        return self.documented_run("preflight", trusted, "--only", *checks)

    def documented_run(
        self, phase: str, trusted: str, *flags: str,
    ) -> tuple[subprocess.CompletedProcess[str], dict[str, object]]:
        args = self.documented_args(
            ("python3", "-I", "qg.py", phase), {"TRUSTED": trusted, "BASE": self.admitted},
        )
        result = self.run_qg(phase, *args, *flags)
        return result, self.parse_json(result)

    def documented_args(self, command: tuple[str, ...], substitutions: dict[str, str]) -> list[str]:
        _, _, session = _README.read_text(encoding="utf-8").partition("### Debt-cleanup session\n")
        instructions, _, _ = session.partition("\n### ")
        prefix = " ".join(command) + " "
        commands = [line.strip() for line in instructions.splitlines() if line.strip().startswith(prefix)]
        self.assertEqual(len(commands), 1, f"expected one documented {command[-1]} command")
        return [substitutions.get(arg, arg) for arg in shlex.split(commands[0])[len(command):]]

    def test_failed_packet_remains_outside_the_train(self) -> None:
        trusted = self.freeze_base()
        failed = self.packet("a.py", b"value = '\x1b'\n")
        rejected, report = self.preflight(trusted, "chars")
        self.assertEqual(rejected.returncode, 1, output(rejected))
        self.assertEqual(report["revision"], failed)
        finding, = report_rows(self.check_by_id(report, "chars"), "findings")
        self.assertEqual(finding["subject"], "a.py:U+001B")

        safe = self.packet("b.py", "value = 2\n")
        composed = self.compose(safe)
        result, report = self.preflight(trusted, "chars")
        self.assertEqual(result.returncode, 0, output(result))
        self.assertEqual(report["revision"], composed)
        changed = self.git("diff", "--name-only", self.admitted, composed).stdout.splitlines()
        self.assertEqual(changed, ["b.py"])

    def test_conflicting_packet_is_deferred_without_changing_the_first_pick(self) -> None:
        trusted = self.freeze_base()
        first = self.packet("a.py", "value = 1\n")
        first_check, _ = self.preflight(trusted, "chars", "module-tree")
        self.assertEqual(first_check.returncode, 0, output(first_check))
        self.packet("notes.md", "The deferred packet starts with an independent commit.\n")
        self.add_file("a.py", "value = 2\n")
        self.commit_all("Follow with a conflicting edit")
        second = self.git("rev-parse", "HEAD").stdout.strip()
        result, report = self.preflight(trusted, "chars", "module-tree")
        self.assertEqual(result.returncode, 0, output(result))
        self.assertEqual(report["revision"], second)
        composed = self.compose(first)
        revisions = f"{self.admitted}..{second}"
        pick = self.documented_args(("git", "cherry-pick"), {"BASE..PACKET_HEAD": revisions})
        with self.assertRaises(subprocess.CalledProcessError):
            self.git("cherry-pick", *pick)
        self.assertEqual(self.git("rev-parse", "CHERRY_PICK_HEAD").stdout.strip(), second)
        self.assertIn("notes.md", self.git("ls-tree", "--name-only", "HEAD").stdout.splitlines())
        self.git("cherry-pick", "--abort")
        self.assertEqual(self.git("rev-parse", "HEAD").stdout.strip(), composed)
        self.assertNotIn("notes.md", self.git("ls-tree", "--name-only", "HEAD").stdout.splitlines())
        self.assertEqual(self.git("show", f"{second}:a.py").stdout, "value = 2\n")

    def test_composed_preflight_detects_cycle_between_individually_passing_packets(self) -> None:
        trusted = self.freeze_base()
        first = self.packet("a.py", "import b\n")
        result, report = self.preflight(trusted, "chars", "module-tree")
        self.assertEqual(result.returncode, 0, output(result))
        self.assertEqual(report["revision"], first)

        second = self.packet("b.py", "import a\n")
        result, report = self.preflight(trusted, "chars", "module-tree")
        self.assertEqual(result.returncode, 0, output(result))
        self.assertEqual(report["revision"], second)

        candidate = self.compose(first, second)
        result, report = self.preflight(trusted, "chars", "module-tree")
        self.assertEqual(result.returncode, 1, output(result))
        self.assertEqual(report["revision"], candidate)
        self.assertEqual(self.check_by_id(report, "module-tree")["outcome"], "fail")
        self.assertEqual(self.git("rev-parse", "main").stdout.strip(), self.admitted)

    def test_judged_finding_attributes_both_cycle_packets_and_rejudges_the_rest(self) -> None:
        self.add_file("old-notes.md", "A separate documentation change.\n")
        trusted = self.freeze_base()
        first = self.packet("a.py", "import b\n")
        second = self.packet("b.py", "import a\n")
        self.git("switch", "--detach", self.admitted)
        self.git("mv", "old-notes.md", "notes.md")
        self.commit_all("Rename documentation")
        independent = self.git("rev-parse", "HEAD").stdout.strip()
        candidate = self.compose(first, second, independent)
        result, report = self.preflight(trusted, "chars")
        self.assertEqual(result.returncode, 0, output(result))
        self.assertEqual(report["decision"], "partial")

        judged, verdict = self.documented_run("check", trusted)
        self.assertEqual(judged.returncode, 1, output(judged))
        self.assertEqual(verdict["revision"], candidate)
        self.assertEqual(verdict["decision"], "rejected")
        check = self.check_by_id(verdict, "module-tree")
        findings = report_rows(check, "findings")
        footprints = {
            packet: set(self.git("diff", "--no-renames", "--name-only", "-z", self.admitted, packet)
                        .stdout.rstrip("\0").split("\0"))
            for packet in (first, second, independent)
        }
        self.assertEqual(footprints[independent], {"old-notes.md", "notes.md"})
        implicated = set()
        for finding in findings:
            paths = {report_text(location, "path") for location in report_rows(finding, "locations")}
            matching = {packet for packet, paths_changed in footprints.items() if paths & paths_changed}
            self.assertTrue(matching, finding)
            implicated.update(matching)
        self.assertEqual(implicated, {first, second})

        replacement = self.compose(independent)
        prechecked, report = self.preflight(trusted, "chars", "module-tree")
        self.assertEqual(prechecked.returncode, 0, output(prechecked))
        self.assertEqual(report["revision"], replacement)
        final, verdict = self.documented_run("check", trusted)
        self.assertEqual(final.returncode, 0, output(final))
        self.assertEqual(verdict["revision"], replacement)
        self.assertEqual(verdict["decision"], "accepted")

    def test_pathless_judged_failure_leaves_all_packets_unadmitted(self) -> None:
        policy = self.config_path.read_text(encoding="utf-8")
        smoke = 'from pathlib import Path; assert not Path("flag.md").exists(); print(1)'
        source = 'run = ["python3", "-c", "print(1)"]'
        self.write_config(policy.replace(source, f'run = ["python3", "-c", {json.dumps(smoke)}]'))
        trusted = self.freeze_base()
        packet = self.packet("flag.md", "Activate the fixture failure.\n")
        candidate = self.compose(packet)
        result, report = self.preflight(trusted, "chars", "module-tree")
        self.assertEqual(result.returncode, 0, output(result))
        self.assertEqual(report["decision"], "partial")

        judged, verdict = self.documented_run("check", trusted)
        self.assertEqual(judged.returncode, 1, output(judged))
        self.assertEqual(verdict["revision"], candidate)
        self.assertEqual(verdict["decision"], "rejected")
        failure = self.check_by_id(verdict, "smoke")
        self.assertFalse(failure["satisfied"])
        self.assertFalse(any(row.get("locations") for row in report_rows(failure, "findings")))
        self.assertEqual(self.git("rev-parse", "main").stdout.strip(), self.admitted)
