"""Verify the scanner receives and reports the intended repository inputs."""
from __future__ import annotations

import contextlib
import hashlib
import io
import json
import os
import random
import signal
import socket
import string
import subprocess
import sys
from dataclasses import replace
from pathlib import Path
from typing import Unpack, override
from unittest import mock

from support import (
    BASE_CONFIG,
    GATE,
    DrivenClock,
    RunOptions,
    SharedRepoCase,
    report_rows,
    report_text,
)
from support import SECRETS_CHECK as DECLARATION

from quality_gate import adapters, checks, files as inventory, runner, secrets, tools
from quality_gate.adapters import load_config
from quality_gate.gate_result import CheckResult

__all__ = ()

DIGEST_FIELDS = """
[[checks.secrets.digest_fields]]
paths = ["records/*.json"]
pointer = ["record", "tokens_sha256"]
algorithm = "sha256"
writer = "fixture publisher"
reason = "The fixture publisher hashes the source bytes."
"""

BLOCK_INTERNET = """
import ctypes
import os
import socket
import sys

class Argument(ctypes.Structure):
    _fields_ = [("arg", ctypes.c_uint), ("op", ctypes.c_int),
                ("datum_a", ctypes.c_uint64), ("datum_b", ctypes.c_uint64)]

seccomp = ctypes.CDLL("libseccomp.so.2")
seccomp.seccomp_init.argtypes = [ctypes.c_uint32]
seccomp.seccomp_init.restype = ctypes.c_void_p
seccomp.seccomp_rule_add_array.argtypes = [
    ctypes.c_void_p, ctypes.c_uint32, ctypes.c_int, ctypes.c_uint, ctypes.POINTER(Argument),
]
seccomp.seccomp_syscall_resolve_name.argtypes = [ctypes.c_char_p]
seccomp.seccomp_load.argtypes = [ctypes.c_void_p]
filter_context = seccomp.seccomp_init(0x7fff0000)
assert filter_context
syscall = seccomp.seccomp_syscall_resolve_name(b"socket")
assert syscall >= 0
for family in (socket.AF_INET, socket.AF_INET6):
    comparison = Argument(0, 4, family, 0)
    assert seccomp.seccomp_rule_add_array(filter_context, 0x80000000, syscall, 1, comparison) == 0
assert seccomp.seccomp_load(filter_context) == 0
os.execv(sys.argv[1], sys.argv[1:])
"""


def _synthetic_credential() -> str:
    rng = random.Random(42)
    return "ghp_" + "".join(rng.choices(string.ascii_letters + string.digits, k=36))


class SecretsTests(SharedRepoCase):
    _scanner: Path | None

    @classmethod
    @override
    def setUpClass(cls) -> None:
        super().setUpClass()
        cls._scanner = None

    @override
    def _seed_repo(self) -> None:
        super()._seed_repo()
        self.write_config(BASE_CONFIG + DECLARATION)

    @override
    def setUp(self) -> None:
        super().setUp()
        self.evidence = self.base / "evidence"
        self.evidence.mkdir()

    def test_sha256_provenance_is_an_unknown_key(self) -> None:
        self.write_config(BASE_CONFIG + DECLARATION + "sha256_provenance = []\n")
        result = self.run_qg("standard")
        self.assertEqual(result.returncode, 2, result.stderr)
        self.assertIn("checks.secrets.sha256_provenance: unknown key", result.stderr)

    def test_removed_public_prover_keys_are_policy_usage_errors(self) -> None:
        for key in (
            "public_vocabulary",
            "public_hardware_model_v1",
            "public_git_revision_v1",
        ):
            with self.subTest(key=key):
                self.write_config(BASE_CONFIG + DECLARATION + f"{key} = []\n")
                result = self.run_qg_process("check", "--only", "secrets", "--json")
                self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
                report = self.parse_json(result)
                self.assertEqual(report["decision"], "error")
                self.assertRegex(
                    report_text(report, "error"), rf"checks\.secrets\.{key}: unknown key"
                )

    def _require_scanner(self) -> Path:
        cache = tools.tool_cache_dir().resolve()
        self.enterContext(tools.tool_cache_override(cache))
        cls = type(self)
        if cls._scanner is None:
            cls._scanner = tools.tool_binary("betterleaks").resolve()
        return cls._scanner

    def test_a_digest_fields_declaration_is_refused_by_name(self) -> None:
        self.write_config(BASE_CONFIG + DECLARATION + DIGEST_FIELDS)
        result, document = self.run_json("--only", "secrets")
        self.assertEqual(result.returncode, 2, result.stderr)
        self.assertEqual(document["decision"], "error")
        self.assertIn("checks.secrets.digest_fields: unknown key", report_text(document, "error"))

    def _check(self) -> tuple[CheckResult, str, str]:
        result, stdout, stderr = self._check_bytes()
        return result, stdout, stderr.decode("utf-8")

    @staticmethod
    def _subjects(result: CheckResult) -> list[str]:
        return [str(item["subject"]) for item in result.finding_documents()]

    def _check_bytes(self) -> tuple[CheckResult, str, bytes]:
        config = load_config(self.repo)
        files, classes, _violations = inventory.Inventory(self.repo, config).classify()
        stdout, stderr = io.StringIO(), io.BytesIO()
        stream = io.TextIOWrapper(stderr, encoding="utf-8", write_through=True)
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stream):
            result = checks._run_check(
                config.checks["secrets"],
                workspace=checks._CheckWorkspace(
                    root=self.repo, config=config, files=files, classes=classes
                ),
                destination=checks._CheckDestination(prefix="check: secrets", evidence_dir=self.evidence),
            )
        return result, stdout.getvalue(), stderr.getvalue()

    def _plant(self, path: str, suffix: str = "") -> str:
        credential = _synthetic_credential()
        self.add_file(path, f'ordinary text\ntoken = "{credential}"{suffix}\n')
        return credential

    def test_unstaged_credential_in_committed_file_fails_without_value(self) -> None:
        self._require_scanner()
        self.add_file("nested/settings.txt", "ordinary text\n")
        self.commit_all()
        credential = self._plant("nested/settings.txt")
        self.assertEqual(self.git("diff", "--cached", "--name-only").stdout, "")

        result, stdout, stderr = self._check()
        self.assertEqual(result.outcome, "fail", stderr)
        self.assertFalse(result.is_satisfied())
        finding, = result.finding_documents()
        self.assertEqual(finding["subject"], "path: 'nested/settings.txt'")
        self.assertEqual(finding["line"], 2)
        self.assertEqual(finding["code"], "github-pat")
        self.assertEqual((stdout, stderr), ("", ""))
        self.assertNotIn(credential, stdout + stderr + json.dumps(result.to_json()))

    def test_stageable_credential_fails_with_candidate_controls_disabled(self) -> None:
        self._require_scanner()
        self.add_file(".betterleaks.toml", "invalid scanner config\n")
        self._plant("new.txt", " # betterleaks:allow")
        self.assertIn("?? new.txt", self.git("status", "--short").stdout)

        for name in (".betterleaksignore", ".gitleaksignore"):
            with self.subTest(name=name):
                ignore_file = self.add_file(name, "new.txt:github-pat:2\n")
                try:
                    result, _, stderr = self._check()
                    self.assertEqual(result.outcome, "fail", stderr)
                    self.assertEqual(stderr, "")
                    self.assertIn("path: 'new.txt'", self._subjects(result))
                finally:
                    ignore_file.unlink()


    def test_root_scanner_ignore_file_reports_its_own_credential(self) -> None:
        self._require_scanner()
        for name in (".betterleaksignore", ".gitleaksignore"):
            with self.subTest(name=name):
                credential = _synthetic_credential()
                ignore_file = self.add_file(name, f'{name}:github-pat:2\ntoken = "{credential}"\n')
                try:
                    result, _, stderr = self._check()
                    self.assertEqual(result.outcome, "fail", stderr)
                    self.assertEqual(stderr, "")
                    self.assertIn(f"path: {name!r}", self._subjects(result))
                finally:
                    ignore_file.unlink()

    def test_force_added_file_named_by_gitignore_is_scanned(self) -> None:
        self._require_scanner()
        path = "ignored.txt"
        self.add_file(".gitignore", f"{path}\n")
        self._plant(path)
        self.git("add", "--force", "--", path)
        self.commit_all()

        result, _, stderr = self._check()
        self.assertEqual(result.outcome, "fail", stderr)
        self.assertEqual(stderr, "")
        self.assertIn(f"path: {path!r}", self._subjects(result))


    def test_fresh_gate_process_does_not_import_the_candidate_package(self) -> None:
        binary = self._require_scanner()
        marker = self.base / "candidate-imported"
        self.add_file("quality_gate/__init__.py", f"open({str(marker)!r}, 'w').close()\n")
        self.add_file("quality_gate/secrets.py", f"open({str(marker)!r}, 'w').close()\n")
        self._plant("new.md")

        completed = self.run_qg_process(
            "--tools-dir", str(binary.parent.parent), "check", "--only", "secrets", "--json",
            cwd=self.repo,
        )
        self.assertEqual(completed.returncode, 1, completed.stderr)
        self.assertIn("path: 'new.md'", completed.stderr)
        self.assertFalse(marker.exists())

    def test_gitignored_file_is_not_scanned_in_clean_tree(self) -> None:
        self._require_scanner()
        self.add_file(".gitignore", "private.txt\n")
        self.commit_all()
        self._plant("private.txt")
        self.assertEqual(self.git("status", "--short").stdout, "")

        result, _, stderr = self._check()
        self.assertEqual(result.outcome, "pass", stderr)
        self.assertNotIn("private.txt", stderr)

    def test_missing_and_wrong_hash_scanner_are_unsupported(self) -> None:
        cache = self.base / "tools"
        with tools.tool_cache_override(cache):
            result, _, stderr = self._check()
            self.assertEqual(result.outcome, "unsupported", stderr)
            self.assertEqual(stderr, "")
            self.assertIn("is not installed", str(result.reason))
            binary = tools._tool_binary(tools.load_tools(GATE / "tools.lock.toml")["betterleaks"], cache)
            binary.parent.mkdir(parents=True)
            binary.write_text("wrong payload", encoding="utf-8")
            result, _, stderr = self._check()
            self.assertEqual(result.outcome, "unsupported", stderr)
            self.assertEqual(stderr, "")
            self.assertIn("payload digest mismatch", str(result.reason))

    def test_verified_scanner_runs_from_a_relative_cache(self) -> None:
        binary = self._require_scanner()
        relative_cache = os.path.relpath(binary.parent.parent)
        with tools.tool_cache_override(relative_cache):
            result, _, stderr = self._check()
        self.assertEqual(result.outcome, "pass", stderr)
        argv = result.diagnostics.argv
        assert argv is not None
        self.assertEqual(Path(argv[0]), binary)

    def test_verified_scanner_runs_offline(self) -> None:
        binary = self._require_scanner()
        self._plant("settings.txt")
        blocker = [sys.executable, "-I", "-c", BLOCK_INTERNET]
        for family in (socket.AF_INET, socket.AF_INET6):
            command = [*blocker, sys.executable, "-I", "-c", f"import socket; socket.socket({int(family)})"]
            self.assertEqual(subprocess.run(command, cwd=self.base, check=False).returncode, -signal.SIGSYS)

        def offline_run(argv: list[str] | tuple[str, ...], **options: Unpack[RunOptions]) -> runner.RunResult:
            self.assertEqual(Path(argv[0]), binary)
            self.assertIn("--validation=false", argv)
            self.assertEqual(
                [arg for arg in argv if "update" in arg and arg.startswith("--")], [],
            )
            child = runner.run([*blocker, *argv], **options)
            self.assertEqual(child.returncode, 3, child.combined_text)
            return child

        with mock.patch.object(secrets, "run", side_effect=offline_run) as launch:
            result, _, stderr = self._check()
        self.assertEqual(result.outcome, "fail", stderr)
        self.assertEqual(stderr, "")
        finding, = result.finding_documents()
        self.assertEqual(finding["code"], "github-pat")
        launch.assert_called_once()

    def test_invalid_utf8_filename_fails_under_its_recovered_name(self) -> None:
        self._require_scanner()
        self._plant(os.fsdecode(b"nested/settings-\xff.txt"))
        result, _, stderr = self._check()
        self.assertEqual(result.outcome, "fail", stderr)
        self.assertEqual(stderr, "")
        self.assertIn("path: 'nested/settings-\\udcff.txt'", self._subjects(result))

    def test_unresolved_findings_name_non_utf8_paths_apart(self) -> None:
        self._require_scanner()
        names = (os.fsdecode(b"nested/settings-\xff.txt"), os.fsdecode(b"nested/settings-\xfe.txt"))
        for name in names:
            self._plant(name)
        self.commit_all()
        result, _, stderr = self._check()
        self.assertEqual(result.outcome, "fail", stderr)
        self.assertEqual(stderr, "")
        subjects = self._subjects(result)
        for name in names:
            self.assertIn(repr(name), "".join(subjects))
        candidates = "path candidates: 'nested/settings-\\udcfe.txt', 'nested/settings-\\udcff.txt'"
        self.assertEqual(subjects.count(candidates), 2)

    def test_truncated_utf8_name_is_recovered(self) -> None:
        self._require_scanner()
        for raw in (b"nested/truncated-\xe2\x82.txt", b"nested/adjacent-\xff\xfe.txt"):
            name = os.fsdecode(raw)
            with self.subTest(name=name):
                self._plant(name)
                self.commit_all()
                result, _, stderr = self._check()
                self.assertEqual(result.outcome, "fail", stderr)
                self.assertEqual(stderr, "")
                self.assertIn(f"path: {name!r}", self._subjects(result))

    def test_path_label_recovers_each_selected_name_once(self) -> None:
        cases = (
            ("plain path", ("nested/plain.txt",), "nested/plain.txt", "path: 'nested/plain.txt'"),
            (
                "recovered match", ("nested/run-\udcfe\udcff.txt",), "nested/run-\ufffd.txt",
                "path: 'nested/run-\\udcfe\\udcff.txt'",
            ),
            (
                "several candidates", ("nested/settings-\udcff.txt", "nested/settings-\udcfe.txt"),
                "nested/settings-\ufffd.txt",
                "path candidates: 'nested/settings-\\udcfe.txt', 'nested/settings-\\udcff.txt'",
            ),
            (
                "no match", ("nested/other.txt",), "nested/settings-\ufffd.txt",
                "path: 'nested/settings-\ufffd.txt'",
            ),
        )
        for case, selected, reported, expected in cases:
            with self.subTest(case):
                self.assertEqual(secrets._PathNames.of(selected).label(reported), expected)

    def test_budget_termination_removes_copied_input(self) -> None:
        self.add_file("nested/settings.txt", "ordinary text\n")
        copied = self.base / "copied"
        binary = self.base / "scanner"
        binary.write_text(
            f"#!{sys.executable}\n"
            "from pathlib import Path\n"
            "import time\n"
            f"assert Path.cwd().parent == Path({str(self.evidence)!r})\n"
            "assert Path('nested/settings.txt').read_text() == 'ordinary text\\n'\n"
            f"Path({str(copied)!r}).touch()\n"
            "time.sleep(60)\n",
            encoding="utf-8",
        )
        binary.chmod(0o755)
        with (
            DrivenClock((copied.exists, 1.0)).driving(),
            mock.patch.object(secrets, "tool_binary", return_value=binary),
            mock.patch.object(secrets, "CHECK_BUDGET_SECONDS", 1),
        ):
            result, _, stderr = self._check()
        self.assertEqual(result.execution, "budget", stderr)
        self.assertTrue(copied.is_file())
        self.assertEqual(list(self.evidence.iterdir()), [])

    def test_snapshot_error_fails_without_launching_scanner(self) -> None:
        self.add_file("settings.txt", "ordinary text\n")
        self.commit_all()
        target = self.repo / "settings.txt"
        target.unlink()
        os.mkfifo(target)
        config = load_config(self.repo)
        context = adapters.AdapterContext(
            self.repo, config, config.checks["secrets"], ["settings.txt"], {"settings.txt": "config"},
            "check: secrets", {}, self.evidence, language_drivers=adapters.language_drivers(),
            inventory_files=["settings.txt"],
        )
        stderr = io.StringIO()
        with mock.patch.object(secrets, "tool_binary", return_value=Path(sys.executable)), mock.patch.object(
            secrets, "run",
        ) as launch, contextlib.redirect_stderr(stderr):
            result = secrets._run_secrets(context)
        self.assertEqual(result.outcome, "error", stderr.getvalue())
        self.assertEqual(stderr.getvalue(), "")
        self.assertIn("settings.txt: expected a regular file or symlink", str(result.reason))
        self.assertEqual(list(self.evidence.iterdir()), [])
        launch.assert_not_called()

    def test_single_scan_reports_a_finding_in_a_dot_directory(self) -> None:
        self._require_scanner()
        credential = self._plant(".hidden/secret.txt")
        self.add_file("notes.txt", "ordinary text\n")
        with mock.patch.object(secrets, "run", wraps=runner.run) as launch:
            result, _, stderr = self._check()
        targets = [call.args[0][call.args[0].index("--") + 1:] for call in launch.call_args_list]
        self.assertEqual(targets, [["."]])
        self.assertEqual(result.outcome, "fail", stderr)
        finding, = result.finding_documents()
        self.assertEqual(finding["subject"], "path: '.hidden/secret.txt'")
        self.assertEqual(finding["code"], "github-pat")
        self.assertEqual(stderr, "")
        self.assertNotIn(credential, stderr)

    def test_structured_report_must_be_complete_and_consistent(self) -> None:
        for code, report, truncated in (
            (0, b"bad", False),
            (3, b"[]", False),
            (0, b"[{}]", False),
            (3, b"[{}]", False),
            (1, b"[]", False),
            (0, b"[]", True),
        ):
            with self.subTest(code=code, report=report, truncated=truncated):
                child = runner.RunResult((), "completed", code, stdout=report, output_truncated=truncated)
                with self.assertRaisesRegex(ValueError, "Betterleaks"):
                    secrets._report(child)

    def test_structured_report_names_wrong_type_start_line(self) -> None:
        report = [
            dict(File="report.json", RuleID="generic-api-key", StartLine="1",
                 EndLine=1, StartColumn=1, EndColumn=2),
        ]
        child = runner.RunResult((), "completed", 3, stdout=json.dumps(report).encode())
        with self.assertRaisesRegex(ValueError, "^Betterleaks report has invalid StartLine$"):
            secrets._report(child)

    def test_interrupted_verified_scan_discards_child_output(self) -> None:
        child = runner.RunResult(
            (), "budget", None, stdout=b"incomplete report", stderr=b"scanner output",
            output_tail=b"scanner output", output_bytes=31,
        )
        with (
            mock.patch.object(secrets, "tool_binary", return_value=Path(sys.executable)),
            mock.patch.object(secrets, "run", return_value=child) as launch,
        ):
            result, stdout, stderr = self._check()
        self.assertEqual(result.execution, "budget")
        self.assertEqual(result.diagnostics, replace(child, stdout=b"", stderr=b"", output_tail=b"",
                                                      output_bytes=0).diagnostics())
        self.assertNotIn("incomplete report", stdout + stderr)
        self.assertNotIn("scanner output", stdout + stderr)
        self.assertEqual((result.findings, result.measurement), ([], {}))
        launch.assert_called_once()

    def test_a_tracked_file_digest_is_reported_with_checksum_guidance(self) -> None:
        binary = self._require_scanner()
        payload = b"synthetic tracked bytes whose digest is public\x00"
        digest = hashlib.sha256(payload).hexdigest()
        self.add_file("tests/pack.raw", payload)
        self.add_file("report.json", json.dumps({"tokens_sha256": digest}) + "\n")
        self.commit_all()
        result = self.run_qg(
            "--tools-dir", str(binary.parent.parent), "check", "--json", "--only", "secrets",
        )
        self.assertEqual(result.returncode, 1, result.stderr)
        check = self.check_by_id(self.parse_json(result), "secrets")
        self.assertEqual(check["outcome"], "fail")
        self.assertEqual(check["measurement"], {})
        finding, = report_rows(check, "findings")
        self.assertEqual(finding["subject"], "path: 'report.json'")
        self.assertEqual(finding["rule"], "secrets/secret")
        self.assertIs(finding["blocking"], expr2=True)
        self.assertRegex(result.stderr, r"RuleID: +generic-api-key\b")
        self.assertIn("Verify each pinned download against its digest in the lock file.", result.stderr)
        self.assertIn("the scanner cannot tell a checksum from a credential", result.stderr)
        self.assertIn("Declaring a reported digest public to excuse a finding.", result.stderr)
        self.assertIn("Delete a reported digest from tracked content.", result.stderr)
        self.assertNotIn(digest, result.stdout + result.stderr)

    def test_work_rules_distinguish_lock_digests_from_matches(self) -> None:
        rules = (Path(__file__).resolve().parents[1] / "AGENTS.md").read_text()
        self.assertIn("Check lock digests. Remove matches.", rules)

    def test_decisions_distinguish_lock_digests_from_matches(self) -> None:
        decisions = (Path(__file__).resolve().parents[1] / "agent/decisions.md").read_text()
        self.assertIn("Keep lock digests to verify downloads. Remove every scanner match.", decisions)
