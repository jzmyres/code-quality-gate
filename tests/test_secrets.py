"""Verify the scanner receives and reports the intended repository inputs."""
from __future__ import annotations

import ast
import base64
import contextlib
import gzip
import hashlib
import io
import json
import os
import random
import signal
import socket
import string
import struct
import subprocess
import sys
import time
import warnings
from collections.abc import Callable, Mapping, Sequence
from dataclasses import replace
from functools import partial
from pathlib import Path
from typing import Unpack
from unittest import mock

from support import (
    BASE_CONFIG,
    GATE,
    RunOptions,
    SharedRepoCase,
    report_object,
    report_rows,
    report_text,
    report_value,
)
from support import SECRETS_CHECK as DECLARATION

from quality_gate import adapters, checks, digest_fields, files, runner, secrets, tools
from quality_gate.adapters import load_config
from quality_gate.gate_result import CheckResult
from quality_gate.policy import ConfigError

__all__ = ()

DIGEST_FIELDS = """
[[rule]]
pattern = "records/*.json*"
class = "config"
reason = "synthetic record fixture"

[[rule]]
pattern = "records/*.yaml"
class = "config"
reason = "synthetic record fixture"

[[checks.secrets.digest_fields]]
paths = ["records/*.json", "records/*.json.gz", "records/*.yaml", "records/*.toml"]
pointer = ["record", "tokens_sha256"]
algorithm = "sha256"
writer = "fixture publisher"
reason = "The fixture publisher hashes the source bytes."

[[checks.secrets.digest_fields]]
paths = ["*.py"]
pointer = ["FIXTURE", "tokens_sha256"]
algorithm = "sha256"
writer = "fixture publisher"
reason = "The fixture publisher pins the source bytes."
"""

PRUNABLE_CHARS = """
[checks.chars]
adapter = "source_chars"
tier = 1
enforcement = "enforced"
baseline = "chars.toml"
"""

TRACKED_PAYLOAD = b"synthetic tracked bytes whose digest is public\x00"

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


def _synthetic_credential(seed: int = 42) -> str:
    rng = random.Random(seed)
    return "ghp_" + "".join(rng.choices(string.ascii_letters + string.digits, k=36))


def _fragmented_record(fields: bytes) -> bytes:
    head, tail = b'{"padding":"', b'",\n'
    padding = b"a" * (124_800 - len(head + tail))
    return head + padding + tail + b" " * 300 + fields + b"\n}\n"


TWIN_FRAGMENT_BYTES = 125_000

TWIN_GZIP_FRAGMENT_BYTES = 111_016

TWIN_PAYLOADS = (b"synthetic twin payload 2\x00", b"synthetic twin payload 35\x00")


def _twin_slot_record(first: str, second: str, fragment: int = TWIN_FRAGMENT_BYTES) -> bytes:
    head = '{"a":{"tokens_sha256":"' + first + '"},"padding":"'
    tail = '","b":{"tokens_sha256":"' + second + '"}}'
    padding = fragment + head.index("tokens") - len(head) - tail.index("tokens")
    return (head + "a" * padding + tail).encode()


def _synthetic_row(path: str, match: str, start: int, width: int) -> dict[str, object]:
    row: dict[str, object] = dict.fromkeys(secrets._RAW_FINDING_FIELDS, "")
    row.update(
        File=path, RuleID="generic-api-key", Match=match, Secret="REDACTED", Tags=[],
        Attributes={"path": path, "resource": "fs.content", "confidence": "low"},
        StartLine=1, EndLine=1, StartColumn=start + 1, EndColumn=start + width,
        Fingerprint=f"{path}:generic-api-key:1",
    )
    return row


def _gzip_operand(archive: bytes, size: int) -> secrets._GzipPayload:
    return secrets._GzipPayload("pack.gz", hashlib.sha256(archive).hexdigest(), size)


def _digest_record_formats(fields: dict[str, str]) -> dict[str, str | bytes]:
    report = json.dumps({"record": fields}, indent=2)
    mapping = "".join(f"  {key}: '{value}'\n" for key, value in fields.items())
    table = "".join(f"{key} = '{value}'\n" for key, value in fields.items())
    return {
        "records/digest.json": report,
        "records/digest.json.gz": gzip.compress(report.encode(), mtime=0),
        "records/digest.yaml": "unrelated:\n  '1': number\nrecord:\n" + mapping,
        "records/digest.toml": "[record]\n" + table,
        "digest.py": "FIXTURE = " + json.dumps(fields, indent=2) + "\n",
    }


class SecretsTests(SharedRepoCase):
    _scanner: Path | None

    @classmethod
    def setUpClass(cls) -> None:
        super().setUpClass()
        cls._scanner = None

    def _seed_repo(self) -> None:
        super()._seed_repo()
        self.write_config(BASE_CONFIG + DECLARATION)

    def setUp(self) -> None:
        super().setUp()
        self.config = load_config(self.repo)
        self.evidence = self.base / "evidence"
        self.evidence.mkdir()

    def test_removed_public_prover_keys_are_policy_usage_errors(self) -> None:
        for key in ("public_vocabulary", "public_hardware_model_v1", "public_git_revision_v1"):
            with self.subTest(key=key):
                self.write_config(BASE_CONFIG + DECLARATION + f"{key} = []\n")
                result = self.run_qg_process("check", "--only", "secrets", "--json")
                self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
                report = self.parse_json(result)
                self.assertEqual(report["decision"], "error")
                self.assertRegex(
                    report_text(report, "error"), rf"checks\.secrets\.{key}:.*removed from the gate"
                )

    def _require_scanner(self) -> Path:
        cache = tools.tool_cache_dir().resolve()
        self.enterContext(tools.tool_cache_override(cache))
        cls = type(self)
        if cls._scanner is None:
            cls._scanner = tools.tool_binary("betterleaks").resolve()
        return cls._scanner

    def _digest_field_config(self) -> str:
        return BASE_CONFIG + DECLARATION + DIGEST_FIELDS

    def _digest_field_trust(self) -> Path:
        self.commit_all()
        return self.trusted_directory(self.git("rev-parse", "HEAD").stdout.strip())

    def _add_digest_field_record(self) -> None:
        digest = hashlib.sha256(b"synthetic digest-field trust fixture").hexdigest()
        self.add_file("records/digest.json", json.dumps({"record": {"tokens_sha256": digest}}))
        self.add_file("records/control.yaml", "record: {}\n")

    def test_authorized_candidate_digest_fields_do_not_exempt_a_finding(self) -> None:
        binary = self._require_scanner()
        trusted = self._digest_field_trust()
        self.write_config(self._digest_field_config())
        self._add_digest_field_record()
        self.commit_all()
        result = self.run_qg_process(
            "--tools-dir", str(binary.parent.parent), "check", "--full", "--json",
            "--policy-from", str(trusted), "--allow-protected", "quality-gate.toml",
        )
        report = self.parse_json(result)
        policy = next(
            row for row in report_rows(report, "trust", "protected") if row["path"] == "quality-gate.toml"
        )
        self.assertEqual(policy["status"], "authorized")
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertEqual(report["decision"], "rejected")
        self.assertEqual(self.check_by_id(report, "secrets")["outcome"], "fail")
        self.assertIn("records/digest.json", result.stderr)
        self.assertRegex(result.stderr, r"RuleID: +generic-api-key\b")

    def test_trusted_directory_digest_fields_exempt_the_finding(self) -> None:
        binary = self._require_scanner()
        self.write_config(self._digest_field_config())
        self._add_digest_field_record()
        trusted = self._digest_field_trust()
        result, check = self._run_provenance(binary, trusted, 0, 0)
        self.assertEqual(report_value(check, "measurement", "verified_digest_fields"), 1)
        self.assertNotRegex(result.stderr, r"RuleID: +generic-api-key\b")

    def test_digest_field_exemption_requires_policy_from(self) -> None:
        binary = self._require_scanner()
        self.write_config(self._digest_field_config())
        self._add_digest_field_record()
        trusted = self._digest_field_trust()

        _, trusted_check = self._run_provenance(binary, trusted, 0, 0)
        self.assertEqual(report_value(trusted_check, "measurement", "verified_digest_fields"), 1)

        result, candidate_check = self._run_provenance(binary, None, 1, 0)
        self.assertEqual(candidate_check["outcome"], "fail")
        self.assertIn("records/digest.json", result.stderr)
        self.assertRegex(result.stderr, r"RuleID: +generic-api-key\b")

    def test_prune_only_uses_digest_fields_from_the_trusted_directory(self) -> None:
        binary = self._require_scanner()
        self.add_file("chars.toml", 'check = "chars"\nmetric_version = "source-chars/1"\n')
        self._add_digest_field_record()
        declared = self._digest_field_config().replace('checks = ["smoke"]', 'checks = ["smoke", "chars"]')
        declared += PRUNABLE_CHARS
        untrusted_policy = declared.split("[[checks.secrets.digest_fields]]", 1)[0] + PRUNABLE_CHARS
        self.write_config(untrusted_policy)
        untrusted = self._digest_field_trust()
        self.write_config(declared)
        args = ("--tools-dir", str(binary.parent.parent), "check", "--json", "--prune", "all",
                "--diff-base", "HEAD", "--policy-from")
        result = self.run_qg_process(*args, str(untrusted))
        report = self.parse_json(result)
        self.assertEqual((result.returncode, report["decision"]), (1, "blocked"), result.stderr)
        self.assertEqual(self.check_by_id(report, "secrets")["outcome"], "fail")
        self.assertFalse(report_value(report, "prune", "performed"))
        self.assertIn("records/digest.json", result.stderr)

        result = self.run_qg_process(*args, str(untrusted), "--allow-protected", "quality-gate.toml")
        self.assertEqual(result.returncode, 2, result.stderr)
        self.assertIn("put the reviewed replacement policy in the trusted directory", result.stderr)

        self.commit_all()
        trusted = self.trusted_directory(self.git("rev-parse", "HEAD").stdout.strip(), "reviewed")
        result = self.run_qg_process(*args, str(trusted))
        report = self.parse_json(result)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertTrue(report_value(report, "prune", "performed"))
        check = self.check_by_id(report, "secrets")
        self.assertEqual(report_value(check, "measurement", "verified_digest_fields"), 1)

    def test_digest_fields_verify_only_a_whole_canonical_scalar(self) -> None:
        binary = self._require_scanner()
        digest = hashlib.sha256(b"synthetic source bytes").hexdigest()
        self.write_config(self._digest_field_config())
        for path, content in _digest_record_formats({"tokens_sha256": digest}).items():
            self.add_file(path, content)
        trusted = self._digest_field_trust()
        result, check = self._run_provenance(binary, trusted, 0, 0)
        self.assertEqual(report_value(check, "measurement", "verified_digest_fields"), 5)
        self.assertNotIn(digest, result.stdout + result.stderr)
        self._run_provenance(binary, None, 1, 0)

    def test_digest_fields_keep_noncanonical_values_and_provider_tokens(self) -> None:
        binary = self._require_scanner()
        digest = hashlib.sha256(b"synthetic controls").hexdigest()
        self.write_config(self._digest_field_config())
        values = (digest[:-1], digest.upper(), f"0x{digest}", f"xyz{digest[3:]}", _synthetic_credential())
        for index, value in enumerate(values):
            for path, content in _digest_record_formats({"tokens_sha256": value}).items():
                self.add_file(path.replace("digest", f"digest{index}"), content)
        trusted = self._digest_field_trust()
        result, check = self._run_provenance(binary, trusted, 1, 0)
        self.assertEqual(report_value(check, "measurement", "digest_field_locations"), [])
        for index in range(len(values)):
            for path in _digest_record_formats({}):
                self.assertIn(path.replace("digest", f"digest{index}"), result.stderr)
        self.assertEqual(result.stderr.count("RuleID: github-pat"), 5)

    def test_digest_fields_keep_undeclared_keys_and_text(self) -> None:
        binary = self._require_scanner()
        digest = hashlib.sha256(b"synthetic same value").hexdigest()
        self.write_config(self._digest_field_config())
        for path, content in _digest_record_formats({"tokens_sha256": digest, "api_key": digest}).items():
            self.add_file(path, content)
        self.add_file("records/notes.md", f"tokens_sha256: {digest}\n")
        self.add_file("records/plain.json", json.dumps(f"tokens_sha256: {digest}"))
        trusted = self._digest_field_trust()
        result, check = self._run_provenance(binary, trusted, 1, 0)
        self.assertEqual(report_value(check, "measurement", "verified_digest_fields"), 5)
        self.assertEqual(result.stderr.count("RuleID: generic-api-key"), 7)

    def test_digest_fields_require_one_attested_raw_occurrence(self) -> None:
        binary = self._require_scanner()
        digest = hashlib.sha256(b"synthetic repeated coordinate").hexdigest()
        self.write_config(self._digest_field_config())
        duplicate = f'{{"record":{{"tokens_sha256":"{digest}","tokens_sha256":"{digest}"}}}}'
        self.add_file("records/duplicate.json", duplicate)
        self.add_file("records/ambiguous.json", json.dumps(
            {"record": {"tokens_sha256": digest}, "extra": {"tokens_sha256": digest}},
        ))
        self.add_file("records/continuation.yaml", f"record:\n  tokens_sha256: {digest}\n    extra text\n")
        trusted = self._digest_field_trust()
        result, check = self._run_provenance(binary, trusted, 1, 0)
        self.assertEqual(report_value(check, "measurement", "digest_field_locations"), [])
        for path in ("duplicate.json", "ambiguous.json", "continuation.yaml"):
            self.assertIn(f"records/{path}", result.stderr)

    def test_digest_fields_classify_only_the_named_generic_rules(self) -> None:
        path = "record.json"
        digest = hashlib.sha256(b"synthetic rule witness").hexdigest().encode()
        content = b'{"tokens_sha256": "' + digest + b'"}'
        record = secrets._record(content)
        width = len(content) - 3
        def span(
            parsed: secrets._Finding, widths: frozenset[int], accepted: Callable[[bytes], bool],
        ) -> set[digest_fields.Span]:
            return secrets._hex_candidates(record, [parsed], [0], widths, accepted).spans()

        row: dict[str, object] = dict.fromkeys(secrets._RAW_FINDING_FIELDS, "")
        row.update(File=path, Match='tokens_sha256": "REDACTED"', Secret="REDACTED", Tags=[],
                   Attributes={"path": path, "resource": "fs.content", "confidence": "low"},
                   StartLine=1, EndLine=1, StartColumn=3, EndColumn=2 + width)
        for rule in ("generic-api-key", "generic-password", "generic-username", "provider-specific"):
            with self.subTest(rule=rule):
                parsed = secrets._parse_finding(dict(row, RuleID=rule, Fingerprint=f"{path}:{rule}:1"))
                self.assertEqual(secrets._digest_field_row(parsed, path), rule.startswith("generic-"))
                self.assertTrue(span(parsed, frozenset({64}), digest_fields.is_lower_hex))

        (self.evidence / path).write_bytes(content)
        finding = dict(row, RuleID="generic-api-key", Fingerprint=f"{path}:generic-api-key:1")
        for altered in (dict(finding, EndLine=2), dict(finding, Match="REDACTED")):
            parsed = secrets._parse_finding(altered)
            self.assertEqual(span(parsed, frozenset({64}), digest_fields.is_lower_hex), set())
        declaration = digest_fields.Declaration((path,), ("tokens_sha256",), "sha256", "fixture", "fixture")
        report = runner.RunResult((), "completed", 3, stdout=json.dumps([finding]).encode())
        replay = mock.Mock(return_value=report)
        declared: dict[str, tuple[digest_fields.Declaration, ...]] = {path: (declaration,)}
        findings = [secrets._parse_finding(finding)]
        self.assertEqual(secrets._verified_digest_field_rows(findings, self.evidence, replay, declared), {0})
        replay.return_value = replace(report, output_truncated=True)
        self.assertFalse(secrets._verified_digest_field_rows(findings, self.evidence, replay, declared))

    def test_digest_fields_yaml_keeps_ambiguous_documents_unbound(self) -> None:
        value = hashlib.sha256(b"synthetic YAML value").hexdigest().encode()
        field = b"  tokens_sha256: " + value + b"\n"
        for invalid in (
            b"record:\n" + field + field,
            b"record: |\n" + field,
            b"record:\n  - item\n" + b"  " + field,
            b"record:\n  - item\n" + field,
            b"- item\n" + field.lstrip(),
            b'record: "\n' + field,
            b"record:\n" + field + b"    continuation\n",
            b"record:\n" + field + "\u2028".encode(),
            b'outer:\n- "open\nrecord:\n' + field + b'closing: quote"\n',
        ):
            with self.subTest(content=invalid[:20]):
                start = invalid.index(value)
                spans = {(start, start + 64)}
                self.assertEqual(digest_fields._yaml_fields(invalid, spans), {})

    def test_digest_fields_bind_owned_selectors_and_algorithm_widths(self) -> None:
        fields = digest_fields.Declaration(("reports/*.json",), ("**", "asset", "*_sha384"),
                                           "sha384", "writer", "The writer hashes bytes.")
        digest = hashlib.sha384(b"synthetic record asset").hexdigest().encode()
        self.assertTrue(fields.matches(("records", "0", "asset", "file_sha384"), digest))
        self.assertFalse(fields.matches(("records", "0", "other", "file_sha384"), digest))
        self.assertFalse(fields.matches(("asset", "file_sha384"), digest[:-32]))
        self.assertEqual(digest_fields.declarations_for("reports/a.json", (fields,)), (fields,))
        self.assertEqual(digest_fields.declarations_for("another/a.json", (fields,)), ())
        self.assertEqual(digest_fields.declarations_for("reports/a.txt", (fields,)), ())

    def test_digest_fields_require_an_entire_typed_value(self) -> None:
        digest = b"0b" + b"1" * 62
        cases = [(b'tokens_sha256: "', True), (b"tokens_sha256: ", False)]
        for prefix, is_string in cases:
            suffix = b'"\n' if is_string else b"\n"
            span = len(prefix), len(prefix) + len(digest)
            bindings = digest_fields.structured_fields("fixture.yaml", prefix + digest + suffix, {span})
            self.assertEqual(bindings, {span: ("tokens_sha256",)} if is_string else {})

        encoded = b'{"tokens_sha256": "' + digest + b'"}'
        start = encoded.index(digest)
        span = start, start + len(digest)
        parsed = digest_fields._marked_fields(json.loads, encoded, {span})
        self.assertEqual(parsed, {span: ("tokens_sha256",)})
        self.assertEqual(digest_fields._marked_fields(json.loads, encoded, {span, (start + 1, span[1])}), {})

    def test_digest_fields_bind_the_selected_sequence_member(self) -> None:
        digest = hashlib.sha256(b"synthetic sequence witness").hexdigest().encode()
        record = b'[{"tokens_sha256": "' + digest + b'"}, {"tokens_sha256": "' + digest + b'"}]'
        first = record.index(digest)
        span = first, first + len(digest)
        bound = digest_fields._marked_fields(json.loads, record, {span})
        self.assertEqual(bound, {span: ("0", "tokens_sha256")})

    def test_digest_fields_yaml_tracks_scope_and_opaque_sequence_contents(self) -> None:
        mappings = digest_fields._YamlMappings()
        self.assertIsNone(mappings.read(0, b"choices:", 0))
        self.assertTrue(mappings._opaque(b"- sequence", 0))
        with self.assertRaisesRegex(ValueError, "opaque YAML"):
            mappings._opaque(b'  "unclosed', 1)
        self.assertIsNone(mappings._entry(b"- opaque", 0))
        self.assertIsNone(mappings._entry(b"tokens_sha256: value", 2))
        self.assertEqual(mappings._mapping_entry(b"record:", 0)[1], b"record")
        with self.assertRaisesRegex(ValueError, "mix"):
            mappings._begin_sequence(0)
        with self.assertRaisesRegex(ValueError, "mapping"):
            mappings._mapping_entry(b"wrong_indentation:", 2)
        self.assertEqual(mappings._scalar(5, b'"scalar"', 0, continued=False), (6, 12))
        self.assertEqual(mappings._scalar(5, b"folded plain", 0, continued=True), (5, 5))
        self.assertIsNone(mappings.read(8, b"  continuation", 0))

    def test_digest_fields_are_protected_and_require_algorithm_and_writer_reason(self) -> None:
        trusted = self._digest_field_trust()
        first, _, declaration = self._digest_field_config().partition("[[checks.secrets.digest_fields]]")
        for key in ("algorithm", "reason", "writer"):
            with self.subTest(key=key):
                changed = "\n".join(
                    line for line in declaration.splitlines() if not line.startswith(f"{key} =")
                )
                self.write_config(first + "[[checks.secrets.digest_fields]]" + changed)
                with self.assertRaisesRegex(ConfigError, rf"digest_fields\[0\]\.{key}"):
                    load_config(self.repo)
        self.write_config(self._digest_field_config())
        result = self.run_qg_process("check", "--json", "--policy-from", str(trusted))
        self.assertEqual(self.parse_json(result)["decision"], "blocked")
        self.assertIn("quality-gate.toml", result.stdout)

    def test_digest_fields_refuse_invalid_declaration_values(self) -> None:
        config = self._digest_field_config()
        for key, original, invalid, message in (
            ("paths", '["records/*.json", "records/*.json.gz", "records/*.yaml", "records/*.toml"]',
             "[]", "expected one or more relative record patterns, got empty list"),
            ("pointer", '["record", "tokens_sha256"]', '["**"]',
             "expected a named field selector with an optional leading '**', got invalid selector"),
            ("pointer", '["record", "tokens_sha256"]', '["record", "**", "tokens_sha256"]',
             "expected a named field selector with an optional leading '**', got invalid selector"),
            ("pointer", '["record", "tokens_sha256"]', '["record", "*"]',
             "expected a named field selector with an optional leading '**', got invalid selector"),
            ("algorithm", '"sha256"', '"sha1"', "expected sha256, sha384 or sha512, got 'sha1'"),
            ("reason", '"The fixture publisher hashes the source bytes."', '"Another owner publishes it."',
             "expected a reason naming the declared writer, got writer missing"),
        ):
            with self.subTest(key=key, invalid=invalid):
                self.write_config(config.replace(f"{key} = {original}", f"{key} = {invalid}", 1))
                with self.assertRaises(ConfigError) as caught:
                    load_config(self.repo)
                self.assertIn(f"checks.secrets.digest_fields[0].{key}: {message}", str(caught.exception))

    def test_digest_fields_require_an_array_of_tables(self) -> None:
        for value, message in (
            ("[1]", "digest_fields[0]: expected a table, got int"),
            ("{}", "digest_fields: expected an array of tables, got dict"),
        ):
            with self.subTest(value=value):
                self.write_config(BASE_CONFIG + DECLARATION + f"digest_fields = {value}\n")
                with self.assertRaises(ConfigError) as caught:
                    load_config(self.repo)
                self.assertIn(f"checks.secrets.{message}", str(caught.exception))

    def _check(self) -> tuple[CheckResult, str, str]:
        result, stdout, stderr = self._check_bytes()
        return result, stdout, stderr.decode("utf-8")

    def _check_bytes(self) -> tuple[CheckResult, str, bytes]:
        stdout, stderr = io.StringIO(), io.BytesIO()
        stream = io.TextIOWrapper(stderr, encoding="utf-8", write_through=True)
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stream):
            result = checks._run_check(
                self.config.checks["secrets"],
                workspace=checks._CheckWorkspace(
                    root=self.repo, config=self.config, files=[], classes={}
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
        self.assertIn("path: 'nested/settings.txt'", stderr)
        self.assertRegex(stderr, r"(?m)^Line:\s+2$")
        self.assertRegex(stderr, r"(?m)^RuleID:\s+github-pat$")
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
                    self.assertIn("path: 'new.txt'", stderr)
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
                    self.assertIn(f"path: {name!r}", stderr)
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
        self.assertIn(f"path: {path!r}", stderr)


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
            self.assertIn("is not installed", stderr)
            binary = tools._tool_binary(tools.load_tools(GATE / "tools.lock.toml")["betterleaks"], cache)
            binary.parent.mkdir(parents=True)
            binary.write_text("wrong payload", encoding="utf-8")
            result, _, stderr = self._check()
            self.assertEqual(result.outcome, "unsupported", stderr)
            self.assertIn("payload digest mismatch", stderr)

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
        self.assertRegex(stderr, r"(?m)^RuleID: github-pat$")
        launch.assert_called_once()

    def test_invalid_utf8_filename_fails_under_its_recovered_name(self) -> None:
        self._require_scanner()
        self._plant(os.fsdecode(b"nested/settings-\xff.txt"))
        result, _, stderr = self._check()
        self.assertEqual(result.outcome, "fail", stderr)
        self.assertIn("path: 'nested/settings-\\udcff.txt'", stderr)

    def test_unresolved_findings_name_non_utf8_paths_apart(self) -> None:
        self._require_scanner()
        names = (os.fsdecode(b"nested/settings-\xff.txt"), os.fsdecode(b"nested/settings-\xfe.txt"))
        for name in names:
            self._plant(name)
        self.commit_all()
        result, _, stderr = self._check()
        self.assertEqual(result.outcome, "fail", stderr)
        for name in names:
            self.assertIn(repr(name), stderr)
        candidates = "path candidates: 'nested/settings-\\udcfe.txt', 'nested/settings-\\udcff.txt'\n"
        self.assertEqual(stderr.count(candidates), 2)

    def test_truncated_utf8_name_is_recovered(self) -> None:
        self._require_scanner()
        for raw in (b"nested/truncated-\xe2\x82.txt", b"nested/adjacent-\xff\xfe.txt"):
            name = os.fsdecode(raw)
            with self.subTest(name=name):
                self._plant(name)
                self.commit_all()
                result, _, stderr = self._check()
                self.assertEqual(result.outcome, "fail", stderr)
                self.assertIn(f"path: {name!r}\n", stderr)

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
        with mock.patch.object(secrets, "tool_binary", return_value=binary), mock.patch.object(
            secrets, "RATCHET_BUDGET_SECONDS", 1,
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
        context = adapters.AdapterContext(
            self.repo, self.config, self.config.checks["secrets"], [], {},
            "check: secrets", {}, self.evidence, language_drivers=adapters.language_drivers(),
            inventory_files=[],
        )
        stderr = io.StringIO()
        with mock.patch.object(secrets, "tool_binary", return_value=Path(sys.executable)), mock.patch.object(
            secrets, "run",
        ) as launch, contextlib.redirect_stderr(stderr):
            result = secrets._run_secrets(context)
        self.assertEqual(result.outcome, "error", stderr.getvalue())
        self.assertIn("settings.txt: expected a regular file or symlink", stderr.getvalue())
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
        self.assertIn("path: '.hidden/secret.txt'", stderr)
        self.assertRegex(stderr, r"(?m)^RuleID:\s+github-pat$")
        self.assertNotIn(credential, stderr)

    def test_verified_scan_does_not_scan_pinned_payload_copies(self) -> None:
        binary = self._require_scanner()
        payload = f'token = "{_synthetic_credential()}"\n'.encode()
        digest = hashlib.sha256(payload).hexdigest()
        self.add_file("history/pack.raw", payload)
        self.commit_all()
        commit = self.git("rev-parse", "HEAD").stdout.strip()
        blob = self.git("rev-parse", "HEAD:history/pack.raw").stdout.strip()
        self.git("rm", "history/pack.raw")
        self.add_file("report.json", self._digest_record(digest))
        self.commit_all()
        declaration = secrets._Provenance(
            "report.json",
            ("pack", "0", "tokens_sha256"),
            secrets._GitPayload("history/pack.raw", commit, blob, len(payload)),
            digest,
        )
        scanned_targets: list[list[str]] = []
        snapshot_files: list[list[str]] = []

        def record_run(argv: list[str]) -> runner.RunResult:
            scanned_targets.append(list(argv[argv.index("--") + 1:]))
            snapshot_files.append(
                sorted(
                    entry.relative_to(self.evidence).as_posix()
                    for entry in self.evidence.rglob("*")
                    if entry.is_file()
                )
            )
            return runner.run(
                argv,
                cwd=self.evidence,
                env={},
                limits=runner.RunLimits(budget_seconds=60, capture_limit=None),
            )

        result = secrets._scan_verified(
            binary,
            ("report.json",),
            proofs=secrets._PayloadProofs(declarations=(declaration,), tracked={"report.json"}),
            execution=secrets._VerifiedScannerExecution(
                open_parent=files.parent_fd,
                run=record_run,
                git_run=partial(secrets._secrets_git_command, self.repo, 60),
            ),
            checkout=secrets._ScanCheckout(root=self.repo, directory=self.evidence),
        )
        self.assertEqual(scanned_targets, [["."]])
        self.assertEqual(snapshot_files, [["report.json"]])
        self.assertEqual(result.child.execution, "completed")
        self.assertEqual((result.verified, result.unresolved), (1, 0))

    def _provenance_fixture(
        self, *, declare_in_trusted: bool = True, tracked_payload: bool = True,
        pointer: str = "/pack/0/tokens_sha256", payload: bytes = struct.pack("<4q", 7, 31, 151, 4),
    ) -> tuple[Path, Path, str]:
        binary = self._require_scanner()
        digest = hashlib.sha256(payload).hexdigest()
        base = BASE_CONFIG + """
[[rule]]
pattern = "*.json"
class = "config"
reason = "report fixtures"

[[rule]]
pattern = "*.raw"
class = "config"
reason = "payload fixtures"
""" + DECLARATION
        declaration = f"""
[[checks.secrets.sha256_provenance]]
record = "report.json"
pointer = "{pointer}"
payload = "pack.raw"
payload_sha256 = "{digest}"
"""
        if declare_in_trusted:
            self.write_config(base + declaration)
        else:
            self.write_config(base)
        self.add_file("report.json", self._digest_record(digest))
        if tracked_payload:
            self.add_file("pack.raw", payload)
        self.commit_all()
        trusted = self.trusted_directory("HEAD")
        self.write_config(base + declaration)
        if not tracked_payload:
            self.add_file("pack.raw", payload)
        return binary, trusted, digest

    @staticmethod
    def _digest_record(digest: str, **extra: str) -> str:
        return json.dumps(
            {"Ω": "π", "pack": [{"tokens_sha256": digest}], **extra}, ensure_ascii=False,
        )

    def _run_provenance(
        self, binary: Path, trusted: Path | None, status: int, verified: int | None,
        *, repo: Path | None = None,
    ) -> tuple[subprocess.CompletedProcess[str], dict[str, object]]:
        trust_args = ["--only", "secrets"] if trusted is None else ["--policy-from", str(trusted)]
        result = self.run_qg(
            "--tools-dir", str(binary.parent.parent), "check", "--json", *trust_args, repo=repo,
        )
        self.assertEqual(result.returncode, status, result.stderr)
        check = self.check_by_id(self.parse_json(result), "secrets")
        measurement = report_object(check.get("measurement") or {})
        self.assertEqual(measurement.get("verified_sha256_provenance"), verified, result.stderr)
        return result, check

    def _git_fixture(self, filename: str = "proofs/old.raw") -> tuple[secrets._GitPayload, str]:
        source = b"synthetic historical provenance bytes\x00"
        self.add_file(filename, source)
        self.add_file("proofs/other.raw", b"an independent synthetic negative control")
        (self.repo / "proofs/linked.raw").symlink_to("old.raw")
        self.commit_all()
        commit = self.git("rev-parse", "HEAD").stdout.strip()
        blob = self.git("rev-parse", f"{commit}:{filename}").stdout.strip()
        return secrets._GitPayload(filename, commit, blob, len(source)), hashlib.sha256(source).hexdigest()

    def _declare_typed_proof(
        self, operand: secrets._GitPayload | secrets._GzipPayload, digest: str, record_bytes: str,
        *, archive: bool = False,
    ) -> Path:
        name = "report.json.gz" if archive else "report.json"
        original = record_bytes.encode()
        content = gzip.compress(original, mtime=0) if archive else original
        self.add_file(name, content)
        if isinstance(operand, secrets._GitPayload):
            operand_pattern = "*.raw"
            operand_fields = f'commit = "{operand.commit}", blob = "{operand.blob}", size = {operand.size}'
        else:
            operand_pattern = operand.path
            operand_fields = (
                f'compressed_sha256 = "{operand.compressed_sha256}", decoded_size = {operand.decoded_size}'
            )
        base = BASE_CONFIG + DECLARATION + f"""
[[rule]]
pattern = "*.json*"
class = "config"
reason = "synthetic report fixtures"

[[rule]]
pattern = "{operand_pattern}"
class = "config"
reason = "synthetic payload fixtures"
"""
        declaration = f"""
[[checks.secrets.sha256_provenance]]
record = "{name}"
pointer = "/pack/0/tokens_sha256"
payload = {{ path = "{operand.path}", {operand_fields} }}
payload_sha256 = "{digest}"
"""
        if archive:
            declaration += f'compressed_sha256 = "{hashlib.sha256(content).hexdigest()}"\n'
            declaration += f'decoded_sha256 = "{hashlib.sha256(original).hexdigest()}"\n'
        self.write_config(base + declaration)
        self.commit_all()
        revision = self.git("rev-parse", "HEAD").stdout.strip()
        return self.trusted_directory(revision, name=f"trusted-{revision}")

    def test_git_proof_uses_old_bytes_in_no_local_clone_and_keeps_other_findings(self) -> None:
        binary = self._require_scanner()
        operand, digest = self._git_fixture(":(top)old operand.raw")
        trusted = self._declare_typed_proof(operand, digest, self._digest_record(digest))
        self.add_file(operand.path, b"new tracked bytes")
        self.commit_all()
        clone = self.base / "fresh"
        self.git("clone", "--no-local", "--single-branch", "--no-tags", str(self.repo), str(clone))
        self.assertFalse((clone / ".git/objects/info/alternates").exists())
        self.assertEqual((clone / operand.path).read_bytes(), b"new tracked bytes")
        result, _ = self._run_provenance(binary, trusted, 0, 1, repo=clone)
        self.assertNotIn(digest, result.stdout + result.stderr)

        (clone / operand.path).unlink()
        adjacent, undeclared = _synthetic_credential(), _synthetic_credential(43)
        (clone / "report.json").write_text(self._digest_record(digest, adjacent=adjacent))
        (clone / "undeclared.json").write_text(self._digest_record(undeclared))
        result, check = self._run_provenance(binary, trusted, 1, 1, repo=clone)
        self.assertEqual(check["reason"], "Betterleaks reported 2 unresolved finding(s)")
        self.assertEqual(result.stderr.count("RuleID: github-pat"), 2)
        for value in (digest, adjacent, undeclared):
            self.assertNotIn(value, result.stdout + result.stderr)

    def test_git_payload_requires_exact_regular_blob_and_size(self) -> None:
        operand, digest = self._git_fixture()
        linked_blob = self.git("rev-parse", "HEAD:proofs/linked.raw").stdout.strip()
        linked_size = len(os.readlink(self.repo / "proofs/linked.raw").encode())
        other = self.git("rev-parse", "HEAD:proofs/other.raw").stdout.strip()
        self.git("update-index", "--add", "--cacheinfo", f"160000,{operand.commit},gitlink")
        self.git("commit", "-m", "synthetic gitlink")
        head = self.git("rev-parse", "HEAD").stdout.strip()
        reader = secrets._GitPayloadReader(partial(secrets._secrets_git_command, self.repo, 60))
        self.assertEqual(reader.digest(operand), digest)
        for invalid in (
            replace(operand, commit="0" * 40), replace(operand, commit=operand.blob),
            replace(operand, path="proofs/missing.raw"), replace(operand, path="proofs"),
            replace(operand, path="proofs/linked.raw", blob=linked_blob, size=linked_size),
            replace(operand, commit=head, path="gitlink", blob=operand.commit),
            replace(operand, blob=other), replace(operand, size=operand.size + 1),
        ):
            with self.subTest(invalid=invalid):
                self.assertIsNone(reader.digest(invalid))

    def test_checked_blob_refuses_missing_short_and_wrong_output(self) -> None:
        operand, _ = self._git_fixture()
        content = (self.repo / operand.path).read_bytes()
        reader = secrets._GitPayloadReader(partial(secrets._secrets_git_command, self.repo, 60))
        for output, message in (
            (None, "has no output"),
            (content[:-1], "byte count differs from the pinned size"),
            (bytes([content[0] ^ 1]) + content[1:], "object ID differs from the pin"),
        ):
            with self.subTest(message=message):
                with self.assertRaisesRegex(secrets._ProofRefusalError, message) as refusal:
                    secrets._checked_blob(output, operand)
                with mock.patch.object(secrets, "_checked_blob", side_effect=refusal.exception):
                    self.assertIsNone(reader.digest(operand))

    def test_git_payload_uses_the_repository_object_format(self) -> None:
        repo = self.base / "sha256"
        self.git("init", "--object-format=sha256", str(repo))
        self.repo = repo
        self.add_file("empty.raw", b"")
        self.commit_all()
        commit = self.git("rev-parse", "HEAD").stdout.strip()
        blob = self.git("rev-parse", "HEAD:empty.raw").stdout.strip()
        self.assertEqual((len(commit), len(blob)), (64, 64))
        reader = secrets._GitPayloadReader(partial(secrets._secrets_git_command, repo, 60))
        payload = secrets._GitPayload("empty.raw", commit, blob, 0)
        self.assertEqual(reader.digest(payload), hashlib.sha256(b"").hexdigest())
        self.assertIsNone(reader.digest(replace(payload, commit="0" * 40, blob="1" * 40)))

    def test_git_payload_ignores_local_only_commits_grafts_and_replacements(self) -> None:
        operand, digest = self._git_fixture()
        self.add_file("proofs/new.raw", b"head is a separate descendant")
        self.commit_all()
        local = self.git("commit-tree", f"{operand.commit}^{{tree}}", "-m", "local only").stdout.strip()
        changed = replace(operand, commit=local)
        head = self.git("rev-parse", "HEAD").stdout.strip()
        self.git("branch", "local-only", local)
        reader = secrets._GitPayloadReader(partial(secrets._secrets_git_command, self.repo, 60))
        self.assertTrue(reader._reachable_commit(operand.commit))
        self.assertFalse(reader._reachable_commit(local))
        self.assertIsNone(reader.digest(changed))
        self.git("replace", "--graft", head, local)
        self._verify_ignored_ancestry_override(head, changed, operand, digest)

        self.git("replace", "-d", head)
        self.add_file(".git/info/grafts", f"{head} {local}\n")
        self._verify_ignored_ancestry_override(head, changed, operand, digest)

    def _verify_ignored_ancestry_override(
        self, head: str, changed: secrets._GitPayload, operand: secrets._GitPayload, digest: str,
    ) -> None:
        self.git("merge-base", "--is-ancestor", changed.commit, head)
        reader = secrets._GitPayloadReader(partial(secrets._secrets_git_command, self.repo, 60))
        self.assertIsNone(reader.digest(changed))
        self.assertEqual(reader.digest(operand), digest)

    def test_git_payload_respects_deadline_and_refuses_promisor_lookup(self) -> None:
        operand, _ = self._git_fixture()
        with mock.patch.object(secrets, "run", wraps=runner.run) as launch:
            reader = secrets._GitPayloadReader(partial(secrets._secrets_git_command, self.repo, 60))
            with runner.check_deadline("secrets", time.monotonic() - 2, 1):
                self.assertIsNone(reader.digest(operand))
            launch.assert_not_called()
            self.git("config", "remote.promised.promisor", "true")
            reader = secrets._GitPayloadReader(partial(secrets._secrets_git_command, self.repo, 60))
            self.assertIsNone(reader.digest(operand))
            launch.assert_called_once()
        self.assertIn("config", launch.call_args.args[0])
        self.assertEqual(launch.call_args.kwargs["env"]["GIT_ALLOW_PROTOCOL"], "")
        self.assertEqual(launch.call_args.kwargs["env"]["GIT_NO_LAZY_FETCH"], "1")

    def test_git_payload_checks_its_sha_and_is_read_once_per_run(self) -> None:
        operand, digest = self._git_fixture()
        declarations = [
            secrets._Provenance("report.json", ("slot", index), operand, pin)
            for pin, index in ((digest, "0"), ("0" * 64, "1"), (digest, "2"))
        ]
        reader = secrets._GitPayloadReader(partial(secrets._secrets_git_command, self.repo, 60))
        with mock.patch.object(reader, "digest", wraps=reader.digest) as read:
            pinned = list(secrets._pinned_payloads(self.evidence, declarations, reader))
        self.assertEqual(pinned, [declarations[0], declarations[2]])
        read.assert_called_once_with(operand)

    def test_git_payload_keeps_gzip_and_json_coordinate_checks(self) -> None:
        binary = self._require_scanner()
        operand, digest = self._git_fixture()
        record = self._digest_record(digest)
        trusted = self._declare_typed_proof(operand, digest, record, archive=True)
        self._run_provenance(binary, trusted, 0, 1)
        self.add_file("report.json.gz", gzip.compress(record.encode(), mtime=1))
        self._run_provenance(binary, trusted, 0, 0)

        for invalid in (
            json.dumps({"pack": [{"tokens_sha256": digest}] * 2}),
            record.replace('"tokens_sha256"', '"tokens_sha256": "placeholder", "tokens_sha256"'),
        ):
            trusted = self._declare_typed_proof(operand, digest, invalid, archive=True)
            self._run_provenance(binary, trusted, 0, 0)

    def _python_provenance_fixture(self) -> tuple[Path, Path, bytes, str]:
        binary = self._require_scanner()
        payload = b"quality gate synthetic Python payload\n"
        digest = hashlib.sha256(payload).hexdigest()
        self.write_config(BASE_CONFIG + DECLARATION + f"""
[[rule]]
pattern = "*.raw"
class = "config"
reason = "synthetic payload fixture"

[[checks.secrets.sha256_provenance]]
record = "checksums.py"
pointer = "/DIGESTS/token_config.json"
payload = "pack.raw"
payload_sha256 = "{digest}"
""")
        self.add_file("unused.raw", b"synthetic file for the inventory rule")
        self.commit_all()
        trusted = self.trusted_directory("HEAD")
        return binary, trusted, payload, digest

    def test_python_provenance_requires_two_tracked_files(self) -> None:
        binary, trusted, payload, digest = self._python_provenance_fixture()
        self.add_file("checksums.py", f"DIGESTS = {{'token_config.json': '{digest}'}}\n")
        self.git("add", "checksums.py")
        self._run_provenance(binary, trusted, 1, 0)
        self.add_file("pack.raw", payload)
        self._run_provenance(binary, trusted, 1, 0)
        self.git("add", "pack.raw")
        result, check = self._run_provenance(binary, trusted, 0, 1)
        self.assertEqual(report_value(check, "diagnostics", "exit_code"), 3)
        self.assertNotIn(digest, result.stdout + result.stderr)
        self._run_provenance(binary, None, 0, 1)

        self.add_file("pack.raw", b"other synthetic payload bytes")
        self._run_provenance(binary, trusted, 1, 0)

    def test_python_proof_keeps_other_digest_values_and_adjacent_credentials(self) -> None:
        binary, trusted, payload, digest = self._python_provenance_fixture()
        credential = _synthetic_credential()
        other = hashlib.sha256(b"a distinct synthetic 64-hex scanner fixture").hexdigest()
        self.add_file("pack.raw", payload)
        self.add_file("checksums.py", (
            f'language = "Ω"; DIGESTS = {{"token_config.json": "{digest}"}}; token = "{credential}"\n'
            f'OTHER = {{"token_config.json": "{digest}"}}\n'
            f'DIGESTS.update({{"token_config.json": "{other}"}})\n'
        ))
        self.git("add", "pack.raw")
        self._run_provenance(binary, trusted, 1, 0)
        self.git("add", "checksums.py")
        result, check = self._run_provenance(binary, trusted, 1, 1)
        self.assertEqual(check["reason"], "Betterleaks reported 2 unresolved finding(s)")
        self.assertEqual(result.stderr.count("RuleID: github-pat"), 1)
        self.assertEqual(result.stderr.count("RuleID: generic-api-key"), 1)
        for value in (digest, credential, other):
            self.assertNotIn(value, result.stdout + result.stderr)

    def test_python_provenance_hashes_gzip_operand_and_scans_it(self) -> None:
        binary, _, _, original = self._python_provenance_fixture()
        payload = f'token = "{_synthetic_credential()}"\n'.encode()
        digest = hashlib.sha256(payload).hexdigest()
        archive = gzip.compress(payload, mtime=0)
        compressed = hashlib.sha256(archive).hexdigest()
        policy = self.config_path.read_text(encoding="utf-8")
        row = f'payload = "pack.raw"\npayload_sha256 = "{original}"'
        self.assertEqual(policy.count(row), 1)
        declaration = (
            f'payload = {{path = "pack.gz", compressed_sha256 = "{compressed}", '
            f'decoded_size = {len(payload)}}}\n'
            f'payload_sha256 = "{digest}"'
        )
        self.write_config(policy.replace(row, declaration) + '''
[[rule]]
pattern = "*.gz"
class = "config"
reason = "synthetic compressed payload"
''')
        self.add_file("pack.gz", archive)
        self.add_file("checksums.py", f"DIGESTS = {{'token_config.json': '{digest}'}}\n")
        self.commit_all()
        trusted = self.trusted_directory("HEAD", name="trusted-python-gzip")
        checked, _ = self._run_provenance(binary, trusted, 1, 1)
        self.assertEqual(checked.stderr.count("RuleID: github-pat"), 1)
        self.assertNotIn("RuleID: generic-api-key", checked.stderr)

        self.add_file("pack.gz", gzip.compress(payload, mtime=1))
        altered, _ = self._run_provenance(binary, trusted, 1, 0)
        self.assertIn("RuleID: github-pat", altered.stderr)
        self.assertIn("RuleID: generic-api-key", altered.stderr)

    def test_python_proof_refuses_equal_shape_same_line_even_if_declared_site_is_last(self) -> None:
        binary, trusted, payload, digest = self._python_provenance_fixture()
        self.add_file("pack.raw", payload)
        self.add_file("checksums.py", (
            f"OTHER = {{'token_config.json': '{digest}'}}; "
            f"DIGESTS = {{'token_config.json': '{digest}'}}\n"
        ))
        self.git("add", "pack.raw", "checksums.py")
        _, check = self._run_provenance(binary, trusted, 0, 0)
        self.assertEqual(report_value(check, "measurement", "verified_tracked_file_digests"), 2)

    def test_python_proof_requires_literal_top_level_assignment_and_its_exact_span(self) -> None:
        digest = hashlib.sha256(b"synthetic Python coordinate control").hexdigest()
        field = f"'asset_config.json': '{digest}'"
        assignment = f"DIGESTS = {{{field}}}"

        def accepted(
            record_bytes: bytes, pointer: digest_fields.Pointer = ("DIGESTS", "asset_config.json")
        ) -> set[int]:
            record = secrets._record(record_bytes, python=True)
            record.pointers[digest] = [pointer]
            start = record_bytes.index(b"asset_config")
            line = record_bytes.count(b"\n", 0, start) + 1
            column = start - record.starts[line - 1]
            row = {
                "RuleID": "generic-api-key", "File": "checksums.py",
                "StartLine": line, "EndLine": line,
                "StartColumn": column + 1, "EndColumn": column + len(field) - 1,
                "Match": "asset_config.json': 'REDACTED'", "Secret": "REDACTED",
                "Attributes": {"path": "checksums.py", "resource": "fs.content", "confidence": "low"},
                "Fingerprint": f"checksums.py:generic-api-key:{line}",
                "Tags": [], "SymlinkFile": "", "Description": "synthetic report", "Entropy": 3.8,
                "Commit": "", "Author": "", "Email": "", "Date": "", "Message": "",
            }
            rows = secrets._verified_finding_rows([secrets._parse_finding(row)], {"checksums.py": record})
            return set(rows)

        control = f'comment = "Ω"; {assignment}\r\n'.encode()
        self.assertEqual(accepted(control), {0})
        self.assertEqual(accepted(control, ("OTHER", "asset_config.json")), set())
        self.assertEqual(accepted(control, ("DIGESTS", "other")), set())
        for source in (
            f"# {assignment}", f'wrapper = """{assignment}"""',
            f"if True:\n    {assignment}", f"def inner():\n    {assignment}",
            f"DIGESTS: dict = {{{field}}}", f"DIGESTS = OTHER = {{{field}}}",
            f"{assignment}\nDIGESTS = dict()", f"{assignment}\nDIGESTS: dict",
            f"{assignment}\nDIGESTS |= {{}}", f"{assignment}\nOTHER = DIGESTS = {{}}",
            f"{assignment}\nfrom example import other as DIGESTS",
            f"{assignment}\nfrom example import *",
            f"DIGESTS = {{{field}, 'asset_config.json': 'different'}}",
            f"DIGESTS = {{{field}, **extra}}", f"DIGESTS = {{{field}, other: 'value'}}",
            f"DIGESTS = {{{field}, 'other': expression}}",
            f"DIGESTS = {{{field} ''}}", f"DIGESTS = {{{field} + ''}}",
            f"# coding: latin-1\n{assignment}", f"{assignment}\nsyntax error",
        ):
            with self.subTest(source=source):
                self.assertEqual(accepted(source.encode()), set())
        self.assertEqual(accepted(control + b"# \xff\n"), set())
        escaped_key = f"DIGESTS = {{'escaped\\x20{field[1:]}}}".encode()
        self.assertEqual(accepted(escaped_key, ("DIGESTS", "escaped asset_config.json")), set())

    def test_python_proof_refuses_bare_carriage_return(self) -> None:
        source = b'DIGESTS = {"asset": "example"}\r'
        with self.assertRaisesRegex(secrets._ProofRefusalError, "bare carriage return"):
            secrets._python_tree(source)
        self.assertEqual(secrets._named_dictionaries(secrets._record(source), {"DIGESTS"}), {})

    def test_python_proof_refuses_syntax_warning(self) -> None:
        source = b'DIGESTS = {"asset": "example"}\n' + rb'other = "\q"'
        with self.assertWarns(SyntaxWarning):
            ast.parse(source)
        with warnings.catch_warnings(action="ignore", category=SyntaxWarning):
            with self.assertRaisesRegex(secrets._ProofRefusalError, "without syntax errors or warnings"):
                secrets._python_tree(source)
        self.assertEqual(secrets._named_dictionaries(secrets._record(source), {"DIGESTS"}), {})

    def test_python_proof_refuses_multiline_string_value(self) -> None:
        literal = b"'''first\nsecond'''"
        value = ast.parse(literal, mode="eval").body
        with self.assertRaisesRegex(secrets._ProofRefusalError, "spans multiple physical lines"):
            secrets._literal_string(secrets._record(literal), value)
        source = b'DIGESTS = {"asset": ' + literal + b', "other": "single line"}\n'
        self.assertEqual(secrets._named_dictionaries(secrets._record(source), {"DIGESTS"}), {})

    def test_python_proof_requires_one_raw_row_in_each_report(self) -> None:
        binary = self._require_scanner()
        digest = hashlib.sha256(b"synthetic raw report witness").hexdigest()
        source = f"DIGESTS = {{'token_config.json': '{digest}'}}\n".encode()
        self.add_file("checksums.py", source)
        child = runner.run(
            [*secrets._scanner_argv(binary), "--exit-code=3", "--report-format=json",
             "--report-path=-", "--", "checksums.py"],
            cwd=self.repo, env={}, limits=runner.RunLimits(budget_seconds=60, capture_limit=None),
        )
        self.assertEqual(child.returncode, 3, child.stderr_text)
        findings = secrets._report(child)
        finding, = findings
        row = finding.raw
        record = secrets._record(source, python=True)
        record.pointers[digest] = [("DIGESTS", "token_config.json")]
        records = {"checksums.py": record}
        replay = mock.Mock(return_value=child)

        def report(*rows: Mapping[str, object]) -> runner.RunResult:
            return replace(child, stdout=json.dumps(rows).encode())

        self.assertEqual(secrets._verified_provenance_rows(findings, records, replay), {0})
        replay.assert_called_once_with(
            ["checksums.py"], ("--max-archive-depth=0", "--max-decode-depth=0"),
        )
        duplicate = secrets._report(report(row, row))
        self.assertEqual(secrets._verified_provenance_rows(duplicate, records, replay), set())
        match = finding.template
        assert match is not None
        end_column = finding.coordinate.end_column
        attributes = report_object(row["Attributes"])
        updates: tuple[dict[str, object], ...] = (
            {"Match": match.replace("'", '"')}, {"EndColumn": end_column + 1},
            {"StartLine": 2}, {"Secret": "partial redaction"}, {"Fingerprint": "wrong"},
            {"Tags": ["decoded:base64"]}, {"SymlinkFile": "other.py"}, {"Commit": "synthetic"},
            {"ComponentSets": []}, {"ArchivePath": "archive.tar"},
            {"Attributes": dict(attributes, archive="archive.tar")},
            {"Attributes": dict(attributes, path="other.py")},
        )
        for update in updates:
            with self.subTest(update=update):
                invalid = report(dict(row, **update))
                replay.return_value = invalid
                self.assertEqual(
                    secrets._verified_provenance_rows(secrets._report(invalid), records, replay), set(),
                )
        for invalid_replay in (
            report(row, row), report(dict(row, Entropy=0)),
            replace(child, returncode=0, stdout=b"[]"),
            replace(child, execution="budget"), replace(child, output_truncated=True),
        ):
            with self.subTest(replay=invalid_replay):
                replay.return_value = invalid_replay
                self.assertEqual(secrets._verified_provenance_rows(findings, records, replay), set())

    def _tracked_digest_fixture(self, value: str, *, untracked: bytes = b"") -> Path:
        binary = self._require_scanner()
        self.write_config(BASE_CONFIG + DECLARATION + """
[[rule]]
pattern = "*.json"
class = "config"
reason = "report fixtures"

[[rule]]
pattern = "*.raw"
class = "config"
reason = "payload fixtures"
""")
        self.add_file("pack.raw", TRACKED_PAYLOAD)
        self.add_file("report.json", self._digest_record(value))
        self.commit_all()
        if untracked:
            self.add_file("other.raw", untracked)
        return binary

    def test_untrusted_run_accepts_the_digest_of_a_tracked_file(self) -> None:
        for name, spelling in (
            ("sha256", str.lower), ("sha384", str.lower), ("sha512", str.lower), ("sha256", str.upper),
        ):
            with self.subTest(algorithm=name, spelling=spelling.__name__):
                digest = spelling(hashlib.new(name, TRACKED_PAYLOAD).hexdigest())
                binary = self._tracked_digest_fixture(digest)
                result, check = self._run_provenance(binary, None, 0, 0)
                self.assertEqual(report_object(check["measurement"])["verified_tracked_file_digests"], 1)
                self.assertNotIn(digest, result.stdout + result.stderr)

    def test_untrusted_run_applies_sha256_provenance(self) -> None:
        binary, _, digest = self._provenance_fixture()
        result, _ = self._run_provenance(binary, None, 0, 1)
        self.assertNotIn(digest, result.stdout + result.stderr)

    def test_untrusted_run_does_not_apply_digest_fields(self) -> None:
        binary = self._require_scanner()
        self.write_config(self._digest_field_config())
        self._add_digest_field_record()
        self.commit_all()
        result = self.run_qg("--tools-dir", str(binary.parent.parent), "check", "--json", "--only", "secrets")
        self.assertEqual(result.returncode, 1, result.stderr)
        check = self.check_by_id(self.parse_json(result), "secrets")
        self.assertEqual(check["outcome"], "fail")
        self.assertNotIn("verified_digest_fields", report_object(check.get("measurement") or {}))
        self.assertRegex(result.stderr, r"RuleID: +generic-api-key\b")

    def test_near_digests_stay_findings(self) -> None:
        tracked = hashlib.sha256(TRACKED_PAYLOAD).hexdigest()
        untracked = b"synthetic bytes that Git does not track"
        for case, value in (
            ("untracked", hashlib.sha256(untracked).hexdigest()),
            ("contains", tracked + "00"),
            ("truncated", tracked[:-1]),
        ):
            with self.subTest(case=case):
                binary = self._tracked_digest_fixture(value, untracked=untracked)
                result = self.run_qg(
                    "--tools-dir", str(binary.parent.parent), "check", "--json", "--only", "secrets",
                )
                self.assertEqual(result.returncode, 1, result.stderr)
                self.assertEqual(self.check_by_id(self.parse_json(result), "secrets")["outcome"], "fail")
                self.assertRegex(result.stderr, r"RuleID: +generic-api-key\b")

    def test_a_run_without_digest_width_values_hashes_nothing(self) -> None:
        self._require_scanner()
        self.add_file("pack.raw", TRACKED_PAYLOAD)
        self._plant("settings.txt")
        self.commit_all()
        with mock.patch.object(secrets, "hashlib", wraps=hashlib) as hashing:
            result, _, stderr = self._check()
        self.assertEqual(result.outcome, "fail", stderr)
        self.assertRegex(stderr, r"(?m)^RuleID:\s+github-pat$")
        self.assertEqual(hashing.mock_calls, [])

    def test_trusted_payload_verifies_exact_json_scalar(self) -> None:
        binary, trusted, digest = self._provenance_fixture()
        result, check = self._run_provenance(binary, trusted, 0, 1)
        self.assertEqual(report_value(check, "diagnostics", "exit_code"), 3)
        self.assertNotIn(digest, result.stderr)
        self.assertNotIn(digest, result.stdout)

        credential = _synthetic_credential()
        self.add_file("report.json", self._digest_record(digest, padding="0" * 500, credential=credential))
        result, _ = self._run_provenance(binary, trusted, 1, 1)
        self.assertIn("RuleID: github-pat", result.stderr)
        self.assertNotIn("RuleID: generic-api-key", result.stderr)
        self.assertNotIn(credential, result.stdout + result.stderr)

    def test_fragment_local_columns_verify_exact_json_scalar(self) -> None:
        binary, trusted, digest = self._provenance_fixture(
            pointer="/toy.token_reader", payload=b"quality-gate synthetic provenance\n",
        )
        fields = f'"toy.token_reader": "{digest}"'.encode()
        record = _fragmented_record(fields)
        self.add_file("report.json", record)
        scanner = runner.run(
            [*secrets._scanner_argv(binary), "--exit-code=3", "--report-format=json",
             "--report-path=-", "--", "report.json"],
            cwd=self.repo, env={}, limits=runner.RunLimits(budget_seconds=60, capture_limit=None),
        )
        self.assertEqual(scanner.returncode, 3, scanner.stderr_text)
        finding, = json.loads(scanner.stdout)
        self.assertEqual((finding["StartLine"], finding["StartColumn"]), (2, 106))
        self.assertEqual(record.splitlines()[1].index(b"token_reader") + 1, 306)

        result, _ = self._run_provenance(binary, trusted, 0, 1)
        self.assertNotIn(digest, result.stdout + result.stderr)

        credential = _synthetic_credential()
        self.add_file("report.json", _fragmented_record(fields + f', "credential": "{credential}"'.encode()))
        result, _ = self._run_provenance(binary, trusted, 1, 1)
        self.assertIn("RuleID: github-pat", result.stderr)
        self.assertNotIn(credential, result.stdout + result.stderr)

        self.add_file("pack.raw", b"different payload")
        result, _ = self._run_provenance(binary, trusted, 1, 0)
        self.assertIn("RuleID: generic-api-key", result.stderr)

    def _twin_slot_run(
        self, record: bytes, status: int, verified: int, *, name: str = "records/twin.json",
        declared: bool = False,
    ) -> tuple[subprocess.CompletedProcess[str], dict[str, object]]:
        binary = self._require_scanner()
        declarations = "".join(
            f"""
[[checks.secrets.sha256_provenance]]
record = "{name}"
pointer = "/{slot}/tokens_sha256"
payload = "{slot}.raw"
payload_sha256 = "{hashlib.sha256(payload).hexdigest()}"
"""
            for slot, payload in zip("ab", TWIN_PAYLOADS, strict=True)
        )
        self.write_config(BASE_CONFIG + DECLARATION + """
[[rule]]
pattern = "records/*.json*"
class = "config"
reason = "synthetic twin record"

[[rule]]
pattern = "*.raw"
class = "config"
reason = "synthetic twin payloads"
""" + (declarations if declared else ""))
        for slot, payload in zip("ab", TWIN_PAYLOADS, strict=True):
            self.add_file(f"{slot}.raw", payload)
        self.add_file(name, gzip.compress(record, mtime=0) if name.endswith(".gz") else record)
        self.commit_all()
        scanner = runner.run(
            [*secrets._scanner_argv(binary), "--exit-code=3", "--report-format=json",
             "--max-archive-depth=1", "--report-path=-", "--", name],
            cwd=self.repo, env={}, limits=runner.RunLimits(budget_seconds=60, capture_limit=None),
        )
        first, second = json.loads(scanner.stdout)
        self.assertEqual(first, second)
        trusted = self.trusted_directory("HEAD") if declared else None
        return self._run_provenance(binary, trusted, status, verified)

    def test_identical_rows_verify_when_every_slot_is_a_declared_digest(self) -> None:
        first, second = (hashlib.sha256(payload).hexdigest() for payload in TWIN_PAYLOADS)
        result, check = self._twin_slot_run(_twin_slot_record(first, second), 0, 2, declared=True)
        self.assertEqual(report_value(check, "measurement", "verified_tracked_file_digests"), 0)
        self.assertNotIn(first, result.stdout + result.stderr)

    def test_identical_rows_verify_when_every_slot_is_a_tracked_file_digest(self) -> None:
        first, second = (hashlib.sha256(payload).hexdigest() for payload in TWIN_PAYLOADS)
        _, check = self._twin_slot_run(_twin_slot_record(first, second), 0, 0)
        self.assertEqual(report_value(check, "measurement", "verified_tracked_file_digests"), 2)

    def test_identical_gzip_rows_verify_after_the_replay(self) -> None:
        first, second = (hashlib.sha256(payload).hexdigest() for payload in TWIN_PAYLOADS)
        record = _twin_slot_record(first, second, TWIN_GZIP_FRAGMENT_BYTES)
        _, check = self._twin_slot_run(record, 0, 0, name="records/twin.json.gz")
        self.assertEqual(report_value(check, "measurement", "verified_tracked_file_digests"), 2)

    def test_identical_rows_stay_findings_when_one_slot_is_a_credential(self) -> None:
        digest = hashlib.sha256(TWIN_PAYLOADS[0]).hexdigest()
        credential = digest.translate(str.maketrans("abcdef", "ghijkl"))
        record = _twin_slot_record(digest, credential)
        result, check = self._twin_slot_run(record, 1, 0, declared=True)
        self.assertEqual(report_value(check, "measurement", "verified_tracked_file_digests"), 0)
        self.assertEqual(result.stderr.count("RuleID: generic-api-key"), 2)
        self.assertNotIn(credential, result.stdout + result.stderr)

    def _tracked_rows(self, path: str, content: bytes, start: int, count: int) -> set[int]:
        payload = TWIN_PAYLOADS[0]
        digest = hashlib.sha256(payload).hexdigest()
        (self.evidence / path).write_bytes(content)
        (self.evidence / "a.raw").write_bytes(payload)
        width = content.index(digest.encode(), start) + len(digest) + 1 - start
        match = content[start:start + width].decode().replace(digest, "REDACTED")
        row = _synthetic_row(path, match, start, width)
        report = runner.RunResult((), "completed", 3, stdout=json.dumps([row] * count).encode())
        files = secrets._TrackedFiles(
            directory=self.evidence, paths={path: True, "a.raw": True}, tracked={path, "a.raw"},
        )
        findings = [secrets._parse_finding(row)] * count
        return secrets._tracked_digest_rows(findings, range(count), files, mock.Mock(return_value=report))

    def test_python_tracked_digest_counts_a_candidate_before_the_reported_column(self) -> None:
        digest = hashlib.sha256(TWIN_PAYLOADS[0]).hexdigest()
        unverified = "0" * 64
        content = f"A = {{'a': '{unverified}'}}; B = {{'a': '{digest}'}}\n".encode()
        start = content.index(b"'a'", content.index(b"B ="))
        self.assertEqual(self._tracked_rows("checksums.py", content, start, 1), set())
        control = f"A = {{'b': '{unverified}'}}; B = {{'a': '{digest}'}}\n".encode()
        self.assertEqual(self._tracked_rows("checksums.py", control, start, 1), {0})

    def test_each_candidate_span_is_checked_once_for_many_identical_rows(self) -> None:
        digest = hashlib.sha256(TWIN_PAYLOADS[0]).hexdigest()
        count = 40
        slots = ",".join(f"'k{slot:02}':{{'a':'{digest}'}}" for slot in range(count))
        content = ("{" + slots + "}\n").encode()
        start = content.index(b"'a'")
        checked = mock.Mock(wraps=secrets._HEX)
        with mock.patch.object(secrets, "_HEX", checked):
            self.assertEqual(self._tracked_rows("record.txt", content, start, count), set(range(count)))
        self.assertEqual(checked.fullmatch.call_count, count)

    def test_fragment_local_column_can_coincide_with_another_match(self) -> None:
        binary, trusted, digest = self._provenance_fixture(pointer="/toy.token_reader")
        rng = random.Random(43)
        credential = "".join(rng.choices(string.ascii_letters + string.digits, k=64))
        first = f'"toy.token_reader": "{digest}",'.encode()
        second = f'"other.token_reader": "{credential}"'.encode()
        self.add_file("report.json", _fragmented_record(first.ljust(198) + second))

        result, _ = self._run_provenance(binary, trusted, 1, 0)
        self.assertIn("Column: 106\nRuleID: generic-api-key", result.stderr)
        self.assertIn("Column: 306\nRuleID: generic-api-key", result.stderr)
        self.assertNotIn(credential, result.stdout + result.stderr)

        self.add_file("report.json", _fragmented_record(second))
        result, _ = self._run_provenance(binary, trusted, 1, 0)
        self.assertIn("RuleID: generic-api-key", result.stderr)

    def test_overlapping_match_spans_are_all_candidates(self) -> None:
        prefix = b'tokens_sha256": "'
        span = prefix + b"x" * 64 + b'"'
        offset = len(span) - 1 - prefix.index(b'"')
        record_bytes = span[:offset] + span
        pattern = secrets._DigestPattern(prefix=prefix, suffix=b'"', width=64)
        positions = secrets._literal_digest_positions
        self.assertEqual(
            positions(record_bytes, 0, len(record_bytes), pattern=pattern),
            (len(prefix), offset + len(prefix)),
        )
        self.assertEqual(
            positions(record_bytes, 1, len(record_bytes), pattern=pattern), (offset + len(prefix),),
        )
        candidates = secrets._LineCandidates(secrets._record(record_bytes))
        for index, start in enumerate((1, offset + 1)):
            candidates.add(index, 1, (start, len(record_bytes), len(span)), pattern)
        self.assertEqual(candidates.counts(lambda _: True), {0: 1})

    def test_nonmatching_payload_and_wrong_pointer_refuse_provenance(self) -> None:
        binary, trusted, digest = self._provenance_fixture()
        self.add_file("report.json", self._digest_record(digest).replace('"pack"', '"other"'))
        self._run_provenance(binary, trusted, 0, 0)

        self.add_file("report.json", self._digest_record(digest))
        self.add_file("pack.raw", b"different payload")
        result, _ = self._run_provenance(binary, trusted, 1, 0)
        self.assertIn("RuleID: generic-api-key", result.stderr)

    def test_same_digest_in_another_json_scalar_gets_no_provenance(self) -> None:
        binary, trusted, digest = self._provenance_fixture()
        self.add_file("report.json", json.dumps({
            "pack": [{"tokens_sha256": digest}, {"tokens_sha256": digest}],
        }))
        _, check = self._run_provenance(binary, trusted, 0, 0)
        self.assertEqual(report_value(check, "measurement", "verified_tracked_file_digests"), 2)

        self.add_file("report.json", json.dumps({
            "other": {"tokens_sha256": digest}, "pack": [{"tokens_sha256": digest}],
        }))
        result, check = self._run_provenance(binary, trusted, 0, 1)
        self.assertEqual(report_value(check, "measurement", "verified_tracked_file_digests"), 1)
        self.assertNotIn(digest, result.stdout + result.stderr)

    def test_repeated_digest_verifies_only_declared_spans_with_two_record_parses(self) -> None:
        binary = self._require_scanner()
        payload = b"synthetic bytes shared by three recorded digests\x00"
        digest = hashlib.sha256(payload).hexdigest()
        self.add_file("pack.raw", payload)
        self.add_file("report.json", json.dumps(
            {"pack": [{"tokens_sha256": digest}] * 3}, indent=2,
        ))
        declarations = tuple(
            secrets._Provenance("report.json", ("pack", str(index), "tokens_sha256"), "pack.raw", digest)
            for index in (0, 2)
        )
        stderr = io.StringIO()
        with (
            contextlib.redirect_stderr(stderr),
            mock.patch.object(secrets, "load_json", wraps=secrets.load_json) as parse,
        ):
            result = secrets._scan_verified(
                binary,
                ("pack.raw", "report.json"),
                proofs=secrets._PayloadProofs(declarations=declarations, tracked={"pack.raw"}),
                execution=secrets._VerifiedScannerExecution(
                    open_parent=files.parent_fd,
                    run=partial(
                        runner.run,
                        cwd=self.evidence,
                        env={},
                        limits=runner.RunLimits(budget_seconds=60, capture_limit=None),
                    ),
                    git_run=partial(secrets._secrets_git_command, self.repo, 60),
                ),
                checkout=secrets._ScanCheckout(root=self.repo, directory=self.evidence),
            )
        self.assertEqual(result.child.execution, "completed")
        self.assertEqual((result.verified, result.tracked_file_digests, result.unresolved), (2, 1, 0))
        self.assertEqual(parse.call_count, 4)

    def test_duplicate_json_member_cannot_claim_provenance(self) -> None:
        binary, trusted, digest = self._provenance_fixture()
        self.add_file("report.json", self._digest_record(digest).replace(
            '"tokens_sha256"', '"tokens_sha256": "placeholder", "tokens_sha256"',
        ))
        self._run_provenance(binary, trusted, 0, 0)

    def test_untracked_payload_leaves_finding(self) -> None:
        binary, trusted, _ = self._provenance_fixture(tracked_payload=False)
        result, _ = self._run_provenance(binary, trusted, 1, 0)
        self.assertIn("RuleID: generic-api-key", result.stderr)

    def test_symlinked_payload_leaves_finding(self) -> None:
        binary, trusted, _ = self._provenance_fixture()
        payload = self.repo / "pack.raw"
        payload.rename(self.repo / "original.raw")
        payload.symlink_to("original.raw")
        result, _ = self._run_provenance(binary, trusted, 1, 0)
        self.assertIn("RuleID: generic-api-key", result.stderr)

    def test_policy_from_ignores_candidate_only_declarations(self) -> None:
        binary, trusted, _ = self._provenance_fixture(declare_in_trusted=False)
        self._run_provenance(binary, trusted, 1, 0)

    def test_gzip_payload_hashes_decoded_bytes_from_tracked_regular_input(self) -> None:
        binary = self._require_scanner()
        payload = b"decoded synthetic provenance bytes\x00"
        digest = hashlib.sha256(payload).hexdigest()
        archive = gzip.compress(payload, mtime=0)
        operand = _gzip_operand(archive, len(payload))
        trusted = self._declare_typed_proof(operand, digest, self._digest_record(digest))
        path = self.add_file(operand.path, archive)
        self._run_provenance(binary, trusted, 1, 0)

        self.git("add", "--", operand.path)
        self._run_provenance(binary, trusted, 0, 1)
        self._run_provenance(binary, None, 0, 1)

        path.write_bytes(gzip.compress(payload, mtime=1))
        self._run_provenance(binary, trusted, 1, 0)
        original = self.base / "original.gz"
        original.write_bytes(archive)
        path.unlink()
        path.symlink_to(original)
        self._run_provenance(binary, trusted, 1, 0)

    def test_gzip_payload_requires_matching_decoded_digest_and_size(self) -> None:
        binary = self._require_scanner()
        payload = b"decoded synthetic provenance bytes\x00"
        archive = gzip.compress(payload, mtime=0)
        operand = _gzip_operand(archive, len(payload))
        self.add_file(operand.path, archive)
        correct_digest = hashlib.sha256(payload).hexdigest()
        for declaration, digest, status in (
            (operand, operand.compressed_sha256, 0),
            (replace(operand, decoded_size=len(payload) - 1), correct_digest, 1),
            (replace(operand, decoded_size=len(payload) + 1), correct_digest, 1),
        ):
            with self.subTest(declaration=declaration, digest=digest):
                trusted = self._declare_typed_proof(declaration, digest, self._digest_record(digest))
                self._run_provenance(binary, trusted, status, 0)

    def test_gzip_payload_keeps_record_proof_and_scans_both_archives(self) -> None:
        binary = self._require_scanner()
        neighbor, embedded = _synthetic_credential(), _synthetic_credential(44)
        payload = f'token = "{embedded}"\n'.encode()
        digest = hashlib.sha256(payload).hexdigest()
        archive = gzip.compress(payload, mtime=0)
        operand = _gzip_operand(archive, len(payload))
        self.add_file(operand.path, archive)
        record = self._digest_record(digest, credential=neighbor)
        trusted = self._declare_typed_proof(operand, digest, record, archive=True)
        result, check = self._run_provenance(binary, trusted, 1, 1)
        self.assertEqual(check["reason"], "Betterleaks reported 2 unresolved finding(s)")
        self.assertEqual(result.stderr.count("RuleID: github-pat"), 2)
        for path in (operand.path, "report.json.gz"):
            self.assertIn(f"path: {path!r}", result.stderr)
        for value in (digest, neighbor, embedded):
            self.assertNotIn(value, result.stdout + result.stderr)

        self.add_file("report.json.gz", gzip.compress(record.encode(), mtime=1))
        self._run_provenance(binary, trusted, 1, 0)

    def test_gzip_payload_reader_rejects_bad_members_and_compressed_overruns(self) -> None:
        payload = b"synthetic payload\x00"
        archive = gzip.compress(payload, mtime=0)
        path = self.evidence / "pack.gz"
        for invalid in (b"plain text", archive[:-1], archive + archive, archive + b"\x00",
                        archive[:-8] + b"\x00" * 4 + archive[-4:]):
            with self.subTest(invalid=invalid):
                path.write_bytes(invalid)
                self.assertIsNone(secrets._gzip_payload_digest(path, _gzip_operand(invalid, len(payload))))

        path.write_bytes(archive)
        operand = _gzip_operand(archive, len(payload))
        with mock.patch.object(secrets, "_MAX_COMPRESSED_BYTES", len(archive) - 1):
            self.assertIsNone(secrets._gzip_payload_digest(path, operand))
        with mock.patch.object(secrets, "_MAX_COMPRESSED_BYTES", len(archive)):
            self.assertEqual(secrets._gzip_payload_digest(path, operand), hashlib.sha256(payload).hexdigest())

    def test_gzip_payload_reader_enforces_decoded_cap(self) -> None:
        limit = secrets.MAX_GZIP_PAYLOAD_BYTES
        payload = b"x" * limit
        path = self.evidence / "pack.gz"
        archive = gzip.compress(payload, compresslevel=1, mtime=0)
        path.write_bytes(archive)
        self.assertEqual(
            secrets._gzip_payload_digest(path, _gzip_operand(archive, limit)),
            hashlib.sha256(payload).hexdigest(),
        )
        archive = gzip.compress(payload + b"x", compresslevel=1, mtime=0)
        path.write_bytes(archive)
        self.assertIsNone(secrets._gzip_payload_digest(path, _gzip_operand(archive, limit)))

    def test_gzip_payload_reuses_digest_for_same_operand(self) -> None:
        payload = b"synthetic payload\x00"
        archive = gzip.compress(payload, mtime=0)
        operand = _gzip_operand(archive, len(payload))
        path = self.evidence / operand.path
        path.write_bytes(archive)
        digest = hashlib.sha256(payload).hexdigest()
        correct = secrets._Provenance("report.json", ("first",), operand, digest)
        wrong = replace(correct, pointer=("second",), payload_sha256="0" * 64)
        reader = secrets._GitPayloadReader(partial(secrets._secrets_git_command, self.repo, 60))
        with mock.patch.object(secrets, "_gzip_payload_digest", wraps=secrets._gzip_payload_digest) as read:
            pinned = list(secrets._pinned_payloads(self.evidence, [correct, wrong], reader))
        self.assertEqual(pinned, [correct])
        read.assert_called_once_with(path, operand)

    def _gzip_fixture(
        self, record: bytes, payload: bytes, *, decoded_pin: str | None = None, tracked: bool = True,
    ) -> tuple[Path, Path]:
        binary = self._require_scanner()
        archive = gzip.compress(record, mtime=0)
        self.write_config(BASE_CONFIG + DECLARATION + f"""
[[rule]]
pattern = "*.json.gz"
class = "config"
reason = "compressed report fixtures"

[[rule]]
pattern = "*.raw"
class = "config"
reason = "payload fixtures"

[[checks.secrets.sha256_provenance]]
record = "report.json.gz"
pointer = "/pack/0/tokens_sha256"
payload = "pack.raw"
payload_sha256 = "{hashlib.sha256(payload).hexdigest()}"
compressed_sha256 = "{hashlib.sha256(archive).hexdigest()}"
decoded_sha256 = "{decoded_pin or hashlib.sha256(record).hexdigest()}"
""")
        self.add_file("pack.raw", payload)
        if tracked:
            self.add_file("report.json.gz", archive)
        self.commit_all()
        if not tracked:
            self.add_file("report.json.gz", archive)
        revision = self.git("rev-parse", "HEAD").stdout.strip()
        return binary, self.trusted_directory(revision, name=f"trusted-{revision}")

    def test_gzip_proof_requires_both_captured_hashes(self) -> None:
        payload = b"gzip proof synthetic payload\x00"
        digest = hashlib.sha256(payload).hexdigest()
        record = self._digest_record(digest).encode()
        binary, trusted = self._gzip_fixture(record, payload)
        result, _ = self._run_provenance(binary, trusted, 0, 1)
        self.assertNotIn(digest, result.stdout + result.stderr)
        self._run_provenance(binary, None, 0, 1)

        self.add_file("report.json.gz", gzip.compress(record, mtime=1))
        self._run_provenance(binary, trusted, 0, 0)

        self.add_file("report.json.gz", gzip.compress(record, mtime=0))
        self.add_file("pack.raw", b"different payload")
        self._run_provenance(binary, trusted, 1, 0)

    def test_gzip_with_wrong_decoded_pin_or_untracked_archive_refuses_provenance(self) -> None:
        payload = b"gzip proof synthetic payload\x00"
        record = self._digest_record(hashlib.sha256(payload).hexdigest()).encode()
        binary, trusted = self._gzip_fixture(record, payload, tracked=False)
        self._run_provenance(binary, trusted, 0, 0)

        binary, trusted = self._gzip_fixture(record, payload, decoded_pin="0" * 64)
        self._run_provenance(binary, trusted, 0, 0)

    def test_gzip_proof_keeps_same_line_and_nested_findings(self) -> None:
        payload = b"gzip proof synthetic payload\x00"
        digest = hashlib.sha256(payload).hexdigest()
        credential = _synthetic_credential()
        nested_credential = _synthetic_credential(43)
        nested = base64.b64encode(f'token = "{nested_credential}"'.encode()).decode()
        record = self._digest_record(digest, credential=credential, embedded=nested).encode()
        binary, trusted = self._gzip_fixture(record, payload)
        result, check = self._run_provenance(binary, trusted, 1, 1)
        self.assertEqual(check["reason"], "Betterleaks reported 2 unresolved finding(s)")
        self.assertEqual(result.stderr.count("RuleID: github-pat"), 2)
        for value in (digest, credential, nested_credential, nested):
            self.assertNotIn(value, result.stdout + result.stderr)

    def test_ambiguous_and_duplicate_json_gzip_coordinates_refuse_provenance(self) -> None:
        payload = b"gzip proof synthetic payload\x00"
        digest = hashlib.sha256(payload).hexdigest()
        for record in (
            json.dumps({"pack": [{"tokens_sha256": digest}] * 2}).encode(),
            self._digest_record(digest).replace(
                '"tokens_sha256"', '"tokens_sha256": "placeholder", "tokens_sha256"',
            ).encode(),
            self._digest_record(digest, invalid="replace").encode().replace(b"replace", b"\xff"),
        ):
            with self.subTest(record=record):
                binary, trusted = self._gzip_fixture(record, payload)
                self._run_provenance(binary, trusted, 0, 0)

    def test_gzip_reader_rejects_corruption_extra_members_and_size_overruns(self) -> None:
        record = b'{"record": "synthetic"}\n'
        archive = gzip.compress(record, mtime=0)
        path = self.evidence / "report.json.gz"
        for invalid in (b"plain text", archive[:-1], archive + archive, archive + b"\x00",
                        archive[:-8] + b"\x00" * 4 + archive[-4:]):
            with self.subTest(invalid=invalid):
                path.write_bytes(invalid)
                self.assertIsNone(secrets._read_gzip_record(path))

        path.write_bytes(archive)
        with mock.patch.object(secrets, "_MAX_COMPRESSED_BYTES", len(archive) - 1):
            self.assertIsNone(secrets._read_gzip_record(path))
        with mock.patch.object(secrets, "_MAX_RECORD_BYTES", len(record) - 1):
            self.assertIsNone(secrets._read_gzip_record(path))
        with (
            mock.patch.object(secrets, "_MAX_COMPRESSED_BYTES", len(archive)),
            mock.patch.object(secrets, "_MAX_RECORD_BYTES", len(record)),
        ):
            decoded = secrets._read_gzip_record(path)
            assert decoded is not None
            self.assertEqual(decoded.content, record)

        oversized = b'{"record":"' + b"x" * (16 << 20) + b'"}'
        path.write_bytes(gzip.compress(oversized, mtime=0))
        self.assertIsNone(secrets._read_gzip_record(path))

    def test_gzip_replay_requires_the_same_bounded_identical_row_count(self) -> None:
        finding = {
            "File": "report.json.gz", "RuleID": "generic-api-key", "StartLine": 1, "EndLine": 1,
            "StartColumn": 1, "EndColumn": 2, "Tags": [],
        }

        def child(rows: Sequence[Mapping[str, object]]) -> runner.RunResult:
            return runner.RunResult((), "completed", 3 if rows else 0, stdout=json.dumps(rows).encode())

        replay = mock.Mock(return_value=child([finding]))
        parsed = secrets._parse_finding(finding)
        counted = secrets._counted_direct_rows
        self.assertEqual(counted([parsed], {0: 1}, replay, archive_depth=1), {0})
        replay.assert_called_once_with(["report.json.gz"], ("--max-archive-depth=1", "--max-decode-depth=0"))
        self.assertEqual(counted([parsed, parsed], {0: 2, 1: 2}, replay, archive_depth=1), set())
        replay.return_value = child([finding, finding])
        self.assertEqual(counted([parsed, parsed], {0: 2, 1: 2}, replay, archive_depth=1), {0, 1})
        self.assertEqual(counted([parsed, parsed], {0: 1, 1: 1}, replay, archive_depth=1), set())
        other = secrets._parse_finding(dict(finding, Tags=["decoded:base64"]))
        replay.return_value = child([finding, dict(finding, Tags=["decoded:base64"])])
        self.assertEqual(counted([parsed, other], {0: 2}, replay, archive_depth=1), set())

        for invalid in (
            child([]), child([finding, finding]), child([dict(finding, Tags=["decoded:base64"])]),
            runner.RunResult((), "completed", 3, stdout=b"{}"),
            runner.RunResult((), "completed", 3, stdout=child([finding]).stdout, output_truncated=True),
            runner.RunResult((), "budget", None),
        ):
            with self.subTest(invalid=invalid):
                replay.return_value = invalid
                self.assertEqual(counted([parsed], {0: 1}, replay, archive_depth=1), set())

    def test_interrupted_verified_scan_discards_child_output(self) -> None:
        child = runner.RunResult(
            (), "budget", None, stdout=b"incomplete report", stderr=b"scanner output",
            output_tail=b"scanner output", output_bytes=31,
        )
        launch = mock.Mock(return_value=child)
        result = secrets._scan_verified(
            Path(sys.executable),
            [],
            proofs=secrets._PayloadProofs(declarations=(), tracked=set()),
            execution=secrets._VerifiedScannerExecution(
                open_parent=files.parent_fd, run=launch,
                git_run=partial(secrets._secrets_git_command, self.repo, 60),
            ),
            checkout=secrets._ScanCheckout(root=self.repo, directory=self.evidence),
        )
        self.assertEqual(
            result.child, replace(child, stdout=b"", stderr=b"", output_tail=b"", output_bytes=0),
        )
        self.assertEqual((result.unresolved, result.verified, result.declared_digest_fields), (0, 0, ()))
        launch.assert_called_once()

    def test_structured_report_must_be_complete_and_consistent(self) -> None:
        for code, report in ((0, b"bad"), (3, b"[]"), (0, b"[{}]"), (3, b"[{}]"), (1, b"[]")):
            with self.subTest(code=code, report=report):
                child = runner.RunResult((), "completed", code, stdout=report)
                with self.assertRaisesRegex(ValueError, "Betterleaks"):
                    secrets._scan_verified(
                        Path(sys.executable),
                        [],
                        proofs=secrets._PayloadProofs(declarations=(), tracked=set()),
                        execution=secrets._VerifiedScannerExecution(
                            open_parent=files.parent_fd, run=mock.Mock(return_value=child),
                            git_run=partial(secrets._secrets_git_command, self.repo, 60),
                        ),
                        checkout=secrets._ScanCheckout(root=self.repo, directory=self.evidence),
                    )

    def test_structured_report_names_wrong_type_start_line(self) -> None:
        report = [
            dict(File="report.json", RuleID="generic-api-key", StartLine="1",
                 EndLine=1, StartColumn=1, EndColumn=2),
        ]
        child = runner.RunResult((), "completed", 3, stdout=json.dumps(report).encode())
        with self.assertRaisesRegex(ValueError, "^Betterleaks report has invalid StartLine$"):
            secrets._report(child)

    def test_provenance_declarations_reject_invalid_rows(self) -> None:
        row = {
            "record": "report.json", "pointer": "/a~1b/~0c",
            "payload": "data.raw", "payload_sha256": "0" * 64,
        }
        valid = secrets._secrets_provenance({"sha256_provenance": [row]}, self.config_path, "secrets")
        self.assertEqual(valid[0].pointer, ("a/b", "~c"))
        invalid_proofs: tuple[object, ...] = (
            {}, [42], [dict(row, record="report.txt")], [dict(row, payload="report.json")],
            [dict(row, payload="../data.raw")], [dict(row, payload_sha256="bad")],
            [dict(row, pointer="/a~2b")], [row, row],
        )
        for invalid in invalid_proofs:
            with self.subTest(invalid=invalid), self.assertRaises(ConfigError):
                secrets._secrets_provenance({"sha256_provenance": invalid}, self.config_path, "secrets")

        compressed_pin, decoded_pin = "1" * 64, "2" * 64
        gzip_row = dict(
            row, record="report.json.gz", compressed_sha256=compressed_pin, decoded_sha256=decoded_pin,
        )
        gzip_proof, = secrets._secrets_provenance(
            {"sha256_provenance": [gzip_row]}, self.config_path, "secrets",
        )
        self.assertEqual(gzip_proof.gzip, secrets._GzipDigests(compressed_pin, decoded_pin))
        for invalid in (
            dict(row, record="report.json.gz"), dict(row, compressed_sha256=compressed_pin),
            dict(gzip_row, compressed_sha256="g" * 64), dict(gzip_row, decoded_sha256="A" * 64),
            {key: value for key, value in gzip_row.items() if key != "decoded_sha256"},
        ):
            with self.subTest(invalid=invalid), self.assertRaises(ConfigError):
                secrets._secrets_provenance({"sha256_provenance": [invalid]}, self.config_path, "secrets")

    def test_git_payload_declarations_reject_invalid_origin_and_duplicate_pointer(self) -> None:
        operand = dict(path="proofs/file.raw", commit="0" * 40, blob="1" * 40, size=10)
        row = dict(record="report.json", pointer="/tokens_sha256", payload=operand, payload_sha256="2" * 64)
        parsed, = secrets._secrets_provenance({"sha256_provenance": [row]}, self.config_path, "secrets")
        self.assertEqual(parsed.payload, secrets._GitPayload("proofs/file.raw", "0" * 40, "1" * 40, 10))
        for invalid in (
            dict(operand, path="../data.raw"), dict(operand, path="report.json"),
            dict(operand, path="proofs/*.raw"), dict(operand, commit="HEAD"),
            dict(operand, commit="a" * 39), dict(operand, blob="a" * 64),
            dict(operand, size=-1), dict(operand, size=True),
            dict(operand, size=secrets.MAX_GIT_PAYLOAD_BYTES + 1),
            dict(operand, alternate_path="extra.raw"),
            {key: value for key, value in operand.items() if key != "size"},
        ):
            with self.subTest(invalid=invalid), self.assertRaises(ConfigError):
                secrets._secrets_provenance(
                    {"sha256_provenance": [dict(row, payload=invalid)]}, self.config_path, "secrets",
                )
        with self.assertRaises(ConfigError):
            secrets._secrets_provenance(
                {"sha256_provenance": [row, dict(row, payload="proofs/local.raw")]},
                self.config_path, "secrets",
            )

    def test_gzip_payload_declarations_require_exact_keys_and_values(self) -> None:
        operand = dict(path="proofs/file.gz", compressed_sha256="1" * 64, decoded_size=10)
        row = dict(record="report.json", pointer="/tokens_sha256", payload=operand, payload_sha256="2" * 64)
        parsed, = secrets._secrets_provenance({"sha256_provenance": [row]}, self.config_path, "secrets")
        self.assertEqual(parsed.payload, secrets._GzipPayload("proofs/file.gz", "1" * 64, 10))
        for invalid in (
            dict(operand, path="/absolute.gz"), dict(operand, path="../file.gz"),
            dict(operand, path="proofs/*.gz"), dict(operand, path="report.json"),
            dict(operand, compressed_sha256="A" * 64), dict(operand, compressed_sha256="1" * 63),
            dict(operand, decoded_size=-1), dict(operand, decoded_size=True),
            dict(operand, decoded_size=secrets.MAX_GZIP_PAYLOAD_BYTES + 1),
            dict(operand, commit="0" * 40, blob="1" * 40, size=10),
            {key: value for key, value in operand.items() if key != "decoded_size"},
        ):
            with self.subTest(invalid=invalid), self.assertRaises(ConfigError):
                secrets._secrets_provenance(
                    {"sha256_provenance": [dict(row, payload=invalid)]}, self.config_path, "secrets",
                )

    def test_python_provenance_declaration_requires_assignment_and_key(self) -> None:
        row = {
            "record": "checksums.py", "pointer": "/DIGESTS/one~1two~0three",
            "payload": "data.raw", "payload_sha256": "0" * 64,
        }
        valid, = secrets._secrets_provenance({"sha256_provenance": [row]}, self.config_path, "secrets")
        self.assertEqual(valid.pointer, ("DIGESTS", "one/two~three"))
        gzip_fields = dict(path="data.gz", compressed_sha256="0" * 64, decoded_size=1)
        compressed, = secrets._secrets_provenance(
            {"sha256_provenance": [dict(row, payload=gzip_fields)]}, self.config_path, "secrets",
        )
        self.assertEqual(compressed.payload, secrets._GzipPayload("data.gz", "0" * 64, 1))
        for invalid in (
            dict(row, pointer="/DIGESTS"), dict(row, pointer="/DIGESTS/key/extra"),
            dict(row, pointer="/1DIGESTS/key"), dict(row, pointer="/while/key"),
            dict(row, pointer="/DIGESTS/"), dict(row, payload="checksums.py"),
            dict(row, compressed_sha256="0" * 64),
            dict(row, payload={"path": "data.raw", "commit": "1" * 40, "blob": "2" * 40, "size": 1}),
            dict(row, payload=dict(gzip_fields, decoded_size=-1)),
        ):
            with self.subTest(invalid=invalid), self.assertRaises(ConfigError):
                secrets._secrets_provenance({"sha256_provenance": [invalid]}, self.config_path, "secrets")

    def test_unattested_match_locations_do_not_verify(self) -> None:
        digest = hashlib.sha256(b"example source").hexdigest()
        record_bytes = json.dumps({"tokens_sha256": digest}).encode()
        record = secrets._Record(record_bytes, (0,), {digest: [("tokens_sha256",)]})
        finding = {
            "RuleID": "generic-api-key", "File": "report.json", "Secret": "REDACTED",
            "Match": 'tokens_sha256": "REDACTED"', "StartLine": 1, "EndLine": 1,
            "StartColumn": 3, "EndColumn": len(record_bytes) - 1,
            "Attributes": {"path": "report.json", "resource": "fs.content"},
        }
        records = {"report.json": record}
        self.assertEqual(secrets._verified_finding_rows([secrets._parse_finding(finding)], records), {0: 1})
        observations = [secrets._parse_finding(row) for row in (
            finding, dict(finding, Secret="incorrect redaction"), finding,
        )]
        self.assertEqual(secrets._verified_finding_rows(observations, records), {0: 1, 2: 1})
        for changed in (
            {"EndLine": 2}, {"EndColumn": len(record_bytes) + 1}, {"StartColumn": 1},
            {"StartColumn": 4, "EndColumn": len(record_bytes)},
            {"Match": "unrelated"}, {"Match": 123},
            {"Match": 'REDACTEDtokens_sha256": "REDACTED"'},
            {"Secret": "incorrect redaction"}, {"Tags": ["decoded:base64"]},
            {"Attributes": {"path": "report.json", "resource": "fs.archive"}},
        ):
            with self.subTest(changed=changed):
                parsed = secrets._parse_finding(dict(finding, **changed))
                self.assertEqual(secrets._verified_finding_rows([parsed], records), {})

    def test_oversized_record_gets_no_verification(self) -> None:
        declaration = secrets._Provenance("report.json", ("tokens_sha256",), "pack.raw", "0" * 64)
        path = declaration.record
        (self.evidence / path).write_text("{}", encoding="utf-8")
        with mock.patch.object(secrets, "_MAX_RECORD_BYTES", 1):
            self.assertEqual(secrets._verified_records(self.evidence, [path], {path: [declaration]}), {})
