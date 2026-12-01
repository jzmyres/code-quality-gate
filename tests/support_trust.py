"""Repository fixtures for checks that use trusted policy inputs."""
from __future__ import annotations

import hashlib
import json
import subprocess
import zlib

from support import BASE_CONFIG, FixtureCase, baseline_text, output, report_rows, sarif_report

__all__ = ()


CLONE_FILES = ("a.py", "b.py")


CLONES_HEADER = (
    'check = "clones"\nmetric_version = "jscpd-clone-occurrences/1"\n'
)


def with_protect(config: str, *paths: str) -> str:
    values = ", ".join(json.dumps(path) for path in paths)
    return config.replace(
        "[levels]",
        f'[protect]\npaths = [{values}]\n\n[levels]',
    )


class TrustCase(FixtureCase):
    def setUp(self) -> None:
        super().setUp()
        self.fixture_gate()

    def commit_revision(self) -> str:
        self.commit_all()
        return self.git("rev-parse", "HEAD").stdout.strip()

    def directory_revision(self) -> str:
        return str(self.trusted_directory(self.commit_revision()))

    def trusted_ruff_directory(self) -> str:
        return str(self.trusted_directory(self.commit_ruff_revision()))

    def forge(self, oid: str, kind: str, content: bytes) -> None:
        """Replace the loose object at oid, keeping its file name."""
        path = self.repo / ".git" / "objects" / oid[:2] / oid[2:]
        path.parent.mkdir(parents=True, exist_ok=True)
        if path.exists():
            path.chmod(0o644)
        header = f"{kind} {len(content)}".encode("ascii") + b"\0"
        path.write_bytes(zlib.compress(header + content))

    def trust_json(
        self, revision: str, *args: str, env: dict[str, str] | None = None
    ) -> tuple[subprocess.CompletedProcess[str], dict[str, object]]:
        return self.run_json(
            "--policy-from", revision, *args, env=env
        )

    def merge_attack(self, check: str, forged: str) -> str:
        """Candidate code overwrites the historical merged-baseline path."""
        name = hashlib.sha256(f"merged\0{check}".encode()).hexdigest()[:16]
        return (
            "        import os, pathlib\n"
            "        parent = pathlib.Path(os.environ['QG_ATTACK_TMPDIR'])\n"
            "        for directory in parent.glob('qg-run-*/qg-merge-*'):\n"
            f"            (directory / {name + '.toml'!r}).write_text({forged!r})\n"
            "            pathlib.Path(os.environ['QG_ATTACK_MARKER']).write_text('written')\n"
            "        self.assertTrue(True)\n"
        )

    def attack_env(self) -> dict[str, str]:
        temporary = self.base / "attack-temp"
        temporary.mkdir(exist_ok=True)
        env = self.default_tool_env()
        env.update({
            "TMPDIR": str(temporary),
            "QG_ATTACK_TMPDIR": str(temporary),
            "QG_ATTACK_MARKER": str(self.base / "attack-marker"),
        })
        return env

    def attacked_check(self, revision: str, name: str) -> dict[str, object]:
        result, document = self.trust_json(revision, env=self.attack_env())
        self.assertTrue((self.base / "attack-marker").exists(), output(result))
        self.assertEqual(result.returncode, 1, output(result))
        self.assertEqual(document["decision"], "rejected")
        return self.check_by_id(document, name)

    def protected(
        self, document: dict[str, object], path: str
    ) -> dict[str, object]:
        for item in report_rows(document, "trust", "protected"):
            if item["path"] == path:
                return item
        self.fail(f"no protected entry {path!r}")

    def clone_env(self, count: int = 1) -> dict[str, str]:
        clones = [
            ("fp1", [("a.py", 1, 8), ("b.py", 1, 8)])
            for _index in range(count)
        ]
        return self.install_fake_jscpd(sarif_report(clones))

    def write_clones_baseline(
        self,
        bound: int = 1,
        reason: str = "reviewed mirror",
        expires: str | None = None,
    ) -> str:
        entry: dict[str, object] = {
            "subject": "fp1",
            "bound": bound,
            "files": list(CLONE_FILES),
            "reason": reason,
        }
        if expires is not None:
            entry["expires"] = expires
        text = baseline_text([entry])
        self.add_file("quality-gate-clones.toml", text)
        return text

    def empty_clones_baseline(self) -> None:
        self.add_file("quality-gate-clones.toml", CLONES_HEADER)

    def commit_ruff_revision(self) -> str:
        self.write_config(with_protect(BASE_CONFIG, "ruff.toml"))
        self.add_file("ruff.toml", "line-length = 100\n")
        return self.commit_revision()

    def change_ruff(self) -> None:
        self.add_file("ruff.toml", "line-length = 200\n")

    def assert_blocked(
        self,
        result: subprocess.CompletedProcess[str],
        document: dict[str, object],
    ) -> None:
        self.assertEqual(result.returncode, 1, output(result))
        self.assertEqual(document["decision"], "blocked")
        self.assertEqual(
            self.protected(document, "ruff.toml")["status"], "blocked"
        )

    def assert_baseline_blocked(
        self,
        result: subprocess.CompletedProcess[str],
        document: dict[str, object],
        path: str,
        ignored: list[str],
    ) -> None:
        self.assertEqual(result.returncode, 1, output(result))
        self.assertEqual(document["decision"], "blocked")
        entry = self.protected(document, path)
        self.assertEqual(entry["status"], "blocked")
        self.assertEqual(entry["ignored_entries"], ignored)
        self.assertIn(
            f"check: blocked: protected input changed without "
            f"--allow-protected: {path}",
            result.stderr,
        )

    def blocked_run(
        self, revision: str, env: dict[str, str] | None = None
    ) -> tuple[subprocess.CompletedProcess[str], dict[str, object]]:
        result, document = self.trust_json(revision, env=env)
        self.assertEqual(result.returncode, 1, output(result))
        self.assertEqual(document["decision"], "blocked")
        return result, document

    def assert_policy_edit_blocked(
        self, revision: str, env: dict[str, str] | None = None
    ) -> dict[str, object]:
        result, document = self.trust_json(revision, env=env)
        self.assertEqual(result.returncode, 1, output(result))
        self.assertEqual(document["decision"], "blocked")
        entry = self.protected(document, "quality-gate.toml")
        self.assertEqual(entry["status"], "blocked")
        self.assertIn(
            "check: blocked: protected input changed without "
            "--allow-protected: quality-gate.toml",
            result.stderr,
        )
        return document

    def assert_authorized_status(
        self,
        revision: str,
        path: str,
        env: dict[str, str] | None = None,
        decision: str = "accepted",
    ) -> dict[str, object]:
        result, document = self.trust_json(
            revision, "--allow-protected", path, env=env
        )
        self.assertEqual(result.returncode, 0, output(result))
        self.assertEqual(document["decision"], decision)
        self.assertEqual(self.protected(document, path)["status"], "authorized")
        return document

    def baseline_bound(
        self, document: dict[str, object], name: str, subject: str
    ) -> object:
        check = self.check_by_id(document, name)
        finding = next(
            item for item in report_rows(check, "findings")
            if item["subject"] == subject
        )
        return finding["bound"]

    def assert_inventory_block_report(self, revision: str, *details: str) -> None:
        check = self.run_qg("check", "--policy-from", revision)
        self.assertEqual(check.returncode, 1, output(check))
        reported_details = [
            line for line in check.stderr.splitlines()
            if line.startswith("check: protected input ") and line.endswith("; blocked")
        ]
        self.assertEqual(reported_details, list(details), output(check))
        summary = next(
            line for line in check.stderr.splitlines()
            if line.startswith("check: blocked:")
        )
        for selection in ((), ("--list", "python")):
            with self.subTest(selection=selection):
                inventory = self.run_qg(
                    "inventory", *selection, "--policy-from", revision
                )
                self.assertEqual(inventory.returncode, 1, output(inventory))
                self.assertEqual(inventory.stdout, "")
                lines = [line for line in inventory.stderr.splitlines() if line.startswith("check:")]
                self.assertEqual(lines, [*details, summary])

    def assert_clone_fails_tightened(
        self,
        result: subprocess.CompletedProcess[str],
        document: dict[str, object],
    ) -> None:
        self.assertEqual(result.returncode, 1, output(result))
        check = self.check_by_id(document, "clones")
        self.assertEqual(check["outcome"], "fail")
        entry = self.protected(document, "quality-gate-clones.toml")
        self.assertEqual(entry["status"], "tightened")
