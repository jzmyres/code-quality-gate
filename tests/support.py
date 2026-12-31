"""Shared helpers for the code-quality-gate tests.

The test process and the gate entry point can both run under covrun.
"""
from __future__ import annotations

import ast
import contextlib
import io
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import textwrap
import threading
import time
import traceback
import unittest
from collections.abc import Callable, Iterator, Mapping
from dataclasses import dataclass, replace
from pathlib import Path
from types import SimpleNamespace
from typing import TYPE_CHECKING, NotRequired, TypedDict, Unpack, override
from unittest import mock

__all__ = ()

if TYPE_CHECKING:
    from quality_gate.adapter_core import AdapterContext
    from quality_gate.gate_result import CheckResult, CoverageEvidence
    from quality_gate.graph_evidence import Extraction
    from quality_gate.languages import FunctionShape, Language, MutationAttempt
    from quality_gate.policy import AdapterSpec, CheckDef, Config, ConfigDocument
    from quality_gate.python_lang import _PythonFunction
    from quality_gate.runner import RunLimits


GATE = Path(__file__).resolve().parent.parent
QG = GATE / "qg.py"
PARTIAL_EXIT = 3
JSCPD_VERSION = "5.4.1"
RUFF_VERSION = "0.17.0"
TOOLS_LOCK = GATE / "tools.lock.toml"
SHARD_RUNNER = "quality_gate/test_shards.py"
SHARD_COMMAND = json.dumps(["{python}", SHARD_RUNNER, "-s", "tests"])
if str(GATE) not in sys.path:
    sys.path.insert(0, str(GATE))
_REAL_PROFILE_VALIDATE: Callable[..., object] | None = None


def inheriting(command: list[str], environment: Mapping[str, str]) -> list[str]:
    """Start COMMAND with ENVIRONMENT set over the environment this process inherited.

    Launch the result without an environment of its own, so a variable the suite was given, such as
    the gate's Bash trace startup, reaches the child without this process reading it.
    """
    return ["/usr/bin/env", *(f"{name}={value}" for name, value in environment.items()), *command]


def search_path(first: Path | str) -> str:
    """Put one directory ahead of the directories this process searches for programs."""
    return os.pathsep.join([str(first), *os.get_exec_path()])


@contextlib.contextmanager
def real_profile() -> Iterator[None]:
    """Run policy loading with the standard profile active despite FixtureCase isolation."""
    from quality_gate import profile

    with mock.patch.object(profile, "validate", _REAL_PROFILE_VALIDATE):
        yield


@contextlib.contextmanager
def caller_environment(environment: Mapping[str, str]) -> Iterator[None]:
    """Run gate code in this process as if its caller had set ENVIRONMENT.

    A child launched without an environment of its own receives this one, and the lookups that depend on
    the caller's environment use its entries.
    """
    from quality_gate import runner

    child, exec_path, which = runner._child_environment, os.get_exec_path, shutil.which

    def inherit(
        env: dict[str, str] | Path | None,
    ) -> tuple[dict[str, str], tuple[str, ...]]:
        resolved, prefix = child(env)
        return (dict(environment) if resolved is None else resolved), prefix

    def search(env: Mapping[str, str] | None = None) -> list[str]:
        return exec_path(environment if env is None else env)

    def find(cmd: str, mode: int = os.F_OK | os.X_OK, path: str | None = None) -> str | None:
        return which(cmd, mode, os.pathsep.join(exec_path(environment)) if path is None else path)

    with (
        mock.patch.object(runner, "_child_environment", inherit),
        mock.patch.object(os, "get_exec_path", search),
        mock.patch.object(shutil, "which", find),
        mock.patch.object(tempfile, "tempdir", environment.get("TMPDIR", tempfile.gettempdir())),
        mock.patch.object(Path, "home", lambda: Path(environment["HOME"])),
    ):
        yield


class RunOptions(TypedDict):
    limits: RunLimits
    cwd: NotRequired[os.PathLike[str] | str | None]
    env: NotRequired[dict[str, str] | None]
    stdin: NotRequired[bytes | None]


_EVENT_POLL_SECONDS = 0.01


class DrivenClock:
    """A monotonic clock that stands still except where its test moves it.

    Each jump adds its seconds once, at the first reading after its condition holds. Each reading after the
    last jump adds STEP. Work that a test starts therefore has as long as the host needs.
    """

    def __init__(self, *jumps: tuple[Callable[[], bool], float], step: float = 0.0) -> None:
        self.now = 0.0
        self.step = step
        self._jumps = list(jumps)
        self._lock = threading.RLock()

    def monotonic(self) -> float:
        with self._lock:
            if not self._jumps:
                self.now += self.step
            elif self._jumps[0][0]():
                self.now += self._jumps.pop(0)[1]
            return self.now

    @contextlib.contextmanager
    def driving(self, *, mutation_clock: DrivenClock | None = None) -> Iterator[None]:
        """Make this the gate's time source, with a separate one for the mutation budget if given."""
        from quality_gate import mutation

        budget = self if mutation_clock is None else mutation_clock
        with (
            mock.patch.object(time, "monotonic", self.monotonic),
            mock.patch.object(mutation, "time", SimpleNamespace(monotonic=budget.monotonic)),
        ):
            yield


def wait_until(condition: Callable[[], bool]) -> None:
    """Poll for an event however long the host takes; the suite's own budget ends a wait that never does."""
    while not condition():
        time.sleep(_EVENT_POLL_SECONDS)


def written(path: Path) -> bool:
    """Whether a child has written PATH, beyond creating it."""
    return path.is_file() and path.stat().st_size > 0


def process_state(pid: int) -> str | None:
    """Return the state letter of PID, or None once it is gone."""
    try:
        record = Path(f"/proc/{pid}/stat").read_bytes()
    except (FileNotFoundError, ProcessLookupError):
        return None
    return record.rpartition(b")")[2].split()[0].decode("ascii")


class UncheckedGitLaunchError(AssertionError):
    pass


BASE_CONFIG = """\
schema = 2

[checks.smoke]
adapter = "source_chars"

"""

SECRETS_CHECK = """
[checks.secrets]
adapter = "secrets"
"""

BASE_FILES = {
    "a.py": "print('a')\n",
    "README.md": "# fixture\n",
    ".gitignore": f"__pycache__/\n{SHARD_RUNNER}\n",
}

PYTHON_TEST_HEADER = (
    "import pathlib\n"
    "import sys\n"
    "import unittest\n"
    "sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))\n"
)


UNITTEST_COMMAND = '["{python}", "-m", "unittest", "discover", "-s", "tests"]'


def suite_block(identifier: str, run: str = UNITTEST_COMMAND) -> str:
    return (
        f'[checks.{identifier}]\nadapter = "tests"\n[checks.{identifier}.python]\n'
        f"run = {run}\n"
    )


def tests_config_lines() -> list[str]:
    return ["schema = 2", "", *suite_block("tests").splitlines()]


FAKE_JSCPD = """\
#!@PYTHON@
import json
import os
import pathlib
import sys

args = sys.argv[1:]
if "--fail-on-empty" not in args:
    print("fake jscpd: --fail-on-empty missing", file=sys.stderr)
    sys.exit(9)
args_file = os.environ.get("QG_FAKE_ARGS")
if args_file:
    pathlib.Path(args_file).write_text("\\n".join(args), encoding="utf-8")
exit_code = int(os.environ.get("QG_FAKE_EXIT", "0"))
eligibility = "--complexity" in args
signal_number = os.environ.get("QG_FAKE_ELIGIBILITY_SIGNAL" if eligibility else "QG_FAKE_SIGNAL")
if signal_number:
    import signal
    os.kill(os.getpid(), int(signal_number))
if exit_code:
    print(os.environ.get("QG_FAKE_ERROR", "fake jscpd failed"), file=sys.stderr)
    sys.exit(exit_code)
if os.environ.get("QG_FAKE_NO_REPORT") == "1":
    sys.exit(0)
output = pathlib.Path(args[args.index("--output") + 1])
output.mkdir(parents=True, exist_ok=True)
if eligibility:
    report = os.environ.get("QG_FAKE_ELIGIBILITY_REPORT")
    if report:
        (output / "jscpd-complexity.json").write_bytes(pathlib.Path(report).read_bytes())
    sys.exit(0)
sarif = json.loads(
    pathlib.Path(os.environ["QG_FAKE_SARIF"]).read_text(encoding="utf-8")
)
(output / "jscpd-report.sarif").write_text(
    json.dumps(sarif), encoding="utf-8"
)
files = args[args.index("--") + 1:]
json_report = os.environ.get("QG_FAKE_JSON")
if json_report:
    statistics = json.loads(
        pathlib.Path(json_report).read_text(encoding="utf-8")
    )
else:
    statistics = {
        "statistics": {
            "formats": {},
            "total": {"sources": len(files)},
        }
    }
(output / "jscpd-report.json").write_text(
    json.dumps(statistics), encoding="utf-8"
)
"""


def with_clones() -> str:
    return BASE_CONFIG + "\n[checks.clones]\nadapter = \"clones\"\n"




def sarif_report(clones: list[tuple[str, list[tuple[str, int, int]]]]) -> dict[str, object]:
    results = []
    for fingerprint, locations in clones:
        first = locations[0]
        result: dict[str, object] = {
            "partialFingerprints": {"jscpdCloneHash/v1": fingerprint},
            "locations": [sarif_location(first)],
        }
        if len(locations) > 1:
            result["relatedLocations"] = [
                sarif_location(location) for location in locations[1:]
            ]
        results.append(result)
    return {
        "version": "2.1.0",
        "runs": [
            {
                "tool": {"driver": {"name": "jscpd", "version": JSCPD_VERSION}},
                "results": results,
            }
        ],
    }


def sarif_location(location: tuple[str, int, int]) -> dict[str, object]:
    uri, start, end = location
    return {
        "physicalLocation": {
            "artifactLocation": {"uri": uri},
            "region": {"startLine": start, "endLine": end},
        }
    }


def copy_tree_writable(source: Path, destination: Path) -> Path:
    """Copy a payload tree and restore its owner's write bit where needed."""
    shutil.copytree(source, destination, symlinks=True)
    for path in [destination, *destination.rglob("*")]:
        mode = path.lstat().st_mode
        if stat.S_ISDIR(mode) or stat.S_ISREG(mode):
            os.chmod(path, stat.S_IMODE(mode) | stat.S_IWUSR)
    return destination


_ISOLATE_ADAPTERS = (
    "from quality_gate import profile\n"
    "profile.validate = lambda root, config, drivers: config\n"
)


@dataclass(frozen=True, kw_only=True)
class _CloneProcess:
    exit_code: int = 0
    report: bool = True
    error: str = ""
    signal_number: int | None = None
    eligibility_signal_number: int | None = None


_DEFAULT_CLONE_PROCESS = _CloneProcess()


@dataclass(frozen=True, kw_only=True)
class _FixtureSources:
    files: list[str] | None = None
    inventory_files: list[str] | None = None
    classes: dict[str, str] | None = None


_DEFAULT_FIXTURE_SOURCES = _FixtureSources()


class FixtureCase(unittest.TestCase):
    """A disposable git repository, a disposable HOME, and the gate's command."""

    enforce_profile = False

    @override
    def setUp(self) -> None:
        global _REAL_PROFILE_VALIDATE
        from quality_gate import profile

        _REAL_PROFILE_VALIDATE = profile.validate
        if not self.enforce_profile:
            self.enterContext(mock.patch.object(profile, "validate", side_effect=self.adapter_policy))
        self.enterContext(DrivenClock().driving())
        temporary = tempfile.TemporaryDirectory(prefix="qg-test-")
        self.addCleanup(temporary.cleanup)
        self._create_workspace(Path(temporary.name))
        self._prepare_repo()

    def _create_workspace(self, base: Path) -> None:
        self.base = base
        self.home = self.base / "home"
        self.home.mkdir()
        self.repo = self.base / "repo"
        self.gate = GATE

    def _prepare_repo(self) -> None:
        self._seed_repo()

    def _seed_repo(self) -> None:
        self.repo.mkdir()
        self.git("init", "-q", "-b", "main")
        for name, content in BASE_FILES.items():
            self.add_file(name, content)
        self.write_config(BASE_CONFIG)

    @staticmethod
    def adapter_policy(_root: Path | None, config: Config, _drivers: Mapping[str, Language]) -> Config:
        """Adapter tests declare only the checks they exercise."""
        return config

    @contextlib.contextmanager
    def hygiene_limit(self, max_bytes: int) -> Iterator[None]:
        """Use a small fixture file to exercise the gate's size limit."""
        from quality_gate import adapters, cli

        def bounded(root: Path, document: ConfigDocument | None = None) -> Config:
            return replace(adapters.load_config(root, document), max_bytes=max_bytes)

        with mock.patch.object(cli, "load_config", bounded):
            yield

    @property
    def config_path(self) -> Path:
        return self.repo / "quality-gate.toml"

    def add_file(self, relative: str, content: str | bytes) -> Path:
        path = self.repo / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        if isinstance(content, bytes):
            path.write_bytes(content)
        else:
            path.write_text(content, encoding="utf-8")
        return path

    def track_fifo(self) -> None:
        """Replace a tracked regular file with a pipe, which Git itself cannot stage."""
        path = self.add_file("pipe", "regular\n")
        self.git("add", "pipe")
        path.unlink()
        os.mkfifo(path)

    def read_file(self, relative: str) -> str:
        return (self.repo / relative).read_text(encoding="utf-8")

    def write_config(self, text: str) -> None:
        self.config_path.write_text(text, encoding="utf-8")
        self._sync_shard_runner(text)

    def _sync_shard_runner(self, config: str) -> None:
        link = self.repo / SHARD_RUNNER
        if SHARD_RUNNER in config:
            link.parent.mkdir(parents=True, exist_ok=True)
            if not link.is_symlink():
                link.symlink_to(GATE / "quality_gate" / "test_shards.py")
        elif link.is_symlink():
            link.unlink()

    def git(self, *args: str) -> subprocess.CompletedProcess[str]:
        result = subprocess.run(
            ["git", "-c", "maintenance.auto=false", *args],
            cwd=self.repo,
            env=self.env(),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            check=True,
        )
        if args and args[0] in {"add", "commit"}:
            self._refuse_checkout_paths()
        return result

    def _refuse_checkout_paths(self) -> None:
        checkout = str(GATE)
        pattern = re.compile(
            rb"(?<![\w./-])" + re.escape(os.fsencode(checkout)) + rb"(?![\w.-])",
        )
        names = []
        for relative in self.git("ls-files", "-z").stdout.split("\0"):
            if not relative:
                continue
            path = self.repo / relative
            if path.is_symlink():
                content = os.fsencode(str(path.readlink()))
            elif path.is_file():
                content = path.read_bytes()
            else:
                continue
            if pattern.search(content):
                names.append(relative)
        if names:
            self.fail(
                f"tracked sample repository file {', '.join(names)} holds the gate checkout path {checkout}"
            )

    def commit_all(self, message: str = "fixture") -> None:
        self.git("add", "-A")
        self.git("commit", "-q", "-m", message)

    def parse_json(self, result: subprocess.CompletedProcess[str]) -> dict[str, object]:
        try:
            return report_object(json.loads(result.stdout))
        except json.JSONDecodeError as error:
            self.fail(
                f"stdout is not one JSON document: {error}: "
                f"{result.stdout!r} stderr={result.stderr!r}"
            )

    def check_by_id(
        self, document: dict[str, object], identifier: str
    ) -> dict[str, object]:
        for check in report_rows(document, "checks"):
            if check["id"] == identifier:
                return check
        self.fail(f"no check {identifier!r} in {document['checks']!r}")

    def run_json(
        self,
        *args: str,
        env: dict[str, str] | None = None,
        tools_dir: str | Path | None = None,
    ) -> tuple[subprocess.CompletedProcess[str], dict[str, object]]:
        cache = () if tools_dir is None else ("--tools-dir", str(tools_dir))
        result = self.run_qg(*cache, "check", "--json", *args, env=env)
        return result, self.parse_json(result)

    def assert_enumeration_failure(
        self, environment: dict[str, str], *details: str,
    ) -> None:
        result = self.run_qg("check", "--only", "smoke", env=environment)
        text = output(result)
        self.assertEqual(result.returncode, 1, text)
        for detail in details:
            self.assertIn(detail, text)

    def assert_missing_tool(
        self, result: subprocess.CompletedProcess[str], check: dict[str, object], *, language: str, tool: str,
    ) -> None:
        self.assertEqual(result.returncode, 1, output(result))
        self.assertEqual(check["outcome"], "unsupported")
        self.assertFalse(check["satisfied"])
        self.assertEqual(report_value(check, "measurement", "missing_tools"), [
            {"language": language, "tool": tool},
        ])
        summary = next(
            line for line in result.stderr.splitlines()
            if line.startswith(f"check: {report_text(check, 'id')}") and "not measured:" in line
        )
        self.assertIn("not measured:", summary)
        self.assertIn(f"missing {tool}", summary)

    def run_evidence_check(self) -> tuple[subprocess.CompletedProcess[str], dict[str, object]]:
        """Run real adapters with fatal resource warnings and record the run directory."""
        paths = self.base / "evidence-paths.jsonl"
        runner = self.base / "evidence-runner.py"
        runner.write_text(
            "import json, runpy, sys, tempfile\n"
            "from pathlib import Path\n"
            f"sys.path.insert(0, {str(GATE)!r})\n"
            + ("" if self.enforce_profile else _ISOLATE_ADAPTERS)
            + "original = tempfile.TemporaryDirectory\n"
            "def record(*args, **options):\n"
            "    temporary = original(*args, **options)\n"
            "    if Path(temporary.name).name.startswith('qg-run-'):\n"
            f"        with open({str(paths)!r}, 'a', encoding='utf-8') as stream:\n"
            "            stream.write(json.dumps(temporary.name) + '\\n')\n"
            "    return temporary\n"
            "tempfile.TemporaryDirectory = record\n"
            f"runpy.run_path({str(QG)!r}, run_name='__main__')\n",
            encoding="utf-8",
        )
        prefix = self.python_prefix()
        self.default_tool_env()
        command = [prefix[0], "-W", "error::ResourceWarning", *prefix[1:], str(runner),
                   *self.gate_arguments(("check", "--json"), None, include_repo=True)]
        result = subprocess.run(command, cwd=self.repo, env=self.env(),
                                capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, output(result))
        self.assertNotIn("ResourceWarning", result.stderr)
        self.assertNotIn("Implicitly cleaning up", result.stderr)
        directories = [Path(json.loads(line)) for line in paths.read_text(encoding="utf-8").splitlines()]
        self.assertTrue(directories, output(result))
        for directory in directories:
            self.assertFalse(directory.exists(), str(directory))
        return result, self.parse_json(result)

    def env(self, extra: dict[str, str] | None = None) -> dict[str, str]:
        return {
            "PATH": os.pathsep.join(os.get_exec_path()),
            "TMPDIR": tempfile.gettempdir(),
            "LC_CTYPE": "C.UTF-8",
            "HOME": str(self.home),
            "XDG_CONFIG_HOME": str(self.home / ".config"),
            "GIT_CONFIG_GLOBAL": os.devnull,
            "GIT_CONFIG_SYSTEM": os.devnull,
            "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_AUTHOR_NAME": "qg test",
            "GIT_AUTHOR_EMAIL": "qg@example.invalid",
            "GIT_COMMITTER_NAME": "qg test",
            "GIT_COMMITTER_EMAIL": "qg@example.invalid",
            "PYTHONDONTWRITEBYTECODE": "1",
            **(extra or {}),
        }

    def python_prefix(self) -> list[str]:
        """Reuse the coverage launcher and its arguments when running under covrun."""
        for index, argument in enumerate(sys.orig_argv[1:], 1):
            if Path(argument).name == "covrun.py":
                return sys.orig_argv[:index + 8]
        return [sys.executable, "-I"]

    def fixture_gate(self) -> Path:
        """A disposable copy of the gate, so a test may pin fixture tools."""
        if self.gate != GATE:
            return self.gate
        destination = self.base / "gate"
        shutil.copytree(
            GATE / "quality_gate",
            destination / "quality_gate",
            ignore=shutil.ignore_patterns("__pycache__", "*.pyc"),
        )
        entry = destination / "qg.py"
        shutil.copy2(QG, entry)
        if not self.enforce_profile:
            text = entry.read_text(encoding="utf-8")
            exit_main = "    sys.exit(quality_gate.main())"
            isolated = textwrap.indent(_ISOLATE_ADAPTERS, "    ") + exit_main
            entry.write_text(text.replace(exit_main, isolated), encoding="utf-8")
        shutil.copy2(TOOLS_LOCK, destination / "tools.lock.toml")
        self.gate = destination
        return destination

    def payload_digest(self, directory: Path) -> str:
        if str(GATE) not in sys.path:
            sys.path.insert(0, str(GATE))
        from quality_gate.payload import payload_digest

        return payload_digest(directory)

    def set_tool_version(self, name: str, version: str) -> None:
        self._set_lock_field(name, "version", version)

    def set_tool_payload(self, name: str, digest: str) -> None:
        self._set_lock_field(name, "payload_sha256", digest)

    def _set_lock_field(self, name: str, key: str, value: str) -> None:
        lock = self.fixture_gate() / "tools.lock.toml"
        text = lock.read_text(encoding="utf-8")
        start = text.index(f"[{name}]\n")
        following = re.search(r"\n\[", text[start + len(name) + 3 :])
        end = (
            start + len(name) + 3 + following.start()
            if following
            else len(text)
        )
        block = text[start:end]
        updated, count = re.subn(
            rf'(?m)^{re.escape(key)} = ".*"$',
            f'{key} = "{value}"',
            block,
            count=1,
        )
        if count != 1:
            raise AssertionError(f"missing {key} for {name} in {lock}")
        lock.write_text(text[:start] + updated + text[end:], encoding="utf-8")

    def fixture_runner(self) -> Path:
        """A runner that pins a disposable lock for the candidate's checks."""
        runner = self.base / "fixture-runner.py"
        runner.write_text(
            "import importlib\n"
            "import runpy\n"
            "import sys\n"
            f"sys.path.insert(0, {str(GATE)!r})\n"
            + ("" if self.enforce_profile else _ISOLATE_ADAPTERS)
            + "tools = importlib.import_module('quality_gate.tools')\n"
            f"tools.default_lock_path = lambda: __import__('pathlib').Path("
            f"{str(self.gate / 'tools.lock.toml')!r})\n"
            f"runpy.run_path({str(GATE / 'qg.py')!r}, "
            "run_name='__main__')\n",
            encoding="utf-8",
        )
        return runner

    def gate_arguments(
        self, args: tuple[str, ...], repo: Path | None, *, include_repo: bool,
    ) -> list[str]:
        argv: list[str] = []
        if include_repo:
            argv.extend(["--repo", str(repo or self.repo)])
        if args[:1] != ("--tools-dir",):
            cache = self.home / ".local/share/code-quality-gate/tools"
            argv.extend(["--tools-dir", str(cache)])
        argv.extend(args)
        return argv

    def run_qg(
        self, *args: str, env: dict[str, str] | None = None, cwd: Path | None = None,
        repo: Path | None = None, include_repo: bool = True,
    ) -> subprocess.CompletedProcess[str]:
        from quality_gate import checks, cli, tools

        argv = self.gate_arguments(args, repo, include_repo=include_repo)
        stdout = io.StringIO()
        stderr_bytes = io.BytesIO()
        stderr = io.TextIOWrapper(
            stderr_bytes, encoding="utf-8", errors="backslashreplace", write_through=True,
        )
        with (
            contextlib.chdir(cwd or self.repo), caller_environment(self.env(env)),
            contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr),
        ):
            try:
                if self.gate == GATE:
                    code = cli.main(argv)
                else:
                    lock = self.gate / "tools.lock.toml"
                    with (
                        mock.patch.object(tools, "default_lock_path", lambda: lock),
                        mock.patch.object(cli, "default_lock_path", lambda: lock),
                        mock.patch.object(checks, "default_lock_path", lambda: lock),
                    ):
                        code = cli.main(argv)
            except SystemExit as error:
                status = error.code
                if status is not None and not isinstance(status, int):
                    print(status, file=sys.stderr)
                    code = 1
                else:
                    code = status or 0
            except UncheckedGitLaunchError:
                raise
            except Exception:
                traceback.print_exc()
                code = 1
        return subprocess.CompletedProcess(
            args=argv,
            returncode=code,
            stdout=stdout.getvalue(),
            stderr=stderr_bytes.getvalue().decode("utf-8", errors="replace"),
        )

    def run_qg_process(
        self, *args: str, env: dict[str, str] | None = None, cwd: Path | None = None,
        repo: Path | None = None, include_repo: bool = True,
    ) -> subprocess.CompletedProcess[str]:
        program = (
            str(self.gate / "qg.py")
            if self.gate == GATE and self.enforce_profile
            else str(self.fixture_runner())
        )
        command = [
            *self.python_prefix(),
            program,
            *self.gate_arguments(args, repo, include_repo=include_repo),
        ]
        return subprocess.run(
            command,
            cwd=str(cwd or self.repo),
            env=self.env(env),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
        )

    def accept_types_of(self, files: list[str]) -> None:
        """Require the type checker to receive exactly FILES in tests of file selection."""
        from quality_gate import python_types

        package = self.base / "checker/mypy"
        package.mkdir(parents=True)
        (package / "__init__.py").write_text("", encoding="utf-8")
        (package / "errorcodes.py").write_text("error_codes = {}\n", encoding="utf-8")
        (package / "__main__.py").write_text(
            f"import sys\nraise SystemExit(sys.argv[sys.argv.index('--') + 1:] != {files!r})\n",
            encoding="utf-8",
        )
        self.enterContext(
            mock.patch.object(python_types, "installed_tool", return_value=(None, package.parent)),
        )

    def install_fake_jscpd(
        self,
        sarif: Mapping[str, object] | None = None,
        *,
        args_file: Path | None = None,
        json_report: Mapping[str, object] | None = None,
        eligibility_report: object = None,
        process: _CloneProcess = _DEFAULT_CLONE_PROCESS,
    ) -> dict[str, str]:
        exit_code = process.exit_code
        report = process.report
        error = process.error
        signal_number = process.signal_number
        tools = self.base / "tools"
        name = "jscpd"
        destination = tools / f"{name}-{JSCPD_VERSION}"
        destination.mkdir(parents=True, exist_ok=True)
        binary = destination / "jscpd"
        binary.write_text(
            FAKE_JSCPD.replace("@PYTHON@", sys.executable), encoding="utf-8"
        )
        binary.chmod(0o755)
        self.set_tool_payload(name, self.payload_digest(destination))
        sarif_path = self.base / "sarif.json"
        sarif_path.write_text(
            json.dumps(sarif if sarif is not None else sarif_report([])),
            encoding="utf-8",
        )
        self.use_tool_cache(tools)
        env = {"QG_FAKE_SARIF": str(sarif_path)}
        if exit_code:
            env["QG_FAKE_EXIT"] = str(exit_code)
        if not report:
            env["QG_FAKE_NO_REPORT"] = "1"
        if error:
            env["QG_FAKE_ERROR"] = error
        if args_file is not None:
            env["QG_FAKE_ARGS"] = str(args_file)
        if json_report is not None:
            json_path = self.base / "jscpd-json.json"
            json_path.write_text(json.dumps(json_report), encoding="utf-8")
            env["QG_FAKE_JSON"] = str(json_path)
        if signal_number is not None:
            env["QG_FAKE_SIGNAL"] = str(signal_number)
        if eligibility_report is not None:
            eligibility_path = self.base / "jscpd-eligibility.json"
            eligibility_path.write_text(json.dumps(eligibility_report), encoding="utf-8")
            env["QG_FAKE_ELIGIBILITY_REPORT"] = str(eligibility_path)
        if process.eligibility_signal_number is not None:
            env["QG_FAKE_ELIGIBILITY_SIGNAL"] = str(process.eligibility_signal_number)
        return env

    def default_tool_env(self) -> dict[str, str]:
        """Give the fixture the already provisioned tool cache and a disposable home."""
        from quality_gate.tools import tool_cache_dir

        self.use_tool_cache(tool_cache_dir().resolve())
        return self.env()

    def use_tool_cache(self, directory: Path) -> None:
        """Expose the selected cache under the fixture's disposable home."""
        cache = self.home / ".local/share/code-quality-gate/tools"
        cache.parent.mkdir(parents=True, exist_ok=True)
        cache.unlink(missing_ok=True)
        cache.symlink_to(directory, target_is_directory=True)

    def restricted_path(self, *names: str) -> str:
        """Return a PATH directory holding only symlinks to the named executables."""
        directory = Path(tempfile.mkdtemp(prefix="bin-", dir=self.base))
        for name in names:
            target = shutil.which(name)
            self.assertIsNotNone(target, name)
            assert target is not None
            (directory / name).symlink_to(target)
        return str(directory)

    def restricted_tools(self, *names: str) -> Path:
        """Expose only the named pinned tools from the provisioned cache."""
        from quality_gate.tools import default_lock_path, load_tools, tool_cache_dir

        destination = Path(tempfile.mkdtemp(prefix="tools-", dir=self.base))
        pinned = load_tools(default_lock_path())
        for name in names:
            directory = f"{name}-{pinned[name].version}"
            target = tool_cache_dir().resolve() / directory
            self.assertTrue(target.is_dir(), target)
            (destination / directory).symlink_to(target, target_is_directory=True)
        return destination

    def ruff_binary(self) -> Path:
        from quality_gate.tools import tool_cache_dir

        tools = tool_cache_dir()
        return (
            tools
            / f"ruff-{RUFF_VERSION}"
            / "ruff-x86_64-unknown-linux-gnu"
            / "ruff"
        )

    def fake_git_failing_ls_files(self) -> dict[str, str]:
        bin_dir = self.base / "fake-bin"
        bin_dir.mkdir()
        real_git = shutil.which("git")
        assert real_git is not None
        script = bin_dir / "git"
        script.write_text(
            "#!/bin/bash\n"
            'for arg in "$@"; do\n'
            '  if [ "$arg" = "ls-files" ]; then\n'
            '    echo "fatal: simulated enumeration failure" >&2\n'
            "    exit 128\n"
            "  fi\n"
            "done\n"
            f'exec "{real_git}" "$@"\n',
            encoding="utf-8",
        )
        script.chmod(0o755)
        return {"PATH": search_path(bin_dir)}

    def fake_git_recording(self) -> tuple[dict[str, str], Path]:
        """Put a recording Git first on the caller's search path, beside a variable only the caller sets.

        Each call appends its first argument and the caller-only variable, or `unset`, to the returned log.
        """
        bin_dir = self.base / "recording-bin"
        bin_dir.mkdir()
        log = self.base / "recording-git.log"
        log.touch()
        real_git = shutil.which("git")
        assert real_git is not None
        script = bin_dir / "git"
        script.write_text(
            "#!/bin/bash\n"
            f'printf "%s %s\\n" "$1" "${{QG_CALLER_ONLY:-unset}}" >> "{log}"\n'
            f'exec "{real_git}" "$@"\n',
            encoding="utf-8",
        )
        script.chmod(0o755)
        return {"PATH": search_path(bin_dir), "QG_CALLER_ONLY": "caller"}, log

    def fake_git_failing_file_enumeration(self) -> dict[str, str]:
        """Fail only `ls-files` calls that do not include `-i`."""
        bin_dir = self.base / "fake-bin"
        bin_dir.mkdir()
        real_git = shutil.which("git")
        assert real_git is not None
        script = bin_dir / "git"
        script.write_text(
            "#!/bin/bash\n"
            "is_ls=0\n"
            "has_i=0\n"
            'for arg in "$@"; do\n'
            '  if [ "$arg" = "ls-files" ]; then is_ls=1; fi\n'
            '  if [ "$arg" = "-i" ]; then has_i=1; fi\n'
            "done\n"
            'if [ "$is_ls" = 1 ] && [ "$has_i" = 0 ]; then\n'
            '  echo "fatal: simulated file enumeration failure" >&2\n'
            "  exit 128\n"
            "fi\n"
            f'exec "{real_git}" "$@"\n',
            encoding="utf-8",
        )
        script.chmod(0o755)
        return {"PATH": search_path(bin_dir)}


class SharedRepoCase(FixtureCase):
    """Seed a repository once and give every test its own files and Git state."""

    _fixture_repo: Path

    @classmethod
    @override
    def setUpClass(cls) -> None:
        super().setUpClass()
        temporary = tempfile.TemporaryDirectory(prefix="qg-template-")
        cls.addClassCleanup(temporary.cleanup)
        fixture = cls()
        fixture._create_workspace(Path(temporary.name))
        fixture._seed_repo()
        cls._fixture_repo = fixture.repo

    @override
    def _prepare_repo(self) -> None:
        shutil.copytree(self._fixture_repo, self.repo, symlinks=True)


def mutation_attempt(
    function: "FunctionShape", tests: tuple[str, ...], *, stage: str = "mutant run",
    root: Path = Path("."), remaining: Callable[[], float] = lambda: 10.0,
) -> "MutationAttempt":
    """Build a mutation attempt fixture for one Python function and test cohort."""
    from quality_gate.languages import MutationAttempt

    return MutationAttempt(
        function=function, tests=tests, stage=stage, mode="unittest",
        copy_root=root, source_root=root, seconds=10, budget_cut=False,
        tools_dir=Path("/tools"), import_roots=(".",), environment={"TMPDIR": tempfile.gettempdir()},
        remaining=remaining,
    )


def shape_function(source: str, *, path: str = "pkg/app.py") -> _PythonFunction:
    """One shape function built from a source snippet."""
    from quality_gate.python_lang import _file_index

    return _file_index(path, source).functions[0]


@contextlib.contextmanager
def unreadable_cgroup(base: Path) -> Iterator[Path]:
    from quality_gate import runner

    membership = base / "cgroup-membership"
    membership.write_text("0::/\n", encoding="utf-8")
    cpu_max = base / "cpu.max"
    cpu_max.mkdir()
    with (
        mock.patch.object(runner, "CGROUP_ROOT", base),
        mock.patch.object(runner, "CGROUP_MEMBERSHIP", membership),
    ):
        yield cpu_max


def assert_unreadable_cgroup(
    case: FixtureCase, result: subprocess.CompletedProcess[str], document: dict[str, object],
    check_id: str, cpu_max: Path,
) -> None:
    case.assertEqual(result.returncode, 2, output(result))
    check = case.check_by_id(document, check_id)
    case.assertEqual((check["execution"], check["outcome"]), ("error", "error"))
    reason = report_text(check, "reason")
    case.assertIn(str(cpu_max), reason)
    case.assertIn("content unavailable", reason)


def assert_sampled_test(case: unittest.TestCase, row: dict[str, object]) -> None:
    case.assertGreater(report_field(row, int, "samples"), 0)
    elapsed = report_field(row, float, "ended_at") - report_field(row, float, "started_at")
    case.assertGreaterEqual(elapsed, 0.35)


def report_value(record: object, *keys: str) -> object:
    from quality_gate.json_input import mapping

    for key in keys:
        record = mapping(record, key)[key]
    return record


def fixture_mapping(value: object, label: str) -> dict[str, object]:
    """Validate a fixture object while retaining its mutable fields."""
    if not isinstance(value, dict) or not all(isinstance(key, str) for key in value):
        raise ValueError(f"{label}: expected a JSON object")
    return value


def report_object(record: object, *keys: str) -> dict[str, object]:
    return fixture_mapping(report_value(record, *keys), ".".join(keys))


def report_array(record: object, *keys: str) -> list[object]:
    value = report_value(record, *keys)
    if not isinstance(value, list):
        raise ValueError(f"{'.'.join(keys)}: expected a JSON array")
    return value


def report_strings(record: object, *keys: str) -> list[str]:
    return [report_text(value) for value in report_array(record, *keys)]


def report_rows(record: object, *keys: str) -> list[dict[str, object]]:
    name = ".".join(keys)
    return [fixture_mapping(row, name) for row in report_array(record, *keys)]


def ledger_rows(record: object, check_id: str, language: str | None) -> list[dict[str, object]]:
    """Return the ledger rows a check recorded for one language."""
    return [
        row for row in report_rows(record, "ledger")
        if row["check"] == check_id and row["language"] == language
    ]


def assert_excluded_ledger_row(
    case: unittest.TestCase, record: object, check_id: str, language: str, paths: list[str],
) -> None:
    """Require the one excluded ledger row a check records for a language."""
    case.assertEqual(
        ledger_rows(record, check_id, language),
        [{
            "check": check_id, "rule": check_id, "language": language,
            "status": "excluded", "reason": f"the check leaves out class {language}",
            "paths": paths,
        }],
    )


def only_finding(check: object) -> dict[str, object]:
    findings = report_rows(check, "findings")
    if len(findings) != 1:
        raise AssertionError(f"expected one finding, got {len(findings)}: {findings!r}")
    return findings[0]


def report_text(record: object, *keys: str) -> str:
    return report_field(record, str, *keys)


def report_field[Item](record: object, expected: type[Item], *keys: str) -> Item:
    from quality_gate.json_input import field

    return field(report_value(record, *keys), expected, ".".join(keys))


def syntax_node[Node: ast.AST](value: ast.AST | None, expected: type[Node]) -> Node:
    if not isinstance(value, expected):
        raise AssertionError(f"expected {expected.__name__}, got {type(value).__name__}")
    return value


def output(result: subprocess.CompletedProcess[str]) -> str:
    return result.stdout + result.stderr


def assert_base_measurement(
    case: unittest.TestCase,
    check: Mapping[str, object],
    commit: str,
) -> None:
    """The check's measurement names the commit it judged and what named it."""
    measurement = check["measurement"]
    assert isinstance(measurement, dict)
    case.assertEqual(measurement["base"], {"commit": commit, "source": "--diff-base"})


def assert_temporary_finding(
    case: unittest.TestCase, check: Mapping[str, object], *, entry: str, run: str
) -> None:
    """The check reported one leftover finding naming its entry and test run."""
    findings = report_rows(check, "findings")
    case.assertEqual(len(findings), 1, findings)
    finding = findings[0]
    assert isinstance(finding, Mapping)
    case.assertEqual(report_text(finding, "rule"), "tests/leak")
    case.assertIn(entry, report_text(finding, "subject"))
    case.assertIn(run, report_text(finding, "location"))
    failure = report_text(finding, "measurement", "failure")
    case.assertIn(entry, failure)
    case.assertIn("left in the suite's TMPDIR", failure)


def assert_temporary_failure(
    case: unittest.TestCase, check: Mapping[str, object], marker: Path
) -> None:
    """The leftover failed the check, named its finding and its directory is gone."""
    reason = check["reason"]
    assert isinstance(reason, str)
    case.assertIn("qg-read-only-", reason)
    assert_temporary_finding(case, check, entry="qg-read-only-", run="tests")
    case.assertFalse(Path(marker.read_text(encoding="utf-8")).exists())


def assert_suite_failure_only(
    case: unittest.TestCase,
    check: Mapping[str, object],
    marker: Path,
    *,
    failure: str,
    subject: str,
) -> None:
    """A failed suite reports its failure only and removes its temporary leftovers."""
    reason = report_text(check, "reason")
    case.assertIn(failure, reason)
    case.assertNotIn("qg-left-", reason)
    case.assertNotIn("suite's TMPDIR", reason)
    case.assertEqual(
        [(report_text(row, "rule"), report_text(row, "subject"))
         for row in report_rows(check, "findings")],
        [("tests/failure", subject)],
    )
    case.assertFalse(Path(marker.read_text(encoding="utf-8")).exists())


def long_temporary_directory(case: unittest.TestCase) -> Path:
    """A caller TMPDIR whose absolute path is exactly 48 characters.

    It starts under /tmp so the test keeps the intended length even when the
    gate itself runs with a longer TMPDIR.
    """
    root = Path(tempfile.mkdtemp(prefix="qg-caller-", dir="/tmp"))
    case.addCleanup(shutil.rmtree, root, ignore_errors=True)
    caller = root / ("c" * (48 - len(str(root)) - 1))
    caller.mkdir()
    if len(str(caller)) != 48:
        raise AssertionError(f"caller TMPDIR is {len(str(caller))} characters: {caller}")
    return caller


def assert_gate_temporary_directory(
    case: unittest.TestCase, marker: Path, caller: Path
) -> None:
    """The suite saw a gate-owned directory inside the run root."""
    suite_tmpdir = Path(marker.read_text(encoding="utf-8"))
    relative = suite_tmpdir.relative_to(caller)
    root = caller / relative.parts[0]
    case.assertNotEqual(suite_tmpdir, root)
    case.assertTrue(root.name.startswith("qg-run-"))
    case.assertTrue(suite_tmpdir.name.startswith("qg-t-"))
    case.assertFalse(root.exists())


def assert_temporary_listing_error(
    case: unittest.TestCase,
    result: subprocess.CompletedProcess[str],
    document: Mapping[str, object],
    marker: Path,
) -> None:
    """An unreadable subtree made the gate fail closed, naming its path."""
    case.assertEqual(result.returncode, 2, result.stdout + result.stderr)
    case.assertEqual(document["decision"], "error")
    suite_tmpdir = Path(marker.read_text(encoding="utf-8"))
    unreadable = suite_tmpdir / "unreadable"
    error = document["error"]
    assert isinstance(error, str)
    case.assertIn("cannot list the temporary directory", error)
    case.assertIn(str(suite_tmpdir), error)
    case.assertIn(str(unreadable), error)
    case.assertFalse(suite_tmpdir.exists())


def fixture_check(name: str = "fixture", adapter: str = "source_chars", spec: AdapterSpec = None,
                  *, threshold: float = 0) -> CheckDef:
    from quality_gate.adapters import AdapterDescriptor
    from quality_gate.policy import CheckDef

    return CheckDef(name, adapter, "fixture/1", (), spec, threshold, (),
                    descriptor=AdapterDescriptor.adapter_for(adapter))


def fixture_config(
    root: Path = Path("."), *, checks: dict[str, CheckDef] | None = None,
) -> Config:
    from quality_gate.policy import Config

    return Config(
        path=root / "quality-gate.toml", root=root,
        checks=checks or {}, policy_sha256="",
    )


def fixture_context(
    *,
    root: Path = Path("."),
    check: CheckDef | None = None,
    config: Config | None = None,
    prefix: str = "check",
    sources: _FixtureSources = _DEFAULT_FIXTURE_SOURCES,
) -> AdapterContext:
    files = sources.files
    inventory_files = sources.inventory_files
    classes = sources.classes
    from quality_gate import adapters
    from quality_gate.adapter_core import AdapterContext

    return AdapterContext(
        root, config if config is not None else fixture_config(root),
        check if check is not None else fixture_check(), files or [], classes or {}, prefix, {}, root,
        language_drivers=adapters.language_drivers(),
        inventory_files=inventory_files if inventory_files is not None else files or [],
    )


@contextlib.contextmanager
def cycle_traversal() -> Iterator[tuple[list[str], Extraction, mock.MagicMock]]:
    from quality_gate import graph_evidence, module_graph
    from quality_gate.adapter_core import AdapterContext
    from quality_gate.graph_evidence import DependencyEvidence, Edge, Extraction

    paths = ["a.py", "b.py", "leaf.py", "importer.py", "isolated.py"]
    edges = [
        Edge("importer.py", "a.py", 1),
        Edge("a.py", "b.py", 1),
        Edge("b.py", "a.py", 1),
        Edge("b.py", "leaf.py", 1),
    ]
    extraction = Extraction(paths, edges, DependencyEvidence(python_import_roots=()))
    with (
        mock.patch.object(
            AdapterContext, "registered_languages", return_value=dict.fromkeys(paths, "python"),
        ),
        mock.patch.object(module_graph, "read_graph", return_value=extraction),
        mock.patch.object(
            graph_evidence.DependencyGraph, "reachable", autospec=True,
            wraps=graph_evidence.DependencyGraph.reachable,
        ) as traverse,
    ):
        yield paths, extraction, traverse


class _StubResultFields(TypedDict, total=False):
    tests_ran: int
    tests_skipped: int
    evidence_path: Path
    adapter_data: CoverageEvidence
    satisfied: bool
    coverage_scored_functions: bool


def stub_check_result(
    check: CheckDef, budget_seconds: int, *, measurement: Mapping[str, object] | None = None,
    **fields: Unpack[_StubResultFields],
) -> CheckResult:
    """The passing CheckResult a stub adapter returns for CHECK."""
    from quality_gate.gate_result import CheckResult, measurement_payload

    reason = "fixture failure" if fields.get("satisfied") is False else None
    return CheckResult(
        id=check.id,
        kind="check",
        adapter=check.adapter,
        evidence=check.evidence,
        metric_version=check.metric_version,
        outcome="pass",
        execution="completed",
        duration_seconds=0.0,
        budget_seconds=budget_seconds,
        threshold=check.threshold,
        measurement=measurement_payload(measurement),
        reason=reason,
        **fields,
    )
