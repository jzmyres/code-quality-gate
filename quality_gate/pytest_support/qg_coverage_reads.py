"""Record Python audit-hook file opens and child launches for coverage attribution."""
from __future__ import annotations

import os
import sys
from pathlib import Path


class Audit:
    """Accumulate paths by the active context without inspecting file contents."""

    def __init__(self, root: Path) -> None:
        self.root = root
        self.context = ""
        self.reads: dict[str, set[str]] = {}
        self.subprocesses: set[str] = set()

    def install(self) -> None:
        """Install the audit hook in this interpreter."""
        sys.addaudithook(self.observe)

    def _read(self, path: object, flags: object) -> None:
        if not isinstance(path, (str, bytes)) or not isinstance(flags, int):
            return
        if flags & os.O_ACCMODE == os.O_WRONLY:
            return
        absolute = Path(os.path.abspath(os.fsdecode(path)))
        if absolute.is_relative_to(self.root):
            relative = absolute.relative_to(self.root).as_posix()
            self.reads.setdefault(self.context, set()).add(relative)

    def observe(self, event: str, args: tuple[object, ...]) -> None:
        """Record supported audit events during the current test phase."""
        if event == "open":
            self._read(args[0], args[2])
        elif event in {"subprocess.Popen", "os.system", "os.fork", "os.posix_spawn", "os.exec"}:
            self.subprocesses.add(self.context)

    def document(self) -> dict[str, object]:
        """Return a deterministic view of the collected observations."""
        return {
            "reads": {key: sorted(paths) for key, paths in self.reads.items()},
            "subprocesses": sorted(self.subprocesses),
        }
