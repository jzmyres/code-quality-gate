"""Bootstrap unittest runs for the gate's subprocesses."""
from __future__ import annotations

import os
import runpy
import sys
import unittest
from types import TracebackType
from typing import override


class _CompletedResult(unittest.TextTestResult):
    """Count unittest cases that completed without being skipped."""
    active: bool = False
    skipped_case: bool = False
    completed_subtest: bool = False
    completed: int = 0

    @override
    def startTest(self, test: unittest.case.TestCase) -> None:
        self.active = True
        self.skipped_case = False
        self.completed_subtest = False
        super().startTest(test)

    @override
    def addSkip(self, test: unittest.case.TestCase, reason: str) -> None:
        if self.active:
            self.skipped_case = True
        super().addSkip(test, reason)

    @override
    def addSubTest(
        self,
        test: unittest.case.TestCase,
        subtest: unittest.case.TestCase,
        err: tuple[type[BaseException], BaseException, TracebackType] | tuple[None, None, None] | None,
    ) -> None:
        self.completed_subtest = True
        super().addSubTest(test, subtest, err)

    @override
    def stopTest(self, test: unittest.case.TestCase) -> None:
        self.completed += not self.skipped_case or self.completed_subtest
        self.active = False
        super().stopTest(test)

    @override
    def stopTestRun(self) -> None:
        super().stopTestRun()
        print(f"\nCompletedUnskippedTests: {self.completed}", file=sys.stderr)


class _CompletedRunner(unittest.TextTestRunner):
    """Run tests with the gate's completed-case result."""

    @override
    def _makeResult(self) -> _CompletedResult:
        return _CompletedResult(
            self.stream, self.descriptions, self.verbosity, durations=self.durations,
        )


def _main(argv: list[str]) -> int:
    """Run the unittest or script command selected by the bootstrap arguments."""
    count = int(argv[1])
    roots = argv[2:2 + count]
    mode = argv[2 + count]
    arguments = argv[3 + count:]
    for root in roots:
        sys.path.insert(0, os.path.abspath(root))
    sys.path.insert(0, os.getcwd())
    if mode == "script":
        script, *rest = arguments
        sys.argv = [script, *rest]
        runpy.run_path(script, run_name="__main__")
        return 0
    sys.argv = [argv[0], *arguments]
    program = unittest.main(module=None, exit=False, testRunner=_CompletedRunner)
    return 0 if program.result.wasSuccessful() else 1


if __name__ == "__main__":
    sys.exit(_main(sys.argv))
