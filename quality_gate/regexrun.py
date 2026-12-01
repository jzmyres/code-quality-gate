#!/usr/bin/env python3
"""Evaluate the gate's configured regular expressions in a child process.

Invoked by a check as:

    python -I regexrun.py JOB

JOB is a JSON file {"text": ..., "patterns": {NAME: REGEX}}; the result is one
JSON object mapping each name to every match's captured groups.  A pattern
that backtracks catastrophically is therefore interruptible at the check's
remaining budget instead of stalling the gate.
"""
from __future__ import annotations

import json
import re
import sys
from pathlib import Path
from typing import TypedDict


class _PatternJob(TypedDict):
    text: str
    patterns: dict[str, str]


def _named_patterns(patterns: dict[object, object], path: Path) -> dict[str, str]:
    validated = {}
    for name, pattern in patterns.items():
        if not isinstance(name, str) or not isinstance(pattern, str):
            raise ValueError(f"{path}: expected text and named regular expressions")
        validated[name] = pattern
    return validated


def _read_job(path: Path) -> _PatternJob:
    document: object = json.loads(path.read_text(encoding="utf-8"))
    match document:
        case {"text": str(text), "patterns": dict() as patterns}:
            return {"text": text, "patterns": _named_patterns(patterns, path)}
    raise ValueError(f"{path}: expected text and named regular expressions")


def _evaluate(job: _PatternJob) -> dict[str, list[list[str | None]]]:
    return {
        name: [
            list(match.groups())
            for match in re.finditer(pattern, job["text"], re.MULTILINE)
        ]
        for name, pattern in job["patterns"].items()
    }


def _run(argv: list[str]) -> int:
    job = _read_job(Path(argv[1]))
    print(json.dumps(_evaluate(job), ensure_ascii=False))
    return 0


if __name__ == "__main__":
    sys.exit(_run(sys.argv))
