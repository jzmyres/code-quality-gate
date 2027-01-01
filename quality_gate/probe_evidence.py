"""Describe what test probes collected, ran and saw fail."""
from __future__ import annotations

import dis
import hashlib
import json
import os
import pickle
import sys
import traceback
import unittest
from dataclasses import dataclass, field
from itertools import chain
from pathlib import Path
from types import ModuleType, TracebackType

from .run_state import CollectedTest, Failure, FailureKind, Phase, Receipt, current_inventory

STARTUP = "<suite startup>"


@dataclass
class ProbeReport:
    """Collect the evidence that a probe child sends to the gate."""

    tests: list[CollectedTest] = field(default_factory=list)
    receipts: list[Receipt] = field(default_factory=list)
    collection_errors: dict[str, str] = field(default_factory=dict)
    collection_failures: dict[str, list[Failure]] = field(default_factory=dict)
    input_missing: bool = False

    def load_failed(self, file: str, shown: str, error: BaseException) -> None:
        """Keep the text shown for a FILE that did not load beside the error that caused it."""
        self.collection_errors[file] = shown
        self.collection_failures[file] = [describe_failure(error, Phase.LOAD)]

    def write(self, path: Path) -> None:
        """Encode the report for the gate process."""
        path.write_text(json.dumps(vars(self)), encoding="utf-8")


def state_digest[Value](value: Value) -> str | None:
    """Identify a collected case or parameter set without sending its contents to the parent."""
    try:
        return hashlib.sha256(pickle.dumps(value)).hexdigest()
    except (pickle.PicklingError, AttributeError, TypeError, ValueError, RuntimeError):
        return None


def _import_name(error: ImportError) -> str | None:
    """Recover the exact IMPORT_FROM operand, including for multiline and aliased imports."""
    frame = error.__traceback__
    if frame is None or isinstance(error, ModuleNotFoundError):
        return error.name
    return _import_from(frame) or error.name


def _import_from(frame: TracebackType) -> str | None:
    while frame.tb_next is not None:
        frame = frame.tb_next
    for instruction in dis.get_instructions(frame.tb_frame.f_code):
        match instruction:
            case dis.Instruction(opname="IMPORT_FROM", argval=str() as name, offset=offset) if (
                offset == frame.tb_lasti
            ):
                return name
    return None


def _attribute_scope(module: ModuleType | None, scope: str) -> str:
    filename = vars(module).get("__file__") if module is not None else None
    return f"{os.path.relpath(filename)}:{scope}" if isinstance(filename, str) else ""


def _attribute_owners[Receiver](receiver: Receiver) -> tuple[str, ...]:
    if isinstance(receiver, ModuleType):
        return (_attribute_scope(receiver, ""),)
    cls = receiver if isinstance(receiver, type) else type(receiver)
    return tuple(_attribute_scope(sys.modules.get(base.__module__), base.__qualname__)
                 for base in cls.__mro__)


def _places(error: BaseException) -> tuple[str, ...]:
    """List the repository lines on the way to the raise, each once."""
    inventory = current_inventory.get()
    frames = traceback.walk_tb(error.__traceback__)
    lines = ((inventory.source(frame.f_code.co_filename), line) for frame, line in frames)
    return tuple(dict.fromkeys(f"{source}:{line}" for source, line in lines if source is not None))


def describe_failure(
    error: BaseException, phase: Phase,
    assertion: type[BaseException] | tuple[type[BaseException], ...] = AssertionError,
) -> Failure:
    """Read Python exception metadata without relying on the exception text."""
    match error:
        case _ if isinstance(error, assertion):
            failure = Failure(FailureKind.ASSERTION)
        case AttributeError(name=str() as name, obj=receiver) if name:
            failure = Failure(FailureKind.MISSING_DEFINITION, name, _attribute_owners(receiver))
        case NameError(name=str() as name) if name:
            failure = Failure(FailureKind.MISSING_DEFINITION, name)
        case ImportError() if imported := _import_name(error):
            failure = Failure(FailureKind.MISSING_DEFINITION, imported)
        case _:
            failure = Failure(FailureKind.OTHER)
    message = "".join(traceback.format_exception_only(error)).rstrip("\n")
    return failure._replace(phase=phase, message=message, places=_places(error))


_CASE_CALLS = {
    "_callSetUp": Phase.SETUP, "_callTestMethod": Phase.BODY,
    "_callTearDown": Phase.CLEANUP, "_callCleanup": Phase.CLEANUP,
}
_CALL_PHASES = {
    vars(kind)[name].__code__: phase
    for kind in (unittest.TestCase, unittest.IsolatedAsyncioTestCase) for name, phase in _CASE_CALLS.items()
}


def case_phase(case: unittest.TestCase, error: BaseException) -> Phase:
    """Read CASE's outer runner call before any methods invoked within that phase."""
    active = reversed(list(traceback.walk_stack(sys._getframe())))
    for frame, _ in chain(active, traceback.walk_tb(error.__traceback__)):
        if frame.f_code in _CALL_PHASES and frame.f_locals.get("self") is case:
            return _CALL_PHASES[frame.f_code]
    return Phase.UNKNOWN
