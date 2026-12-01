"""Find recurring parameter sets and primitive-heavy signatures."""
from __future__ import annotations

from collections import defaultdict
from collections.abc import Callable, Mapping
from dataclasses import asdict, dataclass

from .comments import CommentDriver, CommentSource, ReadError
from .files import MeasurementUnavailableError, partition_languages
from .ratchet import Location

DATA_CLUMP = "data_clump"
PRIMITIVE_HEAVY_SIGNATURE = "primitive_heavy_signature"


@dataclass(frozen=True, order=True)
class Function:
    """Locate a callable so signature findings can name every participating definition."""
    path: str
    line: int
    name: str


@dataclass(frozen=True)
class Signature:
    """Capture the parameter vocabulary and primitive-type evidence for a callable."""
    function: Function
    parameters: tuple[str, ...]
    primitive_heavy: bool = False


@dataclass(frozen=True)
class Finding:
    """Record the shared parameter contract and the functions that repeat it."""
    kind: str
    parameters: tuple[str, ...]
    functions: tuple[Function, ...]

    def to_json(self) -> dict[str, object]:
        """Serialize the repeated parameter group with the locations of its participating functions."""
        parameters = ", ".join(self.parameters)
        sites = ", ".join(f"{fn.path}:{fn.line} {fn.name}" for fn in self.functions)
        label = self.kind.replace("_", " ")
        first = self.functions[0]
        return {
            "kind": self.kind,
            "subject": parameters if self.kind == DATA_CLUMP else f"{first.path}:{first.name}",
            "message": f"{label} ({parameters}): {sites}",
            "parameters": list(self.parameters),
            "functions": [asdict(fn) for fn in self.functions],
            "locations": [Location(fn.path, fn.line, fn.line).to_json() for fn in self.functions],
        }


def _data_clumps(signatures: list[Signature]) -> list[Finding]:
    groups: dict[tuple[str, ...], list[Function]] = defaultdict(list)
    for signature in signatures:
        names = tuple(sorted(set(signature.parameters)))
        if len(names) >= 3:
            groups[names].append(signature.function)
    return [
        Finding(DATA_CLUMP, names, tuple(sorted(functions)))
        for names, functions in sorted(groups.items()) if len(functions) >= 3
    ]


def _findings(signatures: list[Signature]) -> list[Finding]:
    signatures.sort(key=lambda signature: signature.function)
    return [
        *_data_clumps(signatures),
        *(Finding(PRIMITIVE_HEAVY_SIGNATURE, signature.parameters, (signature.function,))
          for signature in signatures if signature.primitive_heavy),
    ]


def measure(
    source: CommentSource,
    languages: Mapping[str, str | None],
    *,
    driver_for: Callable[[str | None], CommentDriver[CommentSource, Signature]],
) -> tuple[list[Finding], list[dict[str, str]], list[ReadError]]:
    """Gather supported language signatures and detect repeated primitive parameter groups."""
    signatures: list[Signature] = []
    unavailable: list[dict[str, str]] = []
    errors: list[ReadError] = []
    for language, paths in partition_languages(languages).items():
        try:
            driver = driver_for(language)
        except MeasurementUnavailableError as error:
            unavailable.extend({"path": path, "reason": str(error)} for path in paths)
        else:
            rows, failures = driver(source, paths)
            signatures.extend(rows)
            errors.extend(failures)
    return _findings(signatures), sorted(unavailable, key=lambda row: row["path"]), errors
