"""Give every definition one stable identity shared by all checks and languages."""
from __future__ import annotations

from collections import Counter
from collections.abc import Sequence


def assign_definition_identities(
    definitions: Sequence[tuple[str, str, int]],
) -> tuple[str, ...]:
    """Give each path, qualified name and start line a stable unique identity."""
    bases = [f"{path}:{name}" for path, name, _line in definitions]
    counts = Counter(bases)
    line_counts = Counter(
        (base, line) for base, (_, _, line) in zip(bases, definitions, strict=True)
    )
    seen: dict[tuple[str, int], int] = {}
    identities: list[str] = []
    for base, (_, _, line) in zip(bases, definitions, strict=True):
        if counts[base] == 1:
            identities.append(base)
            continue
        key = base, line
        if line_counts[key] == 1:
            identities.append(f"{base}@{line}")
            continue
        seen[key] = seen.get(key, 0) + 1
        identities.append(f"{base}@{line}#{seen[key]}")
    return tuple(identities)
