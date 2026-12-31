# Check an input once

```python
def report(reading: int | None):
    display = str(reading) if reading is not None and reading >= 0 else ""
    samples = (reading,) if reading is not None and reading >= 0 else ()
    total = reading if reading is not None and reading >= 0 else 0
    return display, samples, total
```

```python
def report(reading: int | None):
    if reading is None or reading < 0:
        return "", (), 0
    return str(reading), (reading,), reading
```

```python
CASES = [
    ((None,), ("", (), 0)), ((-1,), ("", (), 0)), ((0,), ("0", (0,), 0)), ((7,), ("7", (7,), 7)),
]
check = report
```

# Compare whole records

```python
from decimal import Decimal


def accept(header: dict[str, int | float | Decimal | str], length: int):
    if (
        len(header) != 5 or header.get("version") != 2 or header.get("order") != "little"
        or header.get("width") != 8 or header.get("sign") != "none" or header.get("length") != length
    ):
        raise ValueError("header differs")
    return length * header["width"]
```

```python
from decimal import Decimal

LAYOUT = {"version": 2, "order": "little", "width": 8, "sign": "none"}


def accept(header: dict[str, int | float | Decimal | str], length: int):
    if header != {**LAYOUT, "length": length}:
        raise ValueError("header differs")
    return length * header["width"]
```

```python
from decimal import Decimal


def check(header, length):
    try:
        result = accept(header, length)
        return result, type(result)
    except ValueError as error:
        return str(error)


HEADER = {"version": 2, "order": "little", "width": 8, "sign": "none", "length": 3}
CASES = [
    ((HEADER, 3), (24, int)), ((HEADER, 4), "header differs"),
    (({**HEADER, "width": 8.0}, 3), (24.0, float)),
    (({**HEADER, "width": Decimal("8")}, 3), (Decimal("24"), Decimal)),
    (({"version": 2, "order": "little", "width": 8, "sign": "none", "extra": 1}, 3), "header differs"),
    (({**HEADER, "extra": 1}, 3), "header differs"),
    (({**HEADER, "version": 3}, 3), "header differs"),
    (({**HEADER, "order": "big"}, 3), "header differs"),
    (({**HEADER, "width": 4}, 3), "header differs"),
    (({**HEADER, "sign": "signed"}, 3), "header differs"),
]
```

# Keep one record for each item

```python
def summarise(groups: tuple[tuple[tuple[str, int, int], ...], ...]):
    names = [name for group in groups for name, _, _ in group]
    labels = [label for group in groups for _, label, _ in group]
    scores = [score for group in groups for _, _, score in group]
    if not names:
        raise ValueError("no names")
    if len(set(names)) != len(names):
        raise ValueError("a name occurs twice")
    return {"names": names, "positive": sum(labels), "mean": sum(scores) / len(scores)}
```

```python
def summarise(groups: tuple[tuple[tuple[str, int, int], ...], ...]):
    rows = [row for group in groups for row in group]
    if not rows:
        raise ValueError("no names")
    names, labels, scores = zip(*rows, strict=True)
    if len(set(names)) != len(names):
        raise ValueError("a name occurs twice")
    return {"names": list(names), "positive": sum(labels), "mean": sum(scores) / len(scores)}
```

```python
def check(*groups):
    try:
        return summarise(groups)
    except ValueError as error:
        return str(error)


CASES = [
    (((("a", 1, 2),), (("b", 0, 4),)), {"names": ["a", "b"], "positive": 1, "mean": 3}),
    (((("a", 1, 2),), (("a", 0, 4),)), "a name occurs twice"), (((),), "no names"),
]
```

# Build an index in one pass

```python
from collections.abc import Collection


def tally(events: Collection[str]):
    return {
        "accepted": sum(1 for event in events if event == "accepted"),
        "refused": sum(1 for event in events if event == "refused"),
        "failed": sum(1 for event in events if event == "failed"),
        "late": sum(1 for event in events if event == "late"),
    }
```

```python
from collections import Counter
from collections.abc import Collection

STATES = ("accepted", "refused", "failed", "late")


def tally(events: Collection[str]):
    counts = Counter(iter(events))
    return {state: counts[state] for state in STATES}
```

```python
CASES = [
    ((["late", "failed", "late"],), {"accepted": 0, "refused": 0, "failed": 1, "late": 2}),
    (([],), {"accepted": 0, "refused": 0, "failed": 0, "late": 0}),
    (({"late": 5, "accepted": 2},), {"accepted": 1, "refused": 0, "failed": 0, "late": 1}),
    ((("refused", "cancelled"),), {"accepted": 0, "refused": 1, "failed": 0, "late": 0}),
]
check = tally
```

# Let the kind of an input choose one row

```python
def price(kind: str, weight: int):
    if kind not in ("letter", "parcel", "pallet"):
        raise ValueError(f"unknown kind: {kind}")
    base = 2 if kind == "letter" else 5 if kind == "parcel" else 40
    rate = 0 if kind == "letter" else 1 if kind == "parcel" else 3
    desk = "front" if kind == "letter" else "side" if kind == "parcel" else "yard"
    return desk, base + rate * weight
```

```python
TARIFFS = {"letter": ("front", 2, 0), "parcel": ("side", 5, 1), "pallet": ("yard", 40, 3)}


def price(kind: str, weight: int):
    if kind not in TARIFFS:
        raise ValueError(f"unknown kind: {kind}")
    desk, base, rate = TARIFFS[kind]
    return desk, base + rate * weight
```

```python
def check(kind, weight):
    try:
        return price(kind, weight)
    except ValueError as error:
        return str(error)


CASES = [
    (("letter", 9), ("front", 2)), (("parcel", 9), ("side", 14)), (("pallet", 9), ("yard", 67)),
    (("crate", 9), "unknown kind: crate"),
]
```

# Use the operation that a library already offers

```python
def compare(old: dict[str, int], new: dict[str, int]):
    added = [name for name in sorted(new) if name not in old]
    removed = [name for name in sorted(old) if name not in new]
    changed = [name for name in sorted(old) if name in new and old[name] != new[name]]
    return added, removed, changed
```

```python
def compare(old: dict[str, int], new: dict[str, int]):
    kept = old.keys() & new.keys()
    changed = [name for name in sorted(kept) if old[name] != new[name]]
    return sorted(new.keys() - old.keys()), sorted(old.keys() - new.keys()), changed
```

```python
CASES = [
    (({"a": 1, "b": 2, "c": 3}, {"b": 2, "c": 4, "d": 5}), (["d"], ["a"], ["c"])),
    (({}, {}), ([], [], [])),
    (({"b": 2, "a": 1}, {"d": 4, "c": 3}), (["c", "d"], ["a", "b"], [])),
]
check = compare
```

# Derive several results in one pass

```python
def split(readings: tuple[tuple[str, int], ...]):
    below = [name for name, value in readings if value < 0]
    above = [name for name, value in readings if value >= 0]
    names = [name for name, _ in readings]
    values = [value for _, value in readings]
    return below, above, names, values
```

```python
def split(readings: tuple[tuple[str, int], ...]):
    below, above, names, values = [], [], [], []
    for name, value in readings:
        if value < 0:
            below.append(name)
        else:
            above.append(name)
        names.append(name)
        values.append(value)
    return below, above, names, values
```

```python
CASES = [
    (((),), ([], [], [], [])),
    (((("b", -2), ("a", 7), ("b", 0), ("c", -1)),), (["b", "c"], ["a", "b"], ["b", "a", "b", "c"], [-2, 7, 0, -1])),
]
check = split
```

# Use an immutable default for an omitted value

```python
from typing import TypedDict

DEFAULT_ROOT = "records"


class Settings(TypedDict, total=False):
    root: str


def member_name(label: str, settings: Settings):
    if not label or "/" in label or "\\" in label or label == "." or label == "..":
        raise ValueError("bad label")
    root = settings.get("root")
    return f"{DEFAULT_ROOT if root is None else root}/{label}"
```

```python
from typing import TypedDict

DEFAULT_ROOT = "records"


class Settings(TypedDict, total=False):
    root: str


def member_name(label: str, settings: Settings):
    if not label or "/" in label or "\\" in label or label == "." or label == "..":
        raise ValueError("bad label")
    return f"{settings.get('root', DEFAULT_ROOT)}/{label}"
```

```python
def check(label, settings):
    try:
        return member_name(label, settings)
    except ValueError as error:
        return str(error)


CASES = [
    (("entry", {}), "records/entry"), (("entry", {"root": "inbox"}), "inbox/entry"),
    (("entry", {"root": ""}), "/entry"), (("", {}), "bad label"), ((".", {}), "bad label"),
    (("..", {}), "bad label"), (("a/b", {}), "bad label"), (("a\\b", {}), "bad label"),
]
```

# Separate the phases of a function

```python
def report(entries: tuple[tuple[str, int], ...], low: int, high: int):
    totals = {}
    for name, amount in entries:
        if amount < 0:
            raise ValueError(f"negative amount: {name}")
        if amount > 0 and name in totals:
            totals[name] += amount
        elif amount > 0:
            totals[name] = amount
    text = []
    for name in sorted(totals):
        if totals[name] > high:
            text.append(f"{name}: high")
        elif totals[name] < low:
            text.append(f"{name}: low")
        else:
            text.append(f"{name}: normal")
    return text
```

```python
from collections import Counter


def read_totals(entries: tuple[tuple[str, int], ...]):
    totals = Counter()
    for name, amount in entries:
        if amount < 0:
            raise ValueError(f"negative amount: {name}")
        if amount > 0:
            totals[name] += amount
    return dict(totals)


def report(entries: tuple[tuple[str, int], ...], low: int, high: int):
    return [
        f"{name}: high" if total > high else f"{name}: low" if total < low else f"{name}: normal"
        for name, total in sorted(read_totals(entries).items())
    ]
```

```python
def check(*entries):
    try:
        return report(entries, 3, 5)
    except ValueError as error:
        return str(error)


CASES = [
    ((("b", 2), ("a", 4), ("z", 0), ("a", 3), ("c", 4)), ["a: high", "b: low", "c: normal"]),
    ((("a", -1),), "negative amount: a"), ((("c", 5), ("a", 3)), ["a: normal", "c: normal"]),
    ((), []),
]
```
