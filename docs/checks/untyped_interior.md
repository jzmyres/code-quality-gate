# untyped_interior

Standard profile: required; threshold 0; skips test files; skips files the inventory does not decide are code.
Rules: `untyped_interior/object-annotation` (python); `untyped_interior/untyped-source` (python).
Each finding carries its catalog rule id in the `rule` field.

## Untyped data entry

List an `untyped_interior` check in the Python classes it should measure.
Untyped data enters only as the direct result of a parser call that the same
function validates into typed data before using or returning it.

    [checks.untyped-interior]
    adapter = "untyped_interior"
    sources = ["argparse.ArgumentParser.parse_args"]

The standard profile knows `json.loads`, `json.load`, `tomllib.loads` and `tomllib.load` for
Python. A policy `sources` array adds dotted parser names beyond those; restating a standard name
is refused with its key named.

`object-annotation` flags bare `object` or `Any` in a parameter, return or variable
annotation and in a type alias, including `dict[str, object]`, `list[object]` and
`Mapping[str, object]`, unless the annotation declares the direct result of a parser call
that the same function validates into typed data. `untyped-source` flags a call to a
listed source whose result the same function does not validate before using or returning
it, and a listed source passed as a value. Validation is a type guard, a pattern whose
every captured member is typed, a `TypeGuard` predicate of the same module that takes the
value first, or a direct scalar conversion (`bool`, `bytes`, `float`, `int`, `str`). A
bare container (`dict`, `list`, `Mapping`, `argparse.Namespace` and the like) says nothing
about its members, so a guard that names one validates nothing; a `TypeGuard` predicate,
a pattern or an `all(isinstance(...) for ...)` over every member types the members. The Python reader resolves direct
dotted calls, import aliases and method receivers with visible constructors or type
annotations. Each diagnostic names the file, line, expression and policy key. Emacs Lisp
and shell have no reader.

The check belongs to the `interface` layer and has a fixed threshold of zero.

## Untyped data entry

The `untyped_interior` adapter selects the production code files its adapter judges;
test-flagged files are skipped. It supplies `static` evidence and complete finding
locations in the `interface` layer, with metric version `untyped-interior/1` and a fixed
maximum threshold of zero.

```toml
[checks.untyped-interior]
adapter = "untyped_interior"
sources = ["argparse.ArgumentParser.parse_args"]
```

The standard profile knows `json.loads`, `json.load`, `tomllib.loads` and `tomllib.load` for
Python. A policy `sources` array adds dotted parser names beyond those; restating a standard name
is refused with its key named. `object-annotation` flags bare `object` or `Any` in a parameter, return or variable
annotation and in a type alias, including `dict[str, object]`, `list[object]` and
`Mapping[str, object]`, unless the annotation declares the direct result of a parser call
that the same function validates into typed data. `untyped-source` flags a call to a
listed source whose result the same function does not validate before using or returning
it, and a listed source passed as a value. Validation is a type guard, a pattern whose
every captured member is typed, a `TypeGuard` predicate of the same module that takes the
value first, or a direct scalar conversion (`bool`, `bytes`, `float`, `int`, `str`). A
bare container (`dict`, `list`, `Mapping`, `argparse.Namespace` and the like) says nothing
about its members, so a guard that names one validates nothing; a `TypeGuard` predicate,
a pattern or an `all(isinstance(...) for ...)` over every member types the members. The Python reader resolves direct
dotted calls, import aliases and method receivers with visible constructors or type
annotations. Each diagnostic names the file, line, expression and policy key. Emacs Lisp
and shell have no reader.

The check belongs to the `interface` layer and has a fixed threshold of zero.

## Untyped data entry

The `untyped_interior` adapter selects the production code files its adapter judges;
test-flagged files are skipped. It supplies `static` evidence and complete finding
locations in the `interface` layer, with metric version `untyped-interior/1` and a fixed
maximum threshold of zero.

```toml
[checks.untyped-interior]
adapter = "untyped_interior"
sources = ["json.loads", "tomllib.load", "argparse.ArgumentParser.parse_args"]
```

* `sources` is an array of dotted Python function or method names.

The list is required and may be empty. Omitting it produces a configuration error
identifying the missing key. `object-annotation` flags a parameter, return or variable
annotation or a type alias containing bare `object` or `Any` unless it is a validated
parser result.
`untyped-source` flags a call to a configured source whose result is not validated in
the same function. Emacs Lisp and Bash have no reader.
