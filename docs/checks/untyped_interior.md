# untyped_interior

Standard profile: required; threshold 0; skips test files; skips files the inventory does not decide are code.
Rules: `untyped_interior/object-annotation` (python); `untyped_interior/untyped-source` (python).
Each finding carries its catalog rule id in the `rule` field.

## Untyped data boundaries

List an `untyped_interior` check in the Python classes it should measure.
Use boundary modules to parse external data into typed records before passing it
to the rest of the program.

    [checks.untyped-interior]
    adapter = "untyped_interior"
    boundary = ["src/input.py"]
    sources = ["json.loads", "json.load", "tomllib.loads", "tomllib.load"]

Both `boundary` and `sources` are required. They accept empty arrays and have no
defaults. `boundary` lists exact repository-relative module paths. `sources` lists
dotted function names and can include methods such as `argparse.ArgumentParser.parse_args`.

Outside those modules, `object-annotation` flags bare `object` in a parameter, return
or variable annotation, including `dict[str, object]`, `list[object]` and
`Mapping[str, object]`. `untyped-source` flags calls to a listed source. The Python
reader resolves direct dotted calls, import aliases and method receivers with
visible constructors or type annotations. Each diagnostic names the file, line,
expression and policy key. Emacs Lisp and shell have no reader: a policy that selects them is
refused when it loads until the check's `classes` key leaves them out.

Each `boundary` path is recorded as an excluded allowance row in the ledger with its policy
key and stable id; `inventory` lists the same id.

The check belongs to the `interface` layer and has a fixed threshold of zero.

## Untyped data boundaries

The `untyped_interior` adapter selects the production code files its adapter judges; test-flagged
files are skipped. It supplies `static` evidence and complete finding locations in the
`interface` layer, with metric version `untyped-interior/1` and a fixed maximum
threshold of zero.

```toml
[checks.untyped-interior]
adapter = "untyped_interior"
boundary = ["src/input.py"]
sources = ["json.loads", "tomllib.load", "argparse.ArgumentParser.parse_args"]
```

* `boundary` is an array of exact repository-relative Python module paths. The
  Python reader exempts those files from both rules.
* `sources` is an array of dotted Python function or method names.

Both lists are required and may be empty. Omitting either produces a configuration
error identifying the missing key. `object-annotation` flags a parameter, return
or variable annotation containing bare `object`. `untyped-source` flags a call
to a configured source. Emacs Lisp and Bash have no reader.
