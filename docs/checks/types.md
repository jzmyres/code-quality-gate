# types

Standard profile: required; threshold 0; judges test files; skips files the inventory does not decide are code.
Rules: `types/mypy` (python); `types/cast` (python); `types/dynamic-attribute` (python).
Each finding carries its catalog rule id in the `rule` field.

## Python types

    [checks.types]
    adapter = "types"

Add this check; it measures the Python code and test-flagged files its adapter judges. The standard
profile requires it for Python. It belongs to the `interface` layer and has threshold zero.
The Python driver first reads each file, so one it cannot parse is an `error` that names the file.
It then runs pinned mypy with `--strict`, reads the mypy JSON output
in full, and reports each error's path, line, code and message. It passes
`--explicit-package-bases` and sets `MYPYPATH` to the configured `python_import_roots`, so
mypy derives module names relative to those roots. Consumers must declare every package
base a types-checked file imports through, including test directories that provide
top-level modules (for example `tests` when tests import sibling helpers by name).
When mypy exits 2 it prints text diagnostics instead of JSON; notes are not diagnostics.
An error line without a line number or rule code is reported at line 1 with rule
`blocker`, and a JSON error row missing a usable line or code falls back the same way.
An exit 2 that yields no error diagnostics fails the check like other output errors.
A launch or output error fails the
check and names mypy and the input files. The driver reports calls to `typing.cast` with code
`cast` and calls to `getattr` and `hasattr` with a string-literal attribute name with code
`dynamic-attribute`. Parse unchecked inputs into typed records where they enter the program.

## Policy

* `types` belongs to the `interface` layer and measures Python with pinned mypy
  1.18.2 in strict mode. The gate loads only the four verified tool packages
  into isolated Python. The threshold is zero.
  Its measurement uses the same diagnostic and unmeasured fields as lint, with the
  mypy error code in `rule`. Calls to `typing.cast` use rule `cast`. Calls to `getattr`
  or `hasattr` with a string-literal attribute name use rule `dynamic-attribute`.
  Mypy runs with `--explicit-package-bases` and `MYPYPATH` set from `python_import_roots`;
  declare all package bases, including test directories providing top-level modules.
  Exit-2 text errors without a line or code, and JSON errors missing a usable line or
  code, are reported at line 1 with rule `blocker`; notes never become diagnostics.
  Bash and Emacs Lisp have no `types` reader: a policy that selects them is refused when it loads
  until the check's `classes` key leaves them out.
  A launch or parse failure names mypy and the input paths. At the next gate pin
  bump, Python consumers must add a `types` check to their Python classes.
