# types

Standard profile: required; threshold 0; judges test files; skips `code = false` files.

## Python types

    [checks.types]
    adapter = "types"
    tier = 1
    enforcement = "enforced"

Add this check and list it in your Python classes at your next gate pin bump. The standard
profile requires it for Python. It belongs to the `interface` layer, has threshold zero, and
accepts no baseline. The Python driver runs pinned mypy with `--strict`, reads the mypy JSON output
in full, and reports each error's path, line, code and message. A launch or output error fails the
check and names mypy and the input files. The driver reports calls to `typing.cast` with code
`cast` and calls to `getattr` and `hasattr` with a string-literal attribute name with code
`dynamic-attribute`. Parse unchecked inputs into typed records where they enter the program.

## Policy

* `types` belongs to the `interface` layer and measures Python with pinned mypy
  1.18.2 in strict mode. The gate loads only the four verified tool packages
  into isolated Python. The threshold is zero and the adapter accepts no baseline.
  Its measurement uses the same diagnostic and unmeasured fields as lint, with the
  mypy error code in `rule`. Calls to `typing.cast` use rule `cast`. Calls to `getattr`
  or `hasattr` with a string-literal attribute name use rule `dynamic-attribute`.
  The runner reports `bash: not measured (no types reader)` for Bash and
  `lisp: not measured (no types reader)` for Emacs Lisp when selected.
  A launch or parse failure names mypy and the input paths. At the next gate pin
  bump, Python consumers must add an enforced `types` check to their Python classes.
