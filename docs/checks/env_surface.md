# env_surface

Standard profile: required; threshold 0; judges test files; skips files the inventory does not decide are code.
Rules: `env_surface/read` (python, lisp, bash); `env_surface/write` (python, lisp, bash); `env_surface/computed` (python, lisp, bash).
Each finding carries its catalog rule id in the `rule` field.

## Environment access

Use `env_surface` to enforce a policy for environment reads and writes. Give
each allowed name or prefix an owner, such as
`allow = [{ name = "HOME", owner = "POSIX" }]`, and narrow the check with its `classes` key
to the classes it should scan. A computed access has no statically resolved name and is blocked by
default. `allow_computed_python = true` permits inventorying unnamed Python environment
mappings and writes while still blocking unresolved keyed reads and enforcing the allowlist
for known names. The gate's own policy uses this setting for process environment handling.
The Python AST and Emacs Lisp reader handle `.py`, Python shebang scripts, and
`.el` files. The shell driver uses the shared pinned shfmt JSON parser.
Reader errors and selected files without a driver produce an `error` outcome
with the file path in the report. A shfmt schema mismatch also names the
mismatched field.

The Python reader follows direct local aliases such as `env = os.environ`.
A wildcard import from `os` produces a computed finding at the import line.

The Emacs Lisp reader reports `getenv` reads, `setenv` writes, and one
write per binding in `with-environment-variables`. It reports writes to
`process-environment` through `add-to-list`, `push`, `setq`, and `let` or
`let*` bindings. Other references to `process-environment` are reads. A
literal `NAME=value` supplies the name. A reference to `initial-environment`
produces a computed read of the entire environment.

The shell driver records writes from `export`, `declare -x`, `typeset -x`,
assignments before a command, and `env NAME=value` operands. It treats a named
parameter expansion as an environment read when no measured shell file assigns
that name and the name is absent from Bash's
[Shell Variables table](https://www.gnu.org/software/bash/manual/html_node/Shell-Variables.html).
`printenv NAME` explicitly reads that name. Bare `env` and `printenv` are
computed reads of the whole environment. `eval`, computed `declare` operands,
and `printf -v` assignments are outside the parser's scope.

This command prints the inventory for a policy that declares the check.

```sh
python3 -I qg.py check --only env_surface --json
```

The result reports disallowed accesses in `findings`.
Each finding contains the locations of matching occurrences. The
`measurement.findings` array includes allowed accesses. See the
[policy schema](#environment-access-policy) for the full table.

## Environment access policy

The `env_surface` adapter reads all code and test-flagged files its adapter judges.
Its optional `allow` array defaults to empty. Each entry specifies exactly one
nonempty `name` or `prefix` and a nonempty `owner`. Names and prefixes match
case-sensitively. The optional `allow_computed_python` defaults to false. When true,
the check still reports computed Python environment mappings and writes and enforces
named accesses and unresolved keyed reads. This policy allows `HOME` and names
beginning with `XDG_`.

```toml
[checks.env_surface]
adapter = "env_surface"
allow = [
  { name = "HOME", owner = "POSIX" },
  { prefix = "XDG_", owner = "XDG Base Directory" },
]
```

Each `allow` name or prefix and `allow_computed_python = true` is recorded as an excluded
allowance row in the ledger with its policy key and stable id. The inventory lists the same
allowance ids.

The Python AST driver reads `.py` files and Python shebang scripts. The Emacs
reader handles `.el` files in batch mode. Shell sources use the inventory language
and the shared pinned shfmt JSON parser. A selected file without a driver or
with a reader error produces an `error` outcome and appears in its reason. A shfmt JSON
schema mismatch identifies the mismatched field.

The Python reader follows direct local aliases such as `env = os.environ` and resolves
module-level string constants with a single binding.
A wildcard import from `os` produces a computed finding at the import line.

The Python reader reports literal child-environment overrides as writes at
their source lines when a function assigns a mapping to a local name and
immediately passes that name as `env=` to a recognized subprocess call.
The mapping can be a dictionary literal with one `**os.environ` unpack,
an argument-free `os.environ.copy()`, or a builtin `dict(os.environ, ...)`
call with explicit keywords. The inheritance itself adds no finding.
Computed keys, competing bindings, and references that can escape the
assignment and call retain the existing computed inventory behavior.
A dynamic name blocks this recognition only where it can reach the names
the pair is judged by. Anywhere in the module, these reach every function:
star imports; `eval`, `exec` or `globals` loads; namespace fields such as
`__dict__`, `__globals__` or `modules`, as attributes or string constants;
`vars` with an argument; stores or deletions of process attributes such as
`run` or `environ` on `os`, `subprocess`, `builtins` or their imported
names; and `setattr`, `delattr` (or their imported aliases) and `patch`
calls that name one of those modules, or the `dict` builtin, by name or
dotted string. A `locals` or argument-free `vars` load reaches only its own
function. An unrelated `mock.patch.object` target, an unrelated `setattr`,
or a parameter named `patch` does not block recognition.

The Emacs Lisp reader reports `getenv` reads, `setenv` writes, and one
write per binding in `with-environment-variables`. It reports writes to
`process-environment` through `add-to-list`, `push`, `setq`, and `let` or
`let*` bindings. Other references to `process-environment` are reads. A
literal `NAME=value` supplies the name. A reference to `initial-environment`
produces a computed read of the entire environment.

Shell writes include `export`, `declare -x`, `typeset -x`, command-prefix
assignments, and named assignments passed to `env`. A named parameter expansion
is a read if the name is unassigned across the measured shell files and absent
from Bash's [Shell Variables table](https://www.gnu.org/software/bash/manual/html_node/Shell-Variables.html).
`printenv NAME` is a read regardless of those exclusions. Bare `env` and
`printenv` produce computed reads. The analysis is static and does not cover
`eval`, computed `declare` operands, or writes from `printf -v`.
