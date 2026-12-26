# env_surface

Standard profile: required; threshold 0; judges test files; skips files the inventory does not decide are code.
Rules: `env_surface/read` (python, lisp, bash); `env_surface/write` (python, lisp, bash); `env_surface/computed` (python, lisp, bash).
Each finding carries its catalog rule id in the `rule` field.

## Environment access

Use `env_surface` to find every access to the process environment. The
check has no `allow` list and no `allow_computed_python` setting; a policy
that sets either key is refused naming the key. Every read of the process
environment is judged, including a computed name. Building an explicit
environment for a child process is not a read: its literal entries and
nonliteral child mappings are measured separately as `write` rows in
`measurement.child_environments`, not as blocking findings. Writes to the
process environment remain blocking.
The inventory selects each file's language, and that language's module supplies the reader:
Python AST for `.py` and Python shebang scripts, Emacs Lisp in batch mode, and shell through the
shared pinned shfmt JSON parser.
Reader errors and selected files without a driver produce an `error` outcome
with the file path in the report. A shfmt schema mismatch also names the
mismatched field.

The Python reader follows direct local aliases such as `env = os.environ`.
A wildcard import from `os` produces a computed finding at the import line.
Inherited mappings such as `os.environ`, `os.environ.copy()` and
`dict(os.environ)` passed to a child process are reported as reads. Literal
child-environment overrides and nonliteral child mappings are reported
separately in `measurement.child_environments` as `write` rows.

The Emacs Lisp reader reports `getenv` reads, `setenv` writes, and one
write per binding in `with-environment-variables`. It reports writes to
`process-environment` through `add-to-list`, `push`, `setq`, and `let` or
`let*` bindings. Other references to `process-environment` are reads. A
literal `NAME=value` supplies the name. A reference to `initial-environment`
produces a computed read of the entire environment. An unnamed write is a
`write` row; an unnamed read is a `computed` row.

The shell driver records writes from `export`, `declare -x`, `typeset -x`,
assignments before a command, and `env NAME=value` operands. A named
parameter expansion is an environment read when no measured shell file assigns
that name and the name is absent from Bash's
[Shell Variables table](https://www.gnu.org/software/bash/manual/html_node/Shell-Variables.html).
`printenv NAME` explicitly reads that name. Bare `env` and `printenv` are
computed reads of the whole environment. Prefix assignments and values passed
to `env` are child-environment data measured as `write` rows in
`measurement.child_environments`. `eval`,
computed `declare` operands, and `printf -v` assignments are outside the
parser's scope.

This command prints the inventory for a policy that declares the check.

```sh
python3 -I qg.py check --only env_surface --json
```

The result reports every blocking process environment access in `findings`.
Each finding contains the locations of matching occurrences. The
`measurement.findings` array includes every read and process write, and
`measurement.child_environments` holds child-environment data rows. See the
[policy schema](#environment-access-policy) for the full table.

## Environment access policy

The `env_surface` adapter reads all code and test-flagged files its adapter judges. Its only
accepted keys are `adapter` and `reasons`. `allow` and
`allow_computed_python` are refused at load, naming the key.

The inventory selects each file's language, and its record supplies the reader: Python AST for
`.py` and Python shebang scripts, Emacs Lisp in batch mode, and shell through the pinned shfmt
JSON parser. A selected file without a driver or with a reader error produces an `error` outcome
and appears in its reason. A shfmt JSON schema mismatch identifies the mismatched field.

The Python reader follows direct local aliases such as `env = os.environ` and resolves
module-level string constants with a single binding.
A wildcard import from `os` produces a computed finding at the import line.

The Python reader reports literal child-environment overrides as `write` rows
in `measurement.child_environments` at their source lines when a function
assigns a mapping to a local name and
immediately passes that name as `env=` to a recognized subprocess call.
The mapping can be a dictionary literal with one `**os.environ` unpack,
an argument-free `os.environ.copy()`, or a builtin `dict(os.environ, ...)`
call with explicit keywords. The inherited read itself is reported as a
computed read. Computed keys, competing bindings, and references that can
escape the assignment and call retain computed inventory behavior.
A dynamic name blocks child-environment recognition only where it can reach
the names the pair is judged by. Anywhere in the module, these reach every
function: star imports; `eval`, `exec` or `globals` loads; namespace fields
such as `__dict__`, `__globals__` or `modules`, as attributes or string
constants; `vars` with an argument; stores or deletions of process attributes
such as `run` or `environ` on `os`, `subprocess`, `builtins` or their imported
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
