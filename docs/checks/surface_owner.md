# surface_owner

Standard profile: required; threshold 0; skips test files; skips files the inventory does not decide are code.
Rules: `surface_owner/command` (python, lisp, bash); `surface_owner/state path` (python, lisp, bash); `surface_owner/data format` (python, lisp, bash); `surface_owner/duplicate launch` (python, lisp, bash).
Each finding carries its catalog rule id in the `rule` field.

## External surface ownership

Narrow `surface_owner` with its `classes` key to the code classes you want it to scan. The check
belongs to the architecture layer and groups literal external surfaces by
role and spelling across Python, Emacs Lisp and shell production files.

| Role | What the check reads |
| --- | --- |
| Command | The program a process launch starts. In shell, every simple command is a launch except shell builtins, functions defined in measured files, and the POSIX utilities. |
| State path | The literal file or directory name used for a file operation. For a path joined from several segments, the check records the last literal segment. The shell reader does not read this role. |
| Data format | A string value for `schema` or `version` in a Python dict or Emacs Lisp alist literal. The shell reader does not read this role. |

The POSIX utilities are gate data taken from the
[Open Group Base Specifications Issue 8 Utilities index](https://pubs.opengroup.org/onlinepubs/9799919799/idx/utilities.html).

A launch counts for every program it may start. The readers follow literal strings, tuples, lists, dicts,
alists and plists through module-level and local bindings, indexing and iteration, so a launch that takes
its command from a table owns the program of every row it may read.

A launch whose program the source does not spell out is `not measured`: a parameter, a program read from
the environment, or a shell command word that comes from an expansion. The ledger names its file and line,
and the check does not pass. No other check reports that row.

When two or more production modules use the same role and literal, the check
reports one finding naming the role, the literal, and every source `path:line`.
Put the external operation in one module and call it from the others. Test
files and strings used only as messages do not count as owners.

The check proves that each program has one owning module. It does not judge which role may call that
module. For example, "Opus never builds from scratch" stays a guarantee tested in the repository's own
suite under the one-entry-point rule.

It reads the program that a launch names, not what that program starts in turn. The gate's own runner is
an example: policies and the tools lock name its commands, so it starts each one through `/usr/bin/nice`,
and the check sees `/usr/bin/nice`.
[Policy and finding format](#external-surface-ownership-policy)

The gate's run-state module owns the layout and JSON exchange for
`files.json`, `request.json` and `result.json`. Batch
children receive their file paths as arguments.
[Run-state implementation](../../quality_gate/run_state.py)

## External surface ownership policy

The `surface_owner` adapter measures the production files its adapter judges, narrowed by an
optional `classes` key. It belongs to the architecture layer and uses the
registered Python AST, batch Emacs Lisp and shell readers.

```toml
[checks.surface-owner]
adapter = "surface_owner"
```

| Role | Python | Emacs Lisp | Shell |
| --- | --- | --- | --- |
| `command` | The program of a `subprocess` function, `os.exec*`, `os.spawn*` or `os.posix_spawn*` call. | The program of `call-process`, `process-file`, `start-process` or `make-process`, called directly or through `funcall` or `apply`. | The program of every simple command that the check does not exempt. `exec`, `command` and `env` count as the program they start. |
| `state path` | A literal passed to an open operation, or the last literal segment of a `Path(...)` or `/` expression used for file I/O such as `read_text` or `write_text`. | A literal passed to `find-file-noselect`, `insert-file-contents`, or `write-region`, including a filename joined through `expand-file-name`. | Not read. |
| `data format` | A string value for a literal `schema` or `version` key in a dict. | A string value for a literal `schema` or `version` key in an alist. | Not read. |

The same literal in different roles denotes different surfaces. Test files
are excluded, including configured Emacs Lisp suites. Literals used only in
messages do not match any role. `measurement.missing_readers` has one row
with `language` and `driver: "surfaces"` per reader gap. Files with no detected language
share a row with `language: null`. `measurement.not_measured` is empty for this
check. An unresolved launch is a ledger row with `kind: "dynamic-evaluation"` and
status `not measured`.

The state-path readers follow simple Python assignments and Emacs Lisp `let`
and `let*` bindings to the literal used for file I/O.

The launch readers do not run the source. They follow these forms and treat any other as unknown:

| Language | Followed |
| --- | --- |
| Python | Every binding of a name in its scope, `append`, `extend` and `+=`, unpacking, `+` and `*` in sequences, `**` in dicts, subscripts, and `get`, `keys`, `values` and `items`. |
| Emacs Lisp | Quoted and backquoted data, `list`, `cons`, `vector`, `append`, the `car`, `nth`, `assoc`, `alist-get` and `plist-get` families, and the elements that `dolist` and the mapping functions pass. |

- A subscript or key that is unknown reads every row of its table.
- In Python, any other change to a container, such as `insert` or an item assignment, makes its data
  partly unknown. A change made through another name for the same container is not seen.
- In Emacs Lisp, a variable that the file assigns, changes in place or defines twice is unknown.
- Python shell text is unknown: `shell=True`, `getoutput` and `getstatusoutput`.

The check emits one finding per role and literal shared by multiple files.
The message has the form `command 'git': ... at first.py:12, second.el:8`.
The finding includes `measurement.role`, `measurement.literal`, and every
matching `locations` range. Its `value` counts the production modules beyond
the first owner. The metric version is `surface-owner/1`.
