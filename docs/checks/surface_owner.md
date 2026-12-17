# surface_owner

Standard profile: required; threshold 0; skips test files; skips files the inventory does not decide are code.

## External surface ownership

Narrow `surface_owner` with its `classes` key to the code classes you want it to scan. The check
belongs to the architecture layer and groups literal external surfaces by
role and spelling across Python, Emacs Lisp and shell production files.

| Role | What the check reads |
| --- | --- |
| Command | The program of a process launch in Python, Emacs Lisp or shell. In shell files it is every simple command program except shell builtins, functions defined in measured files, and the POSIX utilities. |
| State path | The literal file or directory name used for a file operation. For a path joined from several segments, the check records the last literal segment. The shell reader does not read this role. |
| Data format | A string value for `schema` or `version` in a Python dict or Emacs Lisp alist literal. The shell reader does not read this role. |

The POSIX utilities are gate data sourced from the
[Open Group Base Specifications Issue 8 Utilities index](https://pubs.opengroup.org/onlinepubs/9799919799/idx/utilities.html).
The check's own tree lists that source with the utility table.

A process launch program supplied by a module-level or local binding of a literal string, or a
tuple, list or dict of literals, indexed or iterated, resolves to every program that the literal
data may supply. Python reads `subprocess` functions, `os.exec*`, `os.spawn*` and
`os.posix_spawn*`; Emacs Lisp reads `call-process`, `process-file`, `start-process` and
`make-process`; shell reads every simple command word. A process launch whose program cannot be
resolved, including a shell command word that comes from an expansion, is `not measured`: the
reader records a `not measured` ledger row naming its file and line, and the check does not pass,
under the same unmeasured-source rule as dynamic evaluation. `measurement.not_measured` stays empty;
unresolved launches are dynamic-evaluation ledger rows.

When two or more production modules use the same role and literal, the check
reports one finding naming the role, the literal, and every source `path:line`.
Put the external operation in one module and call it from the others. Test
files and strings used only as messages do not count as owners.

The check proves each program has one owning module. It does not judge which role may call that
module. For example, "Opus never builds from scratch" stays a guarantee tested in the repository's
own suite under the one-entry-point rule.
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
| `command` | The program in a literal `subprocess` argv, `os.exec*`, `os.spawn*` or `os.posix_spawn*` call, including programs from literal data bindings and launch tables. | The program argument of `call-process`, `process-file`, `start-process`, or `make-process`'s `:command`, including programs from literal data bindings and launch tables. | Every simple command program except shell builtins, functions defined in measured files, and the POSIX utilities from the Open Group Base Specifications Issue 8 Utilities index. |
| `state path` | A literal passed to an open operation, or the last literal segment of a `Path(...)` or `/` expression used for file I/O such as `read_text` or `write_text`. | A literal passed to `find-file-noselect`, `insert-file-contents`, or `write-region`, including a filename joined through `expand-file-name`. | Not read. |
| `data format` | A string value for a literal `schema` or `version` key in a dict. | A string value for a literal `schema` or `version` key in an alist. | Not read. |

The same literal in different roles denotes different surfaces. Test files
are excluded, including configured Emacs Lisp suites. Literals used only in
messages do not match any role. `measurement.missing_readers` has one row
with `language` and `driver: "surfaces"` per reader gap. Files with no detected language
share a row with `language: null`. `measurement.not_measured` is empty for this check; an
unresolvable process launch is a `not measured` ledger row naming the file and line.

The state-path readers follow simple Python assignments and Emacs Lisp `let`
and `let*` bindings to the literal used for file I/O. The launch readers resolve literal
module-level and local bindings of strings and literal tuple, list or dict data that is indexed
or iterated, reporting every program the data may supply.

The check emits one finding per role and literal shared by multiple files.
The message has the form `command 'git': ... at first.py:12, second.el:8`.
The finding includes `measurement.role`, `measurement.literal`, and every
matching `locations` range. Its `value` counts the production modules beyond
the first owner. The metric version is `surface-owner/1`.
