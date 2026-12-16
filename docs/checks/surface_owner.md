# surface_owner

Standard profile: required; threshold 0; skips test files; skips files the inventory does not decide are code.

## External surface ownership

Narrow `surface_owner` with its `classes` key to the code classes you want it to scan. The check
belongs to the architecture layer and groups literal external surfaces by
role and spelling across Python and Emacs Lisp production files.

| Role | What the check reads |
| --- | --- |
| Command | The program in a literal process launch, such as the first element of a `subprocess.run` argument list or the program passed to `call-process`. |
| State path | The literal file or directory name used for a file operation. For a path joined from several segments, the check records the last literal segment. |
| Data format | A string value for `schema` or `version` in a Python dict or Emacs Lisp alist literal. |

When two or more production modules use the same role and literal, the check
reports one finding naming the role, the literal, and every source `path:line`.
Put the external operation in one module and call it from the others. Test
files and strings used only as messages do not count as owners.
[Policy and finding format](#external-surface-ownership-policy)

The gate's run-state module owns the layout and JSON exchange for
`files.json`, `request.json` and `result.json`. Batch
children receive their file paths as arguments.
[Run-state implementation](../../quality_gate/run_state.py)

## External surface ownership policy

The `surface_owner` adapter measures the production files its adapter judges, narrowed by an
optional `classes` key. It belongs to the architecture layer and uses the
registered Python AST and batch Emacs Lisp readers.

```toml
[checks.surface-owner]
adapter = "surface_owner"
```

| Role | Python | Emacs Lisp |
| --- | --- | --- |
| `command` | The first program in a literal argv passed to a `subprocess` launch or to an `os.exec*` call. | The program argument of `call-process`, `process-file`, `start-process`, or the literal `:command` argv of `make-process`. |
| `state path` | A literal passed to an open operation, or the last literal segment of a `Path(...)` or `/` expression used for file I/O such as `read_text` or `write_text`. | A literal passed to `find-file-noselect`, `insert-file-contents`, or `write-region`, including a filename joined through `expand-file-name`. |
| `data format` | A string value for a literal `schema` or `version` key in a dict. | A string value for a literal `schema` or `version` key in an alist. |

The same literal in different roles denotes different surfaces. Test files
are excluded, including configured Emacs Lisp suites. Literals used only in
messages do not match any role. The runner reports `bash: not measured (no surfaces reader)`
once when the selection contains shell files, and the check does not pass until its `classes` key
leaves them out. `measurement.missing_readers` has one row
with `language` and `driver: "surfaces"` per reader gap. Files with no detected language
share a row with `language: null`. `measurement.not_measured` is empty for this check.

The state-path readers follow simple Python assignments and Emacs Lisp `let`
and `let*` bindings to the literal used for file I/O.

The check emits one finding per role and literal shared by multiple files.
The message has the form `command 'git': ... at first.py:12, second.el:8`.
The finding includes `measurement.role`, `measurement.literal`, and every
matching `locations` range. Its `value` counts the production modules beyond
the first owner. The metric version is `surface-owner/1`.
