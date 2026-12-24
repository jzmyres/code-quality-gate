# inventory

Rules: `inventory/unsupported-file` (repository-wide); `inventory/unreadable-file` (repository-wide); `inventory/unclassified-file` (repository-wide); `inventory/misplaced-code` (repository-wide); `inventory/unused-module-directory` (repository-wide).
Each finding carries its catalog rule id in the `rule` field.

Every gate run starts with this built-in check. It has no policy table of its own, so it has no
standard profile rule: it judges every tracked or stageable file against the gate's convention table
and the policy's `module_dirs`. See the [inventory command](../../README.md#inventory).

| Rule | Finding |
| --- | --- |
| `unsupported-file` | A path is neither a regular file nor a symlink. |
| `unreadable-file` | A path cannot be inspected, or its shebang cannot be read. |
| `unclassified-file` | The convention table places a file in no class. |
| `misplaced-code` | A code file lies outside every declared `module_dirs` entry. |
| `unused-module-directory` | A `module_dirs` entry contains no tracked file. |

## Convention table

The first matching row places a file. No policy key changes the table.

| Class | Files |
| --- | --- |
| `submodule` | A gitlink. |
| `<language>-test` | Code in a `test` or `tests` directory, a Python file matching the runner's discovery directory and pattern, or an Emacs Lisp file named `*-test.el` or `*-tests.el`. |
| `<language>` | Any other code. |
| `fixture` | A file that is not code, in a `test` or `tests` directory. |
| `ci` | A file under `.github/workflows`. |
| `doc` | A file with suffix `.md`, `.rst`, `.org` or `.adoc`, or a `README`, `LICENSE`, `LICENCE`, `COPYING` or `NOTICE` file, with or without `.txt`. |
| `config` | A JSON, TOML, YAML, Make, Emacs Lisp data (`.eld`) or plain data (`.txt`, `.patch`, `.diff`, `.env`, `.conf`) file, or a file whose name starts with a dot. |

The `submodule` class is inventory-only: no check selects a submodule, and it is never opened or
measured as a file.

Python files outside test directories follow the start directory and filename pattern of each
unittest discovery command or bundled sharder. When no such runner is declared, the Python
discovery names are `test*.py`, `*_test.py` and `conftest.py`.

A programming language suffix or a recognized shebang places a file in a code class. Emacs Lisp code
uses `.el` or `.lisp`; `.eld` is Emacs Lisp data, so the convention table places it in a data class
and no check compiles, lints or measures it as code. Plain data formats with suffixes `.txt`,
`.patch`, `.diff`, `.env` and `.conf` are `plain-data`, so the convention table places them in
`config` and no check compiles, lints or measures them as code; the checks that read every text file
still read them. A recognized shebang takes precedence over the filename, including for links to
regular files. An unknown interpreter leaves the file unclassified unless the filename identifies a
programming language. A `README`, `LICENSE`, `LICENCE`, `COPYING` or `NOTICE` name with `.txt` stays
in `doc`, and a data file in a `test` or `tests` directory stays in `fixture`.

A finding has `subject`, `rule`, `message` and `blocking`. The subject is the path or the module
directory. Each printed line starts with `inventory: inventory/<rule>: `.
