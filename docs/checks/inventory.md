# inventory

Rules: `inventory/unsupported-file` (repository-wide); `inventory/unreadable-file` (repository-wide); `inventory/unclassified-file` (repository-wide); `inventory/misplaced-code` (repository-wide); `inventory/unused-module-directory` (repository-wide); `inventory/unknown-check` (repository-wide).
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
| `<language>-test` | Code in a `test` or `tests` directory, a Python file named `test*.py`, `*_test.py` or `conftest.py`, or an Emacs Lisp file named `*-test.el` or `*-tests.el`. |
| `<language>` | Any other code. |
| `fixture` | A file that is not code, in a `test` or `tests` directory. |
| `ci` | A file under `.github/workflows`. |
| `doc` | A file with suffix `.md`, `.rst`, `.org` or `.adoc`, or a `README`, `LICENSE`, `LICENCE`, `COPYING` or `NOTICE` file, with or without `.txt`. |
| `config` | A JSON, TOML, YAML or Make file, or a file whose name starts with a dot. |

A file is code when its suffix, name or shebang names a programming language; a shebang decides for a
file whatever its name says, and a link without a suffix takes its target's shebang. A file whose
content is code is placed in a code class and nowhere else. A shebang naming an interpreter the gate
does not know leaves a file whose suffix and name name no language unclassified.

A finding has `subject`, `rule`, `message` and `blocking`. The subject is the path or the module
directory. Each printed line starts with `inventory: inventory/<rule>: `.

The inventory command also prints one `allowance <id> <kind> <key> <subject>` line for every policy
allowance. `inventory --listing` prints only allowance lines, including one `unknown-check` entry
with key `checks.<id>.adapter` and subject `<id>:<adapter>` for every configured check whose adapter
the gate does not know, and exits 0 for land-time comparison without deciding a gate result.
