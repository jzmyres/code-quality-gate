# inventory

Rules: `inventory/unsupported-file` (repository-wide); `inventory/unreadable-file` (repository-wide); `inventory/unclassified-file` (repository-wide); `inventory/misplaced-code` (repository-wide); `inventory/unused-module-directory` (repository-wide).
Each finding carries its catalog rule id in the `rule` field.

Every gate run starts with this built-in check. It has no policy table of its own, so it has no
standard profile rule: it judges every tracked or stageable file against the gate's convention table
and the policy's `module_dirs`. See the [inventory section](../../README.md#inventory).

| Rule | Finding |
| --- | --- |
| `unsupported-file` | A path is neither a regular file nor a symlink. |
| `unreadable-file` | A path cannot be inspected, or its shebang cannot be read. |
| `unclassified-file` | The file may be code and the convention places it in no class: a text file whose suffix belongs to a programming language without a gate reader, an unknown or malformed interpreter line without a known code language, or an executable non-binary file without a known code language. |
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
| `doc` | A file with suffix `.md`, `.rst`, `.org`, `.adoc` or a TeX document suffix (`.tex`, `.sty`, `.cls`, `.bib`, `.bst`, `.bbx`), or a `README`, `LICENSE`, `LICENCE`, `COPYING` or `NOTICE` file, with or without `.txt`. |
| `config` | A JSON, TOML, YAML, Make, Emacs Lisp data (`.eld`, `.dir-locals.el`, `.dir-locals-2.el`) or plain data (`.txt`, `.patch`, `.diff`, `.env`, `.conf`) file, or a file whose name starts with a dot. |
| `other` | A file that is not code and matches no earlier row. |

The `submodule` class is inventory-only: no check selects a submodule, and it is never opened or
measured as a file. The `other` class is inventory-only too: no check selects it. Inventory records
each ordinary file that is not code with `code` false and no unclassified finding.

Python files outside test directories follow the start directory and filename pattern of each
unittest discovery command or bundled sharder. When no such runner is declared, the Python
discovery names are `test*.py`, `*_test.py` and `conftest.py`.

A programming language suffix or a recognized shebang places a file in a code class. Emacs Lisp code
uses `.el` or `.lisp`; `.eld` and the directory-local variable files `.dir-locals.el` and
`.dir-locals-2.el` are Emacs Lisp data, so the convention table places them in a data class
and no check compiles, lints or measures them as code. Plain data formats with suffixes `.txt`,
`.patch`, `.diff`, `.env` and `.conf` are `plain-data`, so the convention table places them in
`config` and no check compiles, lints or measures them as code; the checks that read every text file
still read them. A recognized shebang takes precedence over the filename, including for links to
regular files. A `README`, `LICENSE`, `LICENCE`, `COPYING` or `NOTICE` name with `.txt` stays
in `doc`, and a data file in a `test` or `tests` directory stays in `fixture`.

A file with no known language suffix or name, no interpreter line, and no executable mode is an
ordinary file of no known kind, even when its content is binary such as an image or compiled object.
The programming-language suffixes are the `programming` entries of github-linguist's `languages.yml`,
taken 2026-12-25, in lower case under the MIT licence, kept once in
`quality_gate/files.py`; a suffix the gate already classes keeps that class. A file whose lower-case suffix is one of those programming-language suffixes and has no gate reader
is unclassified: inventory fails and its message names the file and the suffix. A suffix that a
language the gate reads shares with that list selects the language's reader, including the Shell
suffixes `.sbatch` and `.slurm`. The TeX family is one document language with its declared suffixes
(`.tex`, `.sty`, `.cls`, `.bib`, `.bst`, `.bbx` and the remaining TeX suffixes). Where a
TeX suffix is also a programming-language suffix, its content decides through one TeX recognition;
content that cannot be told is code and fails by name, so an Apex or Visual Basic `.cls` file stays
unclassified. Binary content is never code, so a binary file passes. A file with an unknown
interpreter line or a malformed shebang is unclassified unless the filename identifies a known code
language; an executable non-binary file without a known code language is unclassified too.
Inventory fails in either case and its message names the interpreter, the suffix or the executable
kind. The decision uses the file's content, mode, interpreter line and known language suffixes,
never a list of harmless names.

A finding has `subject`, `rule`, `message` and `blocking`. The subject is the path or the module
directory. Each printed line starts with `inventory: inventory/<rule>: `.
