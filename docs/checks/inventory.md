# inventory

Rules: `inventory/unsupported-file` (repository-wide); `inventory/unreadable-file` (repository-wide); `inventory/unclassified-file` (repository-wide); `inventory/misplaced-code` (repository-wide); `inventory/unused-module-directory` (repository-wide).
Each finding carries its catalog rule id in the `rule` field.

Every gate run starts with this built-in check. It has no policy table of its own, so it has no
standard profile rule: it judges every tracked or stageable file against the gate's convention table
and the policy's `module_dirs`. Every reader that asks whether a file is the repository's own
answers from this inventory list. See the [inventory section](../../README.md#inventory).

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
| `doc` | A TeX document, a file with suffix `.md`, `.rst`, `.org` or `.adoc`, or a `README`, `LICENSE`, `LICENCE`, `COPYING` or `NOTICE` file, with or without `.txt`. |
| `config` | A JSON, TOML, YAML, Make, Emacs Lisp data (`.eld`, `.dir-locals.el`, `.dir-locals-2.el`) or plain data (`.txt`, `.patch`, `.diff`, `.env`, `.conf`) file, or a file whose name starts with a dot. |
| `other` | A file that is not code and matches no earlier row. |

The `submodule` class is inventory-only: no check selects a submodule, and it is never opened or
measured as a file. The `other` class is inventory-only too: no check selects it. Inventory records
each ordinary file that is not code with `code` false and no unclassified finding.

Python files outside test directories follow the start directory and filename pattern of each
unittest discovery command or bundled sharder. When no such runner is declared, the Python
discovery names are `test*.py`, `*_test.py` and `conftest.py`.

A known code suffix or a recognized shebang places a file in a code class. Emacs Lisp code
uses `.el`, `.lisp`, `.emacs` or `.emacs.desktop`. Files with suffix `.eld` and the directory-local
variable files `.dir-locals.el` and
`.dir-locals-2.el` are Emacs Lisp data, so the convention table places them in a data class
and no check compiles, lints or measures them as code. Plain data formats with suffixes `.txt`,
`.patch`, `.diff`, `.env` and `.conf` are `plain-data`, so the convention table places them in
`config` and no check compiles, lints or measures them as code; the checks that read every text file
still read them. A recognized shebang takes precedence over the filename, including for links to
regular files. A `README`, `LICENSE`, `LICENCE`, `COPYING` or `NOTICE` name with `.txt` stays
in `doc`, and a data file in a `test` or `tests` directory stays in `fixture`.

A file with no known language suffix or name, no interpreter line, and no executable mode is an
ordinary file of no known kind, even when its content is binary such as an image or compiled object.
The gate keeps the suffixes from the `programming` entries of github-linguist's `languages.yml`
in `quality_gate/files.py`, taken 2026-12-25 in lower case under the MIT licence.
The longest listed suffix wins, so `.sh.in` selects Shell and `.coffee.md` remains unclassified.
Unambiguous suffixes for supported languages select their readers, including `.sbatch` and
`.slurm` for Shell. A suffix shared by multiple programming languages without a clear reader
still needs a recognized interpreter. Inventory names the file and suffix when it cannot
classify text with a programming suffix. Of those programming suffixes, 62 are also used by a
format that is not code. Only the first 4096 bytes of such a file decide it:

- JSON objects and arrays, and XML, are recognized under every shared suffix by parsing them. When the
  file is longer, what was read must be the beginning of such a document. XML that holds a `<?php`
  instruction is code.
- Otherwise the first matching rule decides. The rules come from github-linguist's
  [`heuristics.yml`](https://github.com/github-linguist/linguist/blob/main/lib/linguist/heuristics.yml),
  taken 2026-12-25 under the same MIT licence, and stand with the suffixes in `quality_gate/files.py`.
  That file has rules for 50 of the suffixes and none for 12. Whether a kind is code follows its type
  in `languages.yml`.
- A rule carries its pattern only where a match can change the decision. The other kinds are listed
  by name for the message and settle nothing. This includes the project's own JSON and XML patterns
  where parsing decides, because `<TS` or a leading `[` also occurs in code, and StringTemplate,
  whose pattern also matches Smalltalk file-outs.

Content that matches a rule for code, or no rule, is refused by name. The message says that the suffix
is shared and which kinds were considered. Where the gate has a reader for the suffix, the reader still
applies: `.spec` stays Python unless its content shows another format, and `.cls` and `.bst` are TeX
when the opening content identifies a document. A suffix that only programming languages use is
refused whatever its content unless the gate has a reader for it.

TeX documents use the TeX extensions from [Linguist](https://github.com/github-linguist/linguist/blob/main/lib/linguist/languages.yml)
(`.tex`, `.aux`, `.bbx`, `.cbx`, `.cls`, `.dtx`, `.ins`, `.lbx`, `.ltx`, `.mkii`, `.mkiv`, `.mkvi`,
`.sty`, `.toc`), plus BibTeX databases (`.bib`) and styles (`.bst`). For suffixes also on the
programming list (`.cls` and `.bst`), the first material after whitespace and percent comments
must be a TeX control word or a BibTeX style command with an opening brace. Comments alone
and markers later in an Apex or Visual Basic class cannot identify a document.

Binary content does not trigger a programming suffix refusal. A file with an unknown
interpreter line or a malformed shebang is unclassified unless the filename identifies a known code
language. An executable non-binary file without a known code language is unclassified too.
Inventory fails in either case and its message names the interpreter, the suffix or the executable
kind. The decision uses the file's content, mode, interpreter line and known language suffixes,
never a list of harmless names.

A finding has `subject`, `rule`, `message` and `blocking`. The subject is the path or the module
directory. Each printed line starts with `inventory: inventory/<rule>: `.
