# comments

Standard profile: required; threshold 0; judges test files; judges files the inventory does not decide are code.
Rules: `comments/comment` (python, lisp, bash, make, toml, yaml).
Each finding carries its catalog rule id in the `rule` field.

## Source comments

Use the `comments` check to reject comments in every selected file. It judges every kind, so it
selects every inventoried file its language drivers read, narrowed only by an optional `classes`
key. Inventory records the language once for the comments, module graph,
and clone adapters. A configured shebang match for a recognized interpreter
takes precedence over the suffix. The shell family includes `sh`, `bash`,
`rbash`, `dash`, `ksh`, `mksh`, and `posh`, and the shell suffixes are
`.sh` and `.bash`. Python's tokenizer reads Python files, and batch Emacs
reads Emacs Lisp files. The shared `quality_gate/shell_syntax.py` module
sends source bytes to the pinned shfmt from the gate's tools directory
and validates the caller's JSON fields within the remaining check deadline.
Inventory records Make, TOML, and YAML for dispatch to their comment readers.
In Makefiles the reader counts Make comments outside recipes and shell comments
in recipes. In TOML it counts hashes outside
basic, literal, and multiline strings. In YAML it counts full-line and trailing
comments and treats hashes in quoted scalars, block scalars, and unbroken plain
scalars such as URL fragments as content. The gate's own workflow is selected
through its `build` class.
Parser errors, timeouts, and missing drivers produce an `error` outcome and
name the file.

The check matches each exception against the whole physical line. `NAME.el`
must be the file's own base name, and `SUMMARY` is the library summary.

| Language | Position | Exact form | Authority |
| --- | --- | --- | --- |
| Python | Line 1 | `#!` followed by an interpreter path and optional arguments | Kernel shebang |
| Shell | Line 1 | `#!` followed by an absolute interpreter path and optional arguments | Kernel shebang |
| Emacs Lisp | Line 1 | Shebang naming `emacs` directly or as the first argument to `env` | Kernel shebang |
| Emacs Lisp | Line 1, or line 2 after an allowed shebang | `;;; NAME.el --- SUMMARY  -*- lexical-binding: t; -*-` | Emacs library header and file-local cookie |
| Emacs Lisp | Header block | `;;; Commentary:` | `lm-commentary-start` |
| Emacs Lisp | After Commentary | `;;; Code:` | `lm-code-start` and checkdoc |
| Emacs Lisp | Last non-blank line | `;;; NAME.el ends here` | `checkdoc-file-comments-engine` |

Use a docstring for usage and the README or commit message for rationale and
history. See the [policy schema](#source-comments-policy) for the
check configuration and result.

## Source comments policy

The `comments` adapter reads every selected file; it judges test and non-code files, so kind selection admits every class, narrowed only by an optional `classes` key.
It accepts the common check keys and uses a fixed table of
[tool-required lines](#source-comments).

```toml
[checks.comments]
adapter = "comments"
```

`quality_gate/languages.py` resolves measurement functions for comments,
environment access, swallowed errors, names, module edges, CRAP, and native suites. The driver table in
`quality_gate/adapters.py` binds one immutable record per supported language and supplies
the registry through the run context. A `None` entry
marks an unavailable measurement.
A check that requests it reports the language and measurement as unmeasured.

To add a source language, bind one record and add its measurement module.
Name it in `SourceLanguage` in `quality_gate/files.py` with its suffixes and the namespaces
its names bind in, and add any new interpreter to the table beside it. Declare the new module and the composition module's
allowed dependency on it in the gate's module map. The adapter passes the registered
functions to the existing checks. Direct imports from checks into the driver
modules fail the gate's module dependency rules.

The comments, swallowed errors, compatibility shims, module graph, and clone
adapters use the language recorded by inventory. For regular files, inventory takes the first-line shebang interpreter
after any `env` launcher and options, uses its basename, and strips trailing
version digits, including dotted versions. When that name is in the family
table, inventory uses its interpreter family.
The shell family includes `sh`, `bash`, `rbash`, `dash`, `ksh`, `mksh`, and
`posh`. The Python and Emacs Lisp families use `python` and `emacs`,
respectively. The basename or suffix decides the language when the interpreter is unmatched
or outside the family table. For example, a `.sh` file with a `zsh`
shebang still uses the shell driver. An eligible symlink with no recognized
basename or suffix uses its target's interpreter family when the target is a
regular file with a known shebang.
Inventory resolves such a symlink's language when a check selects it for
language dispatch and caches the result for the rest of the run. Inventory
leaves unselected symlink targets unopened. Language precedence is
independent of check selection.

Inventory assigns `make` to `Makefile`, `GNUmakefile`, and `*.mk`, `toml` to `*.toml`,
and `yaml` to `*.yaml` and `*.yml`. The Makefile driver inventories Make
comments outside recipes and literal shell comments in recipes, including
recipes following a target's semicolon. It reads source without expanding Make
variables. The TOML driver reads `#` outside basic, literal, and multiline
strings. The YAML driver reports full-line and trailing comments and preserves
hashes inside quoted and block scalars or within plain scalars such as URL
fragments. As with other inputs, YAML files are read only when the comments check selects them.

The shared `quality_gate/shell_syntax.py` module feeds source bytes to the
pinned shfmt from the tools directory on stdin with `--to-json` and
`--filename` in Bash mode. It validates the caller's declared JSON fields and
checks the remaining deadline before launch and after decoding. The comments
driver reads `Hash.Line` and `Text` from every object with a `Hash` key and
treats omitted `Text` as an empty comment body. The shell exception applies to
a line-1 shebang that matches the allowed form.

The result reports forbidden comments in `findings`.
Each finding contains the locations of matching occurrences. The
`measurement.findings` list records the individual comments in path and line
order. The check passes when every reader succeeds and all occurrences are
within the threshold of zero.
