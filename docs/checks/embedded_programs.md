# embedded_programs

Standard profile: required; threshold 0; skips test files; skips files the inventory does not decide are code.
Rules: `embedded_programs/embedded-program` (python, lisp, bash).
Each finding carries its catalog rule id in the `rule` field and names the program language in its message and `language` field.

## Embedded programs

    [checks.embedded-programs]
    adapter = "embedded_programs"

The check rejects a production string literal, plain or formatted, whose text is a program that defines a
function or a class in any language the gate can parse. A language driver supplies two separate things:
the string literals its source files contain, and a separate program parser for text in that language.
The check asks every registered program parser about all extracted literals in one batch, then reports one
finding per literal, choosing the language whose parser sees the most function and class definitions. No
driver knows another language, and no name list, marker or size threshold decides what is a program.
Prose, regular expressions, templates, data and one-line commands are not findings, and string literals in
test and fixture files are not measured. A finding names the file, line, program language and definition
count and tells the author to put the program in a source file of its own and pass that file or its text
to the process.

Python reads plain strings and formatted strings, rendering each formatted value as a literal expression.
Emacs Lisp reads string literals and parses their text as Emacs Lisp forms with circular read syntax disabled.
The gate's own Emacs Lisp readers live in `.el` files under `quality_gate/elisp/` rather than in Python
strings; Python only launches them and their code is judged like any other Emacs Lisp source, including
coverage, complexity, lint and vocabulary checks.
Bash reads single-quoted strings (including ANSI-C `$'...'` literals), double-quoted strings (including
locale `$"..."` and interpolated literals, rendering each expanded part as `$1`), and here-document bodies
as string text (stripping leading tabs for `<<-`). A Bash function definition needs `(` or the `function`
keyword (possibly split by backslash-newline continuations), so only texts containing one are checked. Bash's own syntax check (`bash -n`, which runs nothing of
the text) decides whether each checked text is valid Bash, and a Bash that cannot run is an error of the
check. The pinned shfmt parser counts the function definitions in each text Bash accepts, and a text the
parser refuses counts as zero. There is no separate rule about a function's body. A language without a
string-literal reader is reported as not measured in the ledger.

The check's measured time on this repository is about 2.7 seconds after this change and was about 13.6
seconds before it, because the Bash reader now checks only the texts that can define a function, one text at
a time, instead of joining all literals into batches.

## Policy

The adapter supplies static evidence in the detail layer with metric version `embedded-programs/1` and a
zero-finding threshold. It has no policy keys, allowance, size threshold or baseline. The standard profile
requires it for every code language with a string-literal reader.
