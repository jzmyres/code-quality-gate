# embedded_programs

Standard profile: required; threshold 0; skips test files; skips files the inventory does not decide are code.
Rules: `embedded_programs/embedded-program` (python, lisp, bash).
Each finding carries its catalog rule id in the `rule` field.

## Embedded programs

    [checks.embedded-programs]
    adapter = "embedded_programs"

The check rejects a production string literal, plain or formatted, whose text is a program that defines a
function or a class. A language driver supplies the string literals of its source files, and the language's
parser of the gate decides whether the text is a program and counts its function and class definitions. No
name list, marker or size threshold decides what is a program. Prose, regular expressions, templates, data
and one-line commands are not findings, and string literals in test and fixture files are not measured.
A finding names the file, line and definition count and tells the author to put the program in a source file
of its own and pass that file or its text to the process.

Python reads plain strings and formatted strings, rendering each formatted value as a literal expression.
Emacs Lisp reads string literals and parses their text as Emacs Lisp forms with circular read syntax disabled.
Bash reads single-quoted strings (including ANSI-C `$'...'` literals) and double-quoted strings (including
locale `$"..."` and interpolated literals, rendering each expanded part as `$1`) and parses their text with
the pinned shfmt parser. A language without a string-literal reader is reported as not measured in the ledger.

## Policy

The adapter supplies static evidence in the detail layer with metric version `embedded-programs/1` and a
zero-finding threshold. It has no policy keys, allowance, size threshold or baseline. The standard profile
requires it for every code language with a string-literal reader.
