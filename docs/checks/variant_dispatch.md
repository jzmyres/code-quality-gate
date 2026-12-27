# variant_dispatch

Standard profile: required; threshold 0; skips test files; skips files the inventory does not decide are code.
Rules: `variant_dispatch/VSD` (python, lisp, bash); `variant_dispatch/TRIAL` (python, lisp, bash); `variant_dispatch/vocabulary-literal` (python, lisp, bash); `variant_dispatch/variant-use` (python, lisp, bash); `variant_dispatch/shared-steps` (python, lisp, bash).
Each finding carries its catalog rule id in the `rule` field.

## Variant dispatch

    [checks.variant-dispatch]
    adapter = "variant_dispatch"

`variant-dispatch` refuses the same vocabulary of names written in two places: two functions
dispatching on it, a function and a table, or two tables, so every vocabulary lives in one declared
table read through one path. Its threshold is `0`, its metric version is `variant-dispatch/3`
and its evidence is `static`.

The inventory classifies each source's language, and that language's driver record selects its reader. An owner is a named function or a
module-level table. Shell dispatch at file scope has a single synthetic owner named `<module>`.
An owner's vocabulary is the union of the literal sets found by its reader.

* Python uses `ast` to read the literals one function compares with `==`, `!=`, `in` or `not in`
  against the same subject (a name, attribute chain or subscript, compared by `ast.dump`), when the other
  operand is not a constant; a literal tuple, list or set display used with `in` or `not in`
  against a non-constant; a `match` statement's literal case patterns; a dict display with at
  least two string-literal keys, other keys ignored, that is subscripted, or read with `.get`,
  by a non-constant.
* A Python enum member belongs to its own enum: members of two different enums are never the
  same name, whatever their string values. A plain string is a member of an enum only where the
  code puts them together by comparing them, looking the string up in the same table, or passing
  it for a parameter annotated with that enum. The reader follows Python import bindings and
  treats a member, its `.value` and its associated string value as one name. It reads identity
  comparisons with members, the default lowercase values of `auto()` in a `StrEnum`, declared
  constructor values, and enum-keyed dictionaries wrapped in `MappingProxyType`. A member with
  no statically known string value is identified by the declaring file, class and member name.
  An enum joins a table's vocabulary when a member keys the table or when a string in the table
  is put together with that enum by one of the uses above; a coincidental matching value does
  not make an enum a vocabulary.
* A Python table is a module-level assignment (or annotated assignment) to a name whose value is a
  dict display with all string keys or enum-member keys, or a tuple, list, set or
  `frozenset(...)` display of string or enum-member elements, with at least two literals; its set
  is its keys or elements, and a nested tuple, list or set element contributes its string
  literals. The module export list `__all__` is not a table of variants.
* Emacs Lisp uses the batch Emacs reader to read `cond` predicates and `if` and `when` tests.
  It groups equality comparisons on the same subject and reads literal `pcase` and `cl-case`
  patterns. Top-level `defconst`, `defvar` and `defcustom` forms can declare quoted literal
  lists and association lists. The gate's Emacs Lisp readers accept binding forms including
  `let`, `let*`, `with-environment-variables`, `pcase-let`, `cl-letf`, and `dlet`.
  A non-symbol binding name, such as an environment variable string, pattern, or generalized
  place, is data. The readers continue through the initializer and body.
* Shell uses the pinned shfmt Bash parser to read literal `case` patterns and `if` and `elif`
  chains testing one parameter with `[`, `test` or `[[`. It reads literal keys from top-level
  associative array declarations with `-A`. Shell `case` pattern sets are dispatch vocabularies.

A single `==` or `!=` used as the entire predicate of a Python `assert` is treated as a result
check. Its operands and assertion message are still scanned for dispatch expressions, such as a
dict selecting a callable by name. If an assertion is nested in `try` or `with`, the adapter keeps
direct assertion comparisons throughout that function. These constructs can consume an
`AssertionError` and affect which operation runs later. The rule covers `except*`, `finally` and
`async with`. It uses lexical function bodies and cannot resolve catches in callers or the runtime
behavior of handlers and context managers.

A literal must have at least two characters and contain a letter. Emacs Lisp keyword symbols such
as `:name` and the symbols `t` and `nil` are excluded from both declarations and uses.
A vocabulary set must contain at least two eligible literals. Two owners are linked when their
sets share at least two literals. Each connected group
of linked owners is one finding, `VSD`, whose subject is the sorted shared literals and whose message
is exactly:

    VSD variant-dispatch: "a", "b", ... are listed in N places: FILE:LINE NAME (function|table), ...
    Declare this vocabulary once, in one table, and read every per-variant difference through it.

The owners appear in file and line order. The JSON `measurement` carries `literals` and `owners`,
each owner with its `path`, `line`, qualified `name`, `kind` and own sorted `literals`.

The `vocabulary-literal` finding also catches a single member of a declared table written
outside the expression that declares it. In Python it covers comparison operands, literal match
and case patterns, and dict keys; naming a variant as an argument, a field, a parameter or
`.get` default, or a returned value is not dispatch and not a finding. That position rule is the
same for string literals and enum members. In Emacs Lisp it covers comparison operands, literal
match and case patterns, parameter and `defcustom` defaults, alist keys, and call arguments.
In Bash it covers comparison operands, case patterns, parameter expansion defaults, associative
array keys, and call arguments. Across files, the using module must reach the table's module
through dependencies resolved by `module_graph`. These are Python imports, Emacs Lisp `require`
forms, and Bash `source` or `.` commands. A literal passed directly to a function whose own body
reads the owning table by name is exempt where call arguments are read. A called name resolves
through the import bindings an edge reader supplies with its edges (Python's does); in a file
without bindings it resolves locally, then among the files it reaches. Test files, docstrings,
and occurrences inside a larger string or f-string are excluded.

The Emacs Lisp and Bash driver records declare `fixed_positions`; they exempt the following
literals in those readers. Comparisons and match patterns inside computed arguments still count,
as do arguments in ordinary calls.

| Position | Emacs Lisp | Bash |
| --- | --- | --- |
| Module or feature | Library in `declare-function`, feature in `require`, `featurep`, and `provide` | File in `source` or `.` |
| Message data | Arguments to `message`, `error`, `user-error`, `format`, and `warn`, and the data argument to `signal` | Arguments to `echo`, `printf`, and `logger` |
| Command program | Program in `executable-find`, `call-process`, `call-process-region`, `process-file`, `start-process`, `start-file-process`, and `make-process` | Bare command name and program after `command` or `exec` |
| Process options | Keyword values in `make-process`, `make-network-process`, and `start-process` | |
| Tabulated list | Column labels in `tabulated-list-format` and the label in `tabulated-list-sort-key` | |

The finding uses this format.

    vocabulary-literal variant-dispatch: FILE:LINE uses "a" outside its owning table TABLE_FILE:TABLE_LINE TABLE_NAME. Read this value through its owning table.

`measurement.code` is `vocabulary-literal`. The measurement includes `literal`, `owner` with
`path`, `line` and `name`, and `message`. Matching uses of a literal from the same table in one
file share a subject. The message locates the first use in the group and `locations` lists all affected lines.

Each language's driver record says with `sourced_tables` whether a file sees a declared table only
by sourcing it. Where it does not (Python and Emacs Lisp), a use is owned by the first declaration
of the literal in such a language, in path and line order. Where it does (Bash), a use prefers a
table of its own file, then the first reachable one in that order.

The adapter always evaluates the whole selected tree and reports every finding. Policy
`scope` and `base` keys are unknown keys and are refused.

The same adapter reports `TRIAL`, Python only: a function whose body contains one of three exact
statement shapes, with `f` and `g` different module-level functions of the same module called on
the same first argument: `return f(x) or g(x)`; three consecutive statements in one block,
`v = f(x)`, `if v is None:` or `if not v:` whose body is exactly `v = g(x)` and which has no
`else`, then `return v`; or a `try` whose body is exactly `return f(x)` and whose only
handler's body is exactly `return g(x)`, with no `else` or `finally`. Nothing else is a
finding: other fallback chains, guards, handlers and assignments are not read. It is reported only
when the callees have the same return annotation and their names differ only in tokens that are
literals of a declared table of the same module (a format-name table). Its message is exactly:

    TRIAL variant-dispatch: FILE:LINE FUNCTION tries F then G on ARG; select the reader from the table that names the formats, by the record's declared format, instead of trying each.

Two functions that compare a kind with `"alpha"` and `"beta"` are one finding whose remedy is one
table:

    def first(kind):
        if kind == "alpha":
            return 1
        if kind == "beta":
            return 2

    def second(kind):
        return {"alpha": 1, "beta": 2}[kind]

    VSD variant-dispatch: "alpha", "beta" are listed in 2 places: pkg/app.py:1 first (function), pkg/app.py:7 second (function)
    Declare this vocabulary once, in one table, and read every per-variant difference through it.


## Variant dispatch

The `variant_dispatch` adapter reports `variant-dispatch/3` with `static` evidence and a
threshold of zero. Its registered readers cover Python via `ast`, Emacs Lisp via batch Emacs,
and shell via the pinned shfmt Bash parser. `VSD` can group function and table owners across
any of these languages. Its `measurement.literals` lists the shared literals and
`measurement.owners` gives each owner's `path`, `line`, `name`, `kind` (`function` or `table`)
and sorted `literals`. `locations` contains each owner's span. `TRIAL` remains Python-only and
gives the `caller`, `first` and `second` reader, and `argument` in its measurement.
The Emacs Lisp reader treats non-symbol binding names as data and continues through the
initializers and body. The Python reader reads enum member references as their own enum's name
and leaves an enum that keys no table as ordinary member comparisons. Each member keeps its
enum identity even when two enums have the same string values. A plain string joins an enum only
where the code compares it with that enum, looks it up in one of its tables, or passes it for a
parameter of that enum.

A `vocabulary-literal` finding reports a declared member used outside its table in Python as a
comparison operand, match pattern, or dict key; arguments, fields, defaults and returned values
name a variant and are not findings, for strings and enum members alike. In Emacs Lisp it covers
comparison operands, match or case patterns, parameter and `defcustom` defaults, alist keys, and
call arguments. In Bash it covers comparison operands, case patterns, parameter expansion
defaults, associative array keys, and call arguments. A literal must contain at least two
characters and a letter to form or match a vocabulary. Emacs Lisp keyword symbols and the symbols
`t` and `nil` are excluded. Cross-file uses require a path from the using module to the table's
module through the import, `require`, or sourcing dependencies resolved by `module_graph`.
Direct call arguments are exempt when the called function's own body reads the owning table by
name. Test files, docstrings, and text inside a larger string or f-string are excluded. The
[fixed operand positions](#variant-dispatch) also exempt Emacs Lisp and Bash module and feature
names, message arguments, command programs, Emacs Lisp process keyword values, and Emacs Lisp
tabulated-list labels. The readers still inspect computed expressions in those positions for
independent vocabulary uses. Its measurement contains `code` (`vocabulary-literal`), `literal`
(string), `owner` (`path`, `line`, `name`), and `message` (string). Its locations are the use
lines. The message format is:

    vocabulary-literal variant-dispatch: FILE:LINE uses "a" outside its owning table TABLE_FILE:TABLE_LINE TABLE_NAME. Read this value through its owning table.

The subject binds the use path, finding code, literal, and table path and name.
Its value counts matching occurrences and its message names the first one.
Ownership of a shared spelling follows the using language's `sourced_tables`, as described above.

## Variant tables

A declared table whose entries name project functions or classes is a dispatch table when the
repository's own code looks an entry up and calls its result. Bindings handed to another component,
such as an editor key map, menu, hook list or callback registry, declare no variants. Tables, their
entries, and the project definitions come from the parsed source; no policy key declares them.

Each table entry is a variant. A table can group entries into slots, as a record per key does.
The `variant-use` rule blocks a production reference to a variant outside the table declaration, the
variant's own definition span, and, for a structured table, the code of the same slot row. The
finding names the table and the variant:

    variant-use variant-dispatch: FILE:LINE uses variant NAME outside its table TABLE_FILE:TABLE_LINE TABLE. Reach every variant through TABLE.

Its measurement carries the table and variant locations and names, the entry key, and `message`.

Repeated references to the same variant at one location contribute to one count.

The `shared-steps` rule compares the project functions and classes that two variants of one slot call.
The reader follows calls through helpers in each variant's file. It counts the first call into
another file and leaves the implementation of that external step to its owner. Each finding names the
slot, the variants and the shared steps and asks for the common steps to move to the caller:

    shared-steps variant-dispatch: slot SLOT variants KEY:A and KEY:B share steps STEP, ...; move them to the caller. Table: TABLE_FILE:TABLE_LINE.

Its measurement carries the table, the slot, the variants, each shared step's path, line, name and
kind, and `message`. Its value is the number of shared steps. The catalog marks this rule as
advisory until a bound is agreed across the measured repositories. The check retains its zero
threshold and reports these findings without blocking or recording an allowance.
