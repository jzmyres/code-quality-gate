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
outside the expression that declares it, when code selects from that table with a non-constant key
(directly, through a local alias, or by passing the table to a function that selects from that
parameter). Selection means Python read subscript, `.get`, `in`, or `not in`; Emacs Lisp lookup or
membership calls (`assq`, `assoc`, `assoc-string`, `assoc-default`, `assq-default`, `alist-get`,
`rassq`, `rassoc`, `cl-assoc`, `memq`, `member`, `memql`, `member-ignore-case`, `cl-member`,
`cl-find`, `cl-position`, `plist-get`, `plist-member`, `lax-plist-get`, `cl-getf`, `map-elt`,
`seq-contains-p`); or Bash array subscripting (`${table[$key]}` excluding constant subscripts, `@`,
and `*`) and `[[ -v table[$key] ]]`. Plain collections that are only declared, iterated, sliced,
written, formatted, unpacked, compared as a whole set, or indexed with a constant key own nothing.
In Python, default parameter values naming a table propagate like call arguments, and calls using
`*args` or `**kwargs` unpacking still bind keyword arguments and positional arguments before the
first `*` (positional arguments after `*` are unknown); compound constant expressions
(such as `"a" + "b"`) are treated as non-constant keys (only literal constants, signed numeric
literals, slices, enum members, and tuples or lists of them count as constant).
In Python it covers comparison operands, literal match
and case patterns, and dict keys; naming a variant as an argument, a field, a parameter or
`.get` default, or a returned value is not dispatch and not a finding. That position rule is the
same for string literals and enum members. In Emacs Lisp it covers comparison operands, literal
match and case patterns, parameter and `defcustom` defaults, alist keys, and call arguments.
In Bash it covers comparison operands, case patterns, parameter expansion defaults, associative
array keys, and call arguments. Across files, visibility follows the language's dependency model
rather than transitive reachability of every import:

* In a language with `symbol_imports = true` (Python), a table is visible only
  in its own file, in files that directly select from it (including through a module alias or
  re-export), and in files with a top-level (non-deferred) import of the table, an enum that keys
  it, its declaring module, or a top-level wildcard import that provides it (including
  through re-exports and import aliases). Selection and visibility share a lexical resolver for
  local names. An explicit package import and the package bound by a dotted import refer to the
  same module. Visibility can still follow the dotted child when a wildcard competes for the
  package name, and selection can follow a conflicting initializer re-export instead of the child.
  A class comprehension skips
  the class body to reach the enclosing module binding; an ambiguous binding (multiple assignments
  or imports of the same name in one scope, or a wildcard import that competes with another
  wildcard or explicit binding of the same name) owns nothing and exposes nothing. A wildcard
  import provides only the target module's static `__all__`, or its public names (not starting
  with `_`) when `__all__` is absent, following wildcard re-exports; a non-static `__all__` makes
  bindings in that scope ambiguous for both selection and visibility. Importing an unrelated symbol from the
  same module, importing a module that merely imports the table's module, importing dynamically, or
  importing inside a function or class body makes no table visible.
* In a language with `sourced_tables = false` and `symbol_imports = false` (Emacs Lisp), a table is
  visible only in its own file and in files with a direct top-level `require` of its file;
  `deferred-require` and transitive `require` chains make no table visible.
* In a language with `sourced_tables = true` (Bash), `source` and `.` execute the target in the
  caller's shell scope, so a table is visible in its own file and in files that reach it through
  `source` or `.` edges.

A literal passed directly to a function whose own body
reads the owning table by name is exempt where call arguments are read. A called name resolves
through the import bindings an edge reader supplies with its edges (Python's does); in a file
without bindings it resolves locally, then among the files it reaches. Test files, docstrings,
and occurrences inside a larger string or f-string are excluded.
A single owner (function or declared table) that duplicates two or more eligible literals of a
table without direct visibility is still caught by `VSD`. `VSD` matches owners, not files: two
separate functions in the same file that each compare only one different member are not caught, and
a single-literal duplicate in a file without direct visibility is left uncovered even when another
function in the same file triggers `VSD`.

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

Each language's driver record says with `sourced_tables` whether a file executes sourced files in
its own scope. In every language, a literal use considers only selected tables visible to that file
and prefers a table in the same file, then the first visible one in path and line order. Adding,
renaming, or reordering unrelated files never changes ownership.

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

A `vocabulary-literal` finding reports a member of a selected table used outside its table in
Python as a comparison operand, match pattern, or dict key; arguments, fields, defaults and returned
values name a variant and are not findings, for strings and enum members alike. In Emacs Lisp it
covers comparison operands, match or case patterns, parameter and `defcustom` defaults, alist keys,
and call arguments. In Bash it covers comparison operands, case patterns, parameter expansion
defaults, associative array keys, and call arguments. A literal must contain at least two
characters and a letter to form or match a vocabulary. Emacs Lisp keyword symbols and the symbols
`t` and `nil` are excluded. Cross-file visibility follows the language's direct import, top-level
`require`, or `source` rules described above, and ignores unrelated imports, deferred imports, and
transitive chains outside `sourced_tables` languages; `VSD` still catches a single owner
(function or declared table) that duplicates two or more eligible literals of another owner
regardless of imports, while separate functions matching one different literal each and
single-literal duplicates without direct visibility remain uncovered.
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

A declared table whose rows name project functions is a dispatch table when the repository's own code
looks an entry up and calls it. Bindings handed to another component, such as an editor key map, a
menu, a hook list or a callback registry, declare no variants. Tables, rows and definitions come from
the parsed source; no policy key declares them.

A row holds one function, or a record whose fields hold functions. The functions of one field across
the rows are the variants of one slot. Python records are mappings, sequences and constructor calls,
and Lisp records are property lists. A called field makes every slot of its table a slot of variants.

The `variant-use` rule blocks a production use of a variant outside the table, the variant itself, the
other variants of its row, and a file that holds variants of its rows only. The finding names the
table and the variant:

    variant-use variant-dispatch: FILE:LINE uses variant NAME outside its table TABLE_FILE:TABLE_LINE TABLE. Reach every variant through TABLE.

Its measurement carries the table, the variant and `message`. Its value counts the uses on one line.

The `shared-steps` rule blocks once per slot when every variant reaches at least two of the same
project functions outside the files containing those variants. It follows helpers within each
variant's file and stops at the first call into another file. Only standalone functions count.
Python classes and their methods do not count. The finding names the table, slot, variants and
common functions.

    shared-steps variant-dispatch: slot SLOT variants KEY:A and KEY:B share steps STEP, ...; move the sequence to the caller of the table. Table: TABLE_FILE:TABLE_LINE TABLE.

Its measurement carries the table, the slot, the variants, the location and name of each step, and
`message`. Its value is the number of shared steps.
