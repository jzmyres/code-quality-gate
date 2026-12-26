# compat_shims

Standard profile: required; threshold 0; judges test files; skips files the inventory does not decide are code.
Rules: `compat_shims/compat-shim` (python, lisp, bash).
Each finding carries its catalog rule id in the `rule` field.

## Compatibility shims

The check measures every code and test-flagged file whose language has a reader.
It allows zero findings and reports the path, line, alias, and target.
It uses the inventory language and the shared language registry.

| Language | Finding |
| --- | --- |
| Python | A module-level `type NAME = OTHER` with a bare or dotted target naming a definition, a module-level name assigned from an expression that yields a name bound to a function, class or lambda in a measured file, or a renamed `from` import of such a definition with its new name in `__all__` |
| Emacs Lisp | `defalias`, `defvaralias`, `define-obsolete-function-alias`, `define-obsolete-variable-alias`, `make-obsolete`, or `make-obsolete-variable` targeting a symbol defined in a measured file |
| Shell | A function whose entire body is one command calling another measured function with only `"$@"` |

A name bound to a computed value is a value, and a second name for it passes.
Only a name, a lambda, or an expression that chooses among definitions can denote
a definition; every other expression is a value. A conditional or boolean choice
is judged by the names it can yield. A name imported from a file the inventory
does not list, or an attribute of one, is a value. For Python `type` statements, unions,
subscripted generics, and literals build types and pass. Resolved external
symbols pass. A target whose name binding cannot be read is listed in
`measurement.not_measured` and named there; when no finding exists the check is
`unsupported`, which does not satisfy it. Parse failures and missing drivers
produce an `error` outcome and name the file.
Inline comments have no effect.
See the [policy schema](#compatibility-shims-policy).

## Compatibility shims policy

The `compat_shims` adapter belongs to the `interface` layer and measures the code and
test-flagged files its adapter judges, never non-code files. It accepts the common check keys. Its metric version is
`compat-shims/1` and its fixed threshold is zero. The result reports aliases in `findings`.
Each finding contains the locations of matching occurrences,
and `measurement.findings` lists the individual aliases.

```toml
[checks.compat_shims]
adapter = "compat_shims"
```

The [source guide](#compatibility-shims) lists the constructs.
Python reads module-body bindings and static `__all__` entries, resolving
imports using [Python import roots](../SCHEMA.md#python-import-roots). A module-level
`type` statement yields a finding when it renames a bare or dotted target that
denotes a definition. Type expressions such as unions and subscripted generics
pass. Emacs Lisp matches function and variable names in their respective
namespaces, reads conditional choices by their names, and recognizes external
bindings visible in clean batch Emacs. The shell driver uses the shared shfmt
parser, treats a computed target as a value, and recognizes external Bash
builtins and executables the inventory does not list. A target whose name binding cannot be read yields a
`not measured` diagnostic naming it, with its path, line, alias and target.

The adapter has no inline suppression syntax.
