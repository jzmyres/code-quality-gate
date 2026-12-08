# compat_shims

Standard profile: required, detector; threshold 0; judges test files; skips `code = false` files.

## Compatibility shims

Add the `compat_shims` check to the classes whose source it should measure.
The check allows zero findings and reports the path, line, alias, and target.
It uses the inventory language and the shared language registry.

| Language | Finding |
| --- | --- |
| Python | A module-level `type NAME = OTHER` with a bare or dotted target, a module-level name assigned from a name bound to a function or class in a measured file, or a renamed `from` import of such a definition with its new name in `__all__` |
| Emacs Lisp | `defalias`, `defvaralias`, `define-obsolete-function-alias`, `define-obsolete-variable-alias`, `make-obsolete`, or `make-obsolete-variable` targeting a symbol defined in a measured file |
| Shell | A function whose entire body is one command calling another measured function with only `"$@"` |

For Python `type` statements, unions, subscripted generics, and literals build
types and pass. For constructs that resolve a target, resolved external symbols
pass and unresolved targets produce an `error` outcome with a `not measured`
diagnostic. Parse failures and missing drivers also produce an `error` outcome
and name the file.
For an intentional public name, give its exact repository-relative path a
reasoned rule in a class that omits the check. Inline comments have no effect.
A reasoned baseline can cover existing occurrences up to their stored counts.
See the [policy schema](#compatibility-shims-policy).

## Compatibility shims policy

The `compat_shims` adapter belongs to the `interface` layer and measures files
in the classes that list the check. It accepts the common check keys and an
optional `baseline`. Its metric version is `compat-shims/1` and its fixed
maximum threshold is zero. The result reports aliases in `findings` with or
without a baseline. Each finding contains the locations of matching occurrences,
and `measurement.findings` lists the individual aliases.

```toml
[checks.compat_shims]
adapter = "compat_shims"
tier = 1
enforcement = "enforced"
```

The [source guide](#compatibility-shims) lists the constructs.
Python reads module-body bindings and static `__all__` entries, resolving
imports using [Python import roots](../SCHEMA.md#python-import-roots). A module-level
`type` statement yields a finding when it renames a bare or dotted target.
Type expressions such as unions and subscripted generics pass. Emacs Lisp matches
function and variable names in their respective namespaces and recognizes
external bindings visible in clean batch Emacs. The shell driver uses the
shared shfmt parser and recognizes external Bash builtins and executables.
An unresolved target yields a `not measured` diagnostic with its path, line,
alias and target.

For an intentional public name, use a reasoned rule with an exact
repository-relative path and a class that omits the check. The adapter has
no inline suppression syntax.
