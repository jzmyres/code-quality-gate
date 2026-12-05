# swallowed_errors

## Swallowed errors

Add the `swallowed_errors` check to the classes whose source it should measure.
The check allows zero findings and reports the path, line, language, and construct.
It uses the inventory language and the same registry as source comments.

| Language | Finding |
| --- | --- |
| Python | A bare `except` or one that catches `Exception` or `BaseException` with a body containing only `pass`, `continue`, or `...` |
| Shell | An OR list ending in the fallback command `true` or `:` |
| Emacs Lisp | `ignore-errors`, `ignore-error`, or a `condition-case` handler for `error` or `t` with an empty body or a body of `nil` |

A parse error or an unavailable driver fails the check and names the file.
For a deliberate file exception, give the exact repository-relative path a
reasoned rule in a class that omits the check. Source comments and directives
have no effect on findings. An optional reasoned baseline can cover existing
occurrences up to their stored counts. See the [policy schema](#swallowed-errors-policy).

## Swallowed errors policy

The `swallowed_errors` adapter belongs to the `detail` layer and measures every
file in the classes that list its check. It accepts the common check keys and
an optional `baseline`. Its metric version is `swallowed-errors/1` and it
applies a fixed maximum threshold of zero.

```toml
[checks.swallowed_errors]
adapter = "swallowed_errors"
tier = 1
enforcement = "enforced"
```

Python uses its AST, shell uses the shared shfmt JSON parser, and Emacs Lisp
uses the batch reader. The [source guide](#swallowed-errors)
lists the measured constructs. Files with no driver fail with
`<language>: swallowed errors not measured` and the path. Parser errors also
fail and name the path. For a whole-file exception, use a reasoned rule
whose pattern is the exact path, and assign it to a class that omits this
check. The adapter has no inline suppression syntax.

Preflight checks swallowed errors in the affected files selected by policy.
