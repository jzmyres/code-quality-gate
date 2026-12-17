# swallowed_errors

Standard profile: required; threshold 0; judges test files; skips files the inventory does not decide are code.
Rules: `swallowed_errors/swallowed-error` (python, lisp, bash).
Each finding carries its catalog rule id in the `rule` field.

## Swallowed errors

Add the `swallowed_errors` check to the classes whose source it should measure.
The check allows zero findings and reports the path, line, language, and construct.
It uses the inventory language and the same registry as source comments.

| Language | Finding |
| --- | --- |
| Python | A handler whose body is only `pass`, `continue`, or `...`; a broad handler (`Exception`, `BaseException`, a tuple containing one, or a bare `except`) that does not use, raise, or report the caught error (including fixed-message logging without `exc_info`); a logging handler that drops the error; or a genuine `contextlib.suppress` use |
| Shell | An OR list ending in the fallback command `true`, `:`, or `! false`, with any arguments, unless argument expansion reports the failed status through an observable side effect; a brace group or subshell is judged by its last statement and passes when its first statement prints `$?` observably; any other fallback that is not a literal simple command is unmeasurable and fails with its location |
| Emacs Lisp | `ignore-errors`, `ignore-error`, or a `condition-case` handler for any condition other than `:success` with an empty body or a body of `nil`, or a broad handler that does not use the caught condition |

A parse error or an unavailable driver produces an `error` outcome and names the file.
For a deliberate file exception, give the exact repository-relative path a
reasoned rule in a class that omits the check. Source comments and directives
have no effect on findings. See the [policy schema](#swallowed-errors-policy).

## Swallowed errors policy

The `swallowed_errors` adapter belongs to the `detail` layer and measures every
code and test-flagged file its adapter judges. It accepts the common check keys, uses metric version
`swallowed-errors/1`, and applies a fixed threshold of zero. The result reports violations in
`findings`. Each finding contains the locations of
matching occurrences, and `measurement.findings` lists the individual constructs.

```toml
[checks.swallowed_errors]
adapter = "swallowed_errors"
```

Python uses its AST, shell uses the shared shfmt JSON parser, and Emacs Lisp
uses the batch reader. The [source guide](#swallowed-errors)
lists the measured constructs. Files with no driver produce the diagnostic
`<language>: swallowed errors not measured` with the path. Parser errors also
name the path. For a whole-file exception, use a reasoned rule
whose pattern is the exact path, and assign it to a class that omits this
check. The adapter has no inline suppression syntax.
