# names

Standard profile: required; threshold 0; judges test files; skips files the inventory does not decide are code.
Rules: `names/banned` (python, lisp); `names/min_length` (python, lisp); `names/private_prefix` (python, lisp); `names/file_prefix` (python, lisp).
Each finding carries its catalog rule id in the `rule` field.

## Source names

The gate's Python Ruff configuration enables pep8-naming (`N`) with no
exemption list. A name imposed by a framework, such as a `unittest`
callback, is written in its imposed spelling only under a verified
`@override`; Ruff accepts the marked name and the type check verifies that
a base method with that name exists, so an unverified spelling is reported
by lint and a bogus override is reported by types. The one imposed name
typeshed does not declare, `unittest.TestSuite._handleClassSetUp`, is
defined in snake_case, installed under its runtime name, and verifies the
base callable exists when it is called. The standard profile
refuses a Ruff configuration that exempts a name or a naming rule from the
floor (`ignore-names`, `extend-ignore-names`, or an ignore of a floor rule),
naming the setting and entry.

The `names` adapter uses Python's AST and the Emacs Lisp batch reader to
measure source bindings. Put the exact, case-sensitive spellings in the shared
`[names].banned` list and set `[names].min_length`. The standard profile requires
`banned` to include `x`, `tmp`, `temp`, `data`, `obj`, `res`, `val`, `ret`, `foo`, `bar`, `baz`,
`l` and `s`, and `min_length` to be at least 2; a consumer may add banned names and raise the
length. A missing banned name or a shorter length is refused by the standard profile while the
policy loads, naming the missing name or limit.
Comprehension and loop index bindings and the discard name `_` are exempt.
Leading and trailing underscores do not count toward length or hide a banned name.

An Emacs Lisp global definition uses its file's stem and a dash, such as
`sample-update` in `sample.el`. Use two dashes for a private definition, such
as `sample--update`. A leading dash or underscore, a double dash, and a
`private` or `internal` component at either end of the name after the file
prefix are markers of private intent. For example, `sample-internal-update`
must use the `sample--` prefix.

The interface-layer check fails on any finding. Findings
give the path, line, name, and rule. See the [policy schema](#names-policy).

## Names policy

`names` is a static check in the `interface` layer. It uses metric version
`names/1`, a fixed maximum threshold of zero, and the common check keys.
All configured `names` checks share one
top-level policy table. Both keys are required when the adapter is configured.

```toml
[names]
banned = ["x", "tmp", "temp", "data", "obj", "res", "val", "ret", "foo", "bar", "baz", "l", "s"]
min_length = 2

[checks.names]
adapter = "names"
```

`banned` is a case-sensitive array of strings. `min_length` is an integer of at
least 2 under the standard profile. The profile requires the standard banned list
`x`, `tmp`, `temp`, `data`, `obj`, `res`, `val`, `ret`, `foo`, `bar`, `baz`, `l`, `s`; a consumer
may add names and raise the length, while narrowing either is refused at policy load and names the
missing name or limit. The adapter measures the source spellings of Python and Emacs Lisp
bindings. It exempts comprehension and loop targets at their binding sites
and the discard name `_`. It compares banned names both as spelled and
after trimming surrounding underscores, and counts length after trimming.
Python's separate lint check uses Ruff's `N` selection in the shipped
`ruff.toml` for pep8-naming.

The Emacs Lisp driver checks explicit global definitions for the file stem
followed by `-` and a name. Private globals require the stem followed by
`--`. After removing the file prefix, a leading dash or underscore, a double
dash, or a leading or trailing `private` or `internal` component signals
private intent. For example, `sample-internal-update` requires `sample--`.
The batch reader inspects the source without evaluating it.

The first violation fails the check. A reader error also fails and names the
file. Bash has no `names` reader: a policy whose selection contains shell files is refused when it
loads until the check's `classes` key leaves them out.
