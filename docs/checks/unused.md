# unused

Standard profile: required; threshold 0; skips test files; skips files the inventory does not decide are code.
Rules: `unused/definition` (python, lisp, bash); `unused/unreachable` (python).
Each finding carries its catalog rule id in the `rule` field.

## Unused definitions

    [checks.unused]
    adapter = "unused"

The `unused` adapter belongs to the elimination layer and checks the current tree. It reports a
production definition that no live production code reaches. A definition is reported when every
production use of it lies inside a definition that is itself reported, or when it has no production
use. Definitions that only call each other are therefore reported together, whether or not a test
reaches them. The check reaches this fixed point from the shared Python, Emacs Lisp and shell shape
readers and the check's selected files.

A definition is live when a production use lies outside reported code, including a top-level call,
value reference or string literal, a launch that names it, a declared interface, or a protocol method.
Protocol methods are Python data-model methods such as `__enter__`
and methods of classes whose base is defined outside the repository. A definition that a launch
names or a declared interface covers has a production consumer; [API shape](api_shape.md#consumers)
states the one consumer rule both checks use. These uses keep a definition alive from another
language as well as from its own.

Tests do not make a definition live. A test only explains a reported definition: its finding names a
test that reaches the definition, directly or through reported production callers, and otherwise says
that nothing uses it. Each finding locates the definition's declaration range and carries `rule`,
`file`, `name` and `test` in its measurement; `test` is null when no test reaches it. The fix is to
delete the definition and the tests that exist only for it.

The check uses the same source indexes as the shape rules for Python, Emacs Lisp and shell. Python
decorators of the form `@dispatcher.register` or `@dispatcher.register(T)` reference the decorated
function. Using a class or an instance as a value, such as an argument, keyword argument or container
element, references each method of its class. Direct calls and attribute receivers use the ordinary
call and attribute rules. A production string literal in Python, Emacs Lisp or shell references any
definition named in it, including a qualified name such as `plugin.entry`. A module name or
filename alone does not reference its contents. For a Python module loaded with
`importlib.import_module("plugin")`, a computed `getattr(module, key)` references every
definition in that module. A literal key such as `"entry"` follows the ordinary string rule.
In shell a
literal word that is an argument, an array element or an assigned value is the same use whether it
is quoted or not. String references can cross language boundaries. Calls inside `ert-deftest`
bodies are test uses, not production uses. Shell direct-test references come from test-flagged shell
files.

The standard profile requires this check: an unused definition fails the gate. The metric version is
`unused/1` and the measurement reports the number of `definitions` found.

## Unreachable statements

In each Python production block, `unused/unreachable` locates the first statement following
a `return`, `raise`, `break` or `continue` in that same block. It reports once per block.
A bare `yield` after a return can declare a generator that produces nothing. Delete the dead
statements, inline or move useful work back next to the caller, or merge it into the live branch.
The measurement records the number of affected blocks in `unreachable`.
