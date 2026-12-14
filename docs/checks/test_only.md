# Test-only definitions

Standard profile: optional, detector; threshold 0; skips test files; skips `code = false` files.

The `test_only` adapter belongs to the elimination layer. It reports definitions reached from
policy-selected tests whose production calls and value references come only from other reported
definitions. This includes chains and cycles reached from tests. Protocol methods are exempt.
Each finding gives the declaration line and a test file that reaches it.

The check uses the same source indexes and policy-selected test files as shape's UNCALLED rule
for Python, Emacs Lisp and shell.
Python decorators of the form `@dispatcher.register` or `@dispatcher.register(T)` reference the
decorated function. Using a class or an instance as a value, such as an argument, keyword
argument or container element, references each method of its class. Direct calls and attribute
receivers use the ordinary call and attribute rules.
A production string literal in Python, Emacs Lisp or shell references any definition named in it,
including definitions reached through a module's import name. String references can cross
language boundaries.
Python methods on classes with a base defined outside the repository are protocol methods,
alongside data-model methods such as `__enter__`. Overrides of repository base classes are
measured by their callers.

The gate enforces the check on its own repository: a test-only definition fails the gate. Consumers
choose their own enforcement.

```toml
[checks.test-only]
adapter = "test_only"
enforcement = "enforced"
```

The labelled Python sample's name search found six true positives among 24 candidates, for
25% precision. The focused `check --only test-only` run reported all six TRUE rows, zero of
the 18 FALSE rows, and zero findings outside the sample. Precision and recall were both 100%
(6 of 6).
