# module_depth

Standard profile: optional; threshold 18; skips test files; skips files the inventory does not decide are code.
Rules: `module_depth/bound` (python, lisp, bash); `module_depth/move` (python, lisp, bash).
Each finding carries its catalog rule id in the `rule` field.

`module-depth` bounds the distinct module-level names that other files use from each production file.
It uses the same Python, Emacs Lisp and shell readers as the shape and unused checks and
the dependency edges that `module-graph` resolves. A module-level definition counts toward the
file's interface if a production file in another file calls it or references it as a value and
that use resolves to the defining file through an import of that file, either `from m import name`
or an attribute of an imported module alias, with a resolved dependency edge to the defining file.
Names resolve from the scope that uses them, so a parameter or local that shadows an import is not a
use of it. An explicit re-export, `from .m import name as name`, resolves to the file that defines
the name. A binding inside a function or class body is never a name of its file; a class counts
once by its own name, and its methods and attributes reach other files only through it. A use that
resolves elsewhere, whether to a standard-library name, another file's definition or a local
binding, does not count. For Emacs Lisp and shell, where names are global, the existing feature and
source resolution decides which file defines the name. Test files contribute neither definitions
nor uses. A language without a dependency graph reader leaves its files unmeasured.

For Python, a path load whose location is built from the loading file's own path and a literal
file name resolves to that sibling file. This covers `Path(__file__).with_name("x.py")` and
`Path(__file__).parent / "x.py"`, written as the path argument of either path loader. An attribute
of the loaded module, or of a name assigned from it, counts as a use of the sibling file's
definition; other names in the loading file do not. A module that `importlib.import_module` loads by
a literal name counts the same way. The [module graph guide](#module-graph) states which names can
spell `Path`.

Limitations:

- Dynamic access, such as `getattr` with a computed name, is not counted.
- A loaded module is followed through assignments to a name. Its uses are not counted when it passes
  through a function's return value or a container, and neither is a subscript of the namespace that
  `runpy.run_path` returns.

The check runs in the interface layer. A file over the bound fails the check.

```toml
[checks.module-depth]
adapter = "module_depth"
```

## The bound

A production file may define at most 18 distinct module-level names that other production files use.
A use counts as it does for the file's interface: the using file calls the name or references it as
a value, it resolves to the defining file through an import of that file or a sibling path load, and
it has a resolved dependency edge to the defining file. For Emacs Lisp and shell the existing feature
and source resolution selects the defining file. Two definitions with one name count once. A file
over the bound is one `module_depth/bound` finding, which names the file, its count, the bound, and
each name with the files that use it, the most used name first.

The bound is fixed by the standard and is not a policy key; setting `threshold` is refused as an unknown key.

## The move rule

Moving names out of a file does not lower its count in the change that moves them. A module-level
definition moved when a changed or deleted file of the base tree no longer holds it and another
file gained it. Definitions match by language, namespace, scope and name, so editing a body during
the move changes nothing. The other files whose uses resolve to a moved name still count toward the
file it came from; a moved binding inside a function or class body does not count. A name moved into
its only user's file is no longer used by another file and stops counting. A file over the bound
only with its moved names is a `module_depth/move` finding. The base is the commit that
`--diff-base` names; a run without one judges no moves.

Proof boundary: the rule judges one change. It does not catch a split landed in one change and
followed by growth in a later one, nor a definition renamed while it moves. Dynamic access, such as
`getattr` with a computed name, is not counted.
