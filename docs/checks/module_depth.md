# module_depth

Standard profile: optional; no threshold.

`module-depth` measures how much of each declared module's production code other modules use.
It uses the same Python, Emacs Lisp and shell readers as the shape check's `UNCALLED` rule and
the dependency edges that `module-graph` resolves. A definition counts toward the interface if a
production file in another declared module calls it or references it as a value, and that file
has a resolved dependency edge to the file that defines it. A use of the same name without
such an edge does not count, so a private helper that two modules each define for themselves
stays private while neither module's file depends on the other's. Test files contribute
neither definitions nor uses. A language without a dependency graph reader reports its
modules as not measured.

Limitations:

- A use matches a definition by its name plus a dependency edge to the defining file; the
  name itself is not resolved. If a file in module B depends on a file in module A and calls
  B's own `_run`, A's `_run` in that file still counts toward A's interface.
- Only callables count as definitions. Classes and constants are not measured yet.

The report gives the interface width, total callable definitions, physical lines and source
files for each module. Depth divides production lines by interface width. This measures how
much implementation a module keeps behind each definition other modules use. A module with
a measured interface of zero has a depth of `null`.

The check runs in the interface layer with advisory enforcement. It reports the widest
interfaces first. Limits will follow after the measurements have been reviewed.

```toml
[checks.module-depth]
adapter = "module_depth"
tier = 1
enforcement = "advisory"
```

See the [result schema](../SCHEMA.md#module-depth-measurement) for the JSON fields.
