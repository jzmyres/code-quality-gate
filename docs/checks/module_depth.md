# module_depth

Standard profile: optional; no threshold; skips test files; skips `code = false` files.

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

The report gives the interface width, total definitions, value definitions, physical lines, source
files and parts for each module. Python value definitions include classes and names bound by
assignment or annotated assignment in module scope. The report counts them in `definitions` and
applies the same cross-module use rule to count them in `interface`.
Emacs Lisp and Bash supply callable evidence only. If any production file lacks value-use evidence,
`values` is `null`, and `definitions` and `interface` count only functions across the whole
module. The check prints `module <name>: values not measured: <language> reads no value uses`
once per such module.

Depth divides production lines by interface width. This measures how
much implementation a module keeps behind each definition other modules use. A module with
a measured interface of zero has a depth of `null`.

A module's parts are the connected groups of its production files, joined by any resolved
dependency edge between two of its own files in either direction. The edges come from the same
extraction as the interface, so a language without a dependency graph reader reports its
module's parts as not measured. A part is used when a file of another module has a dependency
edge to one of its files. A module with two or more parts, at least two of them used, is
several modules under one name: its parts share no implementation. Such a module yields one
finding. The finding names the module, the number of parts and the sorted files of each used part,
showing at most five files per part followed by `and <n> more`. It lists the parts no other module
uses as `unused`. The fix is to declare each part as its own module, or to connect the parts
through a real dependency.

When the graph reader or the shape reader refuses a file, or loading it for the shape reader
raises a filesystem error, that file's evidence is unknown. The module's files, lines,
definitions, interface, values, depth and parts are then all reported
as not measured, and it yields no split finding. The refused file is not read further; every other
module is still measured. A file the graph reader refuses contributes no dependency edge in either
direction, so it neither makes another module's file used, nor joins two parts, nor counts toward an
interface. The check prints `module <name> not measured: <file>: <reason>` for each
refused file, with the reader's reason and, for a graph refusal, the line after the file. When the
shape reader refuses a language's files together, each file is read alone to find the ones it
refuses.

The check runs in the interface layer with advisory enforcement. It reports the widest
interfaces first. A split module makes the check's outcome `fail`, which the advisory
enforcement reports without failing the gate. Interface limits will follow after the
measurements have been reviewed.

```toml
[checks.module-depth]
adapter = "module_depth"
tier = 1
enforcement = "advisory"
```

See the [result schema](../SCHEMA.md#module-depth-measurement) for the JSON fields.
