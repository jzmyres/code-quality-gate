# module_depth

Standard profile: optional; no threshold.

`module-depth` measures how much of each declared module's production code other modules use.
It uses the same Python, Emacs Lisp and shell readers and callable name matching as the shape
check's `UNCALLED` rule. A definition counts toward the interface if production code in another
declared module calls it or references it as a value. Test files contribute neither definitions
nor uses.

The report gives the interface width, total callable definitions, physical lines and source
files for each module. Depth divides production lines by interface width. This measures how
much implementation a module keeps behind each definition other modules use. A module with
a measured interface of zero has a depth of `null`.

The check runs in the interface layer with advisory enforcement. It reports the widest
interfaces first. A language without a reader is reported as
`<language>: module depth not measured`. Limits will follow after the measurements have
been reviewed.

```toml
[checks.module-depth]
adapter = "module_depth"
tier = 1
enforcement = "advisory"
```

See the [result schema](../SCHEMA.md#module-depth-measurement) for the JSON fields.
