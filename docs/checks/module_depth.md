# module_depth

Standard profile: optional; threshold 32; skips test files; skips files the inventory does not decide are code.
Rules: `module_depth/split` (python, lisp, bash); `module_depth/bound` (python, lisp, bash); `module_depth/move` (python, lisp, bash).
Each finding carries its catalog rule id in the `rule` field.

`module-depth` measures how many distinct names callers use from each production file, and how much
of each declared module's production code other modules use.
It uses the same Python, Emacs Lisp and shell readers as the shape check's `UNCALLED` rule and
the dependency edges that `module-graph` resolves. A definition counts toward the interface if a
production file in another declared module calls it or references it as a value, and that file
has a resolved dependency edge to the file that defines it. A use of the same name without
such an edge does not count, so a private helper that two modules each define for themselves
stays private while neither module's file depends on the other's. Test files contribute
neither definitions nor uses. A language without a dependency graph reader reports its
modules as not measured.

For Python, a path load whose location is built from the loading file's own path and a literal
file name resolves to that sibling file. This covers `Path(__file__).with_name("x.py")` and
`Path(__file__).parent / "x.py"`, written as the path argument of either path loader. Attribute
uses in the loading file count as uses of the sibling file's definitions. The [module graph
guide](#module-graph) states which names can spell `Path`.

Limitations:

- A use matches a definition by its name plus a dependency edge to the defining file; the
  name itself is not resolved. If a file in module B depends on a file in module A and calls
  B's own `_run`, A's `_run` in that file still counts toward A's interface.

The report gives the interface width, total definitions, value definitions, physical lines, source
files and parts for each module. Each file contributes one definition per bound name, namespace
and scope. Python shares a namespace for functions and values. Emacs Lisp and Bash have separate
namespaces, so a function and a variable with the same name count separately. Rebinding a name,
including in separate branches, counts once for that scope. The `values` column counts bindings
established by a value definition at least once. A bare Python annotation, an Emacs Lisp
`defvar` without an initializer, and a Bash declaration without an assignment leave this count
unchanged.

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

Unresolved references are reported as gaps, one row per reference, naming the measurements
that gap alone could still change: its `withheld` list holds sorted `<module>.interface`,
`<module>.depth`, `<module>.parts` and `<module>.split` labels, and those measurements are
reported as not measured. A gap withholds another module's interface and depth only when a
production use in the gap's own file names a definition there that no resolved use has
reached; a gap in a test file withholds nothing. A gap withholds `parts` when it can join two
parts of its own module, and `split` only when it can join parts or reach an unused part
when some resolution would leave at least two used parts. A gap can change a split finding's
wording even when every resolution still gives a split. Each gap's diagnostic line names the
measurements it withholds.

A `runpy.run_path` or `runpy.run_module` call whose `run_name` is the literal `"__main__"` names
no definitions of the loaded file, provided the file binds `runpy` only by its direct import.
When its location cannot be resolved it stays a reported gap, still withholds its own module's
`parts` because the unknown edge can join parts, and withholds no `interface` or `depth`
measurement. This is a static proof boundary: running a file as `__main__` can still execute
repository code at run time; the interface measures static name uses only.

When the graph reader or the shape reader refuses a file, or loading it for the shape reader
raises a filesystem error, that file's evidence is unknown and the check is an error that
names the file. The module's files, lines,
definitions, interface, values, depth and parts are then all reported
as not measured, and it yields no split finding. The refused file is not read further; every other
module is still measured. A refused file contributes no dependency edge in either
direction, so it neither makes another module's file used, nor joins two parts, nor counts toward an
interface. The check prints `module <name> not measured: <file>: <reason>` for each
refused file, with the reader's reason and, for a graph refusal, the line after the file. When the
shape reader refuses a language's files together, each file is read alone to find the ones it
refuses.

The check runs in the interface layer and reports the widest interfaces first. A split
module fails the check.

```toml
[checks.module-depth]
adapter = "module_depth"
```

## File interface bound

Every production file is measured on its own, whether or not the repository declares modules. A
definition counts toward the file's interface when a production file in another file calls it or
references it as a value, and that other file has a resolved dependency edge to the defining file.
Test files contribute neither definitions nor uses. The count is the number of distinct names, not
bindings, namespaces or scopes. A file whose count exceeds the standard bound is one
`module_depth/bound` finding. The finding names the file, its count, the bound, and each name with
the files that use it, widest first. The bound is 32, the 90th percentile of the per-file counts
over the gate repository's 97 production files at base a8c2d962 rounded down. At that base the
distribution was p50 4, p75 17, p90 32.4 and max 152 (`quality_gate/policy.py`). The harness
checkout was not available in this workspace, so the harness, editor and scratch/measure-pipeline
finding counts could not be measured and those repositories must meet the bound at their pin bumps.
The value is the gate-owned standard; a consumer may lower `threshold` but may not raise it.

## Move rule

The move rule is judged per change against the same base used by the other diff checks (`--diff-base`
or the check's base). When a change removes a definition from a base file and adds the matching
definition to another file, uses of the moved definition still count toward the base file's unit for
that change. Matching definitions compare their language, binding scope, name and comparable
definition representation. A moved definition that is no longer used by another production file,
such as one moved into its only user's file, stops counting. A base file whose effective count
exceeds the bound is a `module_depth/move` finding.

Proof boundary: the move rule is judged per change. A split landed in one change followed by growth
in a later change is not caught by a diff-judged rule. Cross-file CPF still flags single-use helpers
that were moved, and GMDSPLIT still flags modules with separable groups.

## Measuring stage

Until GDEPTHFIX clears the gate's over-bound files, the check's explicit gate-owned
`measuring_stage` flag is true in the gate's policy. In that stage over-bound findings are reported
without failing the check, and the summary line names the measuring stage. The stage is not a
baseline and not a per-file allowance; GDEPTHFIX removes the flag.

See the [result schema](../SCHEMA.md#module-depth-measurement) for the JSON fields.
