# module_depth

Standard profile: optional; threshold 18; skips test files; skips files the inventory does not decide are code.
Rules: `module_depth/split` (python, lisp, bash); `module_depth/bound` (python, lisp, bash); `module_depth/move` (python, lisp, bash).
Each finding carries its catalog rule id in the `rule` field.

`module-depth` bounds the distinct module-level names that other files use from each production file,
and measures how much of each declared module's production code other modules use.
It uses the same Python, Emacs Lisp and shell readers as the shape check's `UNCALLED` rule and
the dependency edges that `module-graph` resolves. A module-level definition counts toward the
interface if a production file in another declared module calls it or references it as a value and
that use resolves to the defining file through an import of that file, either `from m import name`
or an attribute of an imported module alias, with a resolved dependency edge to the defining file.
Names resolve from the scope that uses them, so a parameter or local that shadows an import is not a
use of it. An explicit re-export, `from .m import name as name`, resolves to the file that defines
the name.
A binding inside a function or class body is never a name of its file; a class counts once by its
own name, and its methods and attributes reach other files only through it. A use that resolves
elsewhere, whether to a standard-library name, another file's definition or a local binding, does
not count. For Emacs Lisp and shell, where names are global, the existing feature and source
resolution decides which file defines the name. A private helper that two modules each define for
themselves stays private while neither module's file depends on the other's. Test files contribute
neither definitions nor uses. A language without a dependency graph reader reports its modules as
not measured.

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
when some resolution would leave at least two used parts. A gap in a file that no module owns
withholds nothing. A gap can change a split finding's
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

The check runs in the interface layer and reports the widest module interfaces first. A split
module fails the check, and so does a file over the bound.

```toml
[checks.module-depth]
adapter = "module_depth"
```

## The bound

A production file may define at most 18 distinct module-level names that other production files use.
The file is the unit, so a repository without declared modules is measured too. A use counts as it
does for a module's interface: the using file calls the name or references it as a value, it
resolves to the defining file through an import of that file or a sibling path load, and it has a
resolved dependency edge to the defining file. For Emacs Lisp and shell the existing feature and
source resolution selects the defining file. Two definitions with one name count once. A file over
the bound is one `module_depth/bound` finding, which names the file, its count, the bound, and each
name with the files that use it, the most used name first.

The bound is a gate-owned standard. A policy may lower it with `threshold` and may not raise it.
It is the 90th percentile of the per-file counts over the production files of the gate at
`93aabf7` and the harness at `b3058fe`, interpolated linearly and rounded down:

| Production files | Files | p50 | p75 | p90 | Max | Files over 18 |
|---|---|---|---|---|---|---|
| Gate and harness | 116 | 2 | 9.25 | 18.5 | 90 (`quality_gate/policy.py`) | 12 |
| Gate | 97 | 2 | 11 | 19 | 90 (`quality_gate/policy.py`) | 12 |
| Harness | 19 | 2 | 5.5 | 8.8 | 14 (`sah/records.py`) | 0 |

The new over-bound list that GDEPTHFIX takes as input is:

- Gate at `93aabf7`: `quality_gate/policy.py` (90), `quality_gate/gate_result.py` (82),
  `quality_gate/files.py` (72), `quality_gate/languages.py` (49), `quality_gate/runner.py` (40),
  `quality_gate/adapter_core.py` (29), `quality_gate/python_lang.py` (23),
  `quality_gate/test_results.py` (21), `quality_gate/graph_evidence.py` (20),
  `quality_gate/tools.py` (19), `quality_gate/map_derived.py` (19) and
  `quality_gate/elisp/qg-elisp-list.el` (19).
- Harness at `b3058fe`: no file is over the bound.
- Editor at `6e353c2`: no file is over the bound (26 files, max 16 in `emacs/lisp/my-tabs.el`).
- `scratch/measure-pipeline` at `3f97a8d`: `sah/objects.py` (19) of 33 files.

The 12-18 17:3x measurement at gate main `484e8a9` with the name-matching count is superseded. It
gave the bound 31 and reported seven files over it: `quality_gate/languages.py` (130),
`quality_gate/gate_result.py` (124), `quality_gate/files.py` (103),
`quality_gate/adapter_core.py` (82), `quality_gate/graph_evidence.py` (44),
`quality_gate/module_graph.py` (33) and `quality_gate/checks.py` (32). That count matched bare
names across scopes, so names such as `partial`, `__init__`, `path`, `error` and `root` counted
against files that did not define them at module level.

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
`getattr` with a computed name, is not counted. The shape check's `CPF` rule still flags a moved
helper with a single use, and `module_depth/split` still flags a module whose files fall into
separate groups.

## The measuring stage

The gate's own tree has files over the bound, so its policy sets `measuring_stage = true`. The
check then reports every file over the bound without failing, and its summary line names the stage.
The flag covers the whole check and is neither a baseline nor a per-file allowance. Only the tree
that holds the check's own source may set it; any other policy that sets it is refused. The job
GDEPTHFIX clears the files and removes the flag.

See the [result schema](../SCHEMA.md#module-depth-measurement) for the JSON fields.
