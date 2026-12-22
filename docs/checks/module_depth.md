# module_depth

Standard profile: optional; threshold 18; skips test files; skips files the inventory does not decide are code.
Rules: `module_depth/bound` (python, lisp, bash); `module_depth/move` (python, lisp, bash).
Each finding carries its catalog rule id in the `rule` field.

`module-depth` bounds the distinct module-level names that other files use from each production file.
It uses the same Python, Emacs Lisp and shell readers as the shape check's `UNCALLED` rule and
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
  `quality_gate/suite_results.py` (21), `quality_gate/graph_evidence.py` (20),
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
`getattr` with a computed name, is not counted.
