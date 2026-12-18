# module_graph

Standard profile: required; threshold 0; judges test files; skips files the inventory does not decide are code.
Rules: `module_graph/ancestor-internal` (python, lisp, bash); `module_graph/cycle` (python, lisp, bash); `module_graph/folder-cycle` (python, lisp, bash); `module_graph/module-cycle` (python, lisp, bash); `module_graph/program-dependency` (python, lisp, bash); `module_graph/subtree-internal` (python, lisp, bash); `module_graph/suite-import` (python, lisp, bash); `module_graph/ambiguous-ownership` (python, lisp, bash); `module_graph/capability-owner` (python, lisp, bash); `module_graph/invalid-entry-point` (python, lisp, bash); `module_graph/module-extraction` (python, lisp, bash); `module_graph/module-interface` (python, lisp, bash); `module_graph/uncovered-file` (python, lisp, bash); `module_graph/unused-pattern` (python, lisp, bash).
Each finding carries its catalog rule id in the `rule` field.

## Module graph

The `module_graph` adapter measures Python, Emacs Lisp, and shell files in the inventory classes
that list it, using the inventory's language classification.
Python imports anywhere in a file count, including function bodies and `TYPE_CHECKING` blocks.
The extractor also resolves direct calls bound to `importlib.import_module`, including
aliases imported from `importlib` and aliases for the `importlib` module itself.
Relative names can use `__package__` or a literal package name. A computed module name
or unresolved loader binding produces a `dynamic import not measured` diagnostic
with its file and line and fails module contracts.
Files with a Python shebang are read as Python even when their names end in `.el`.

For a project with packages under `src/`, add `python_import_roots = ["src"]` at the top level of
`quality-gate.toml`. The default is `["."]` for packages at the repository root. A mixed layout can
list both directories. Module graph extraction and Python mutation test association share this setting. See the [policy schema](../SCHEMA.md#python-import-roots).

Python recognizes three forms for `path-load` edges.

- `import runpy` followed by `runpy.run_path(...)`, with a string literal path passed
  as the first positional argument or as `path_name=`.
- `import runpy` followed by `runpy.run_module(...)`, with a string literal module name passed
  as the first positional argument or as `mod_name=`. The name resolves as an import does, and
  a package resolves to its `__main__` module.
- `import importlib.util` followed by `importlib.util.spec_from_file_location(...)`,
  with a string literal path passed as the second positional argument or as `location=`.

The exact import must appear directly in the module body before the call's enclosing
top-level statement. The whole file must have a single binding for the loader's head
name. A star import or a repository module or package that provides the head name also
makes the loader unresolved. Arguments must match the loader's signature and use no
unpacking. Relative paths are resolved from the calling Python file's directory and
can identify a measured module in any language. A path argument written as
`Path(__file__).with_name("x.py")` or `Path(__file__).parent / "x.py"` is equivalent to the
literal path `"x.py"`. The literal must be a file name without a directory. `Path` can be any
spelling of `pathlib.Path` through a name that the whole file binds only by one import, and the
file must not rebind `__file__` or use a star import. A path passed through a variable is
unresolved.

Every other name or attribute reference ending in `run_path`, `run_module` or
`spec_from_file_location` produces one unresolved diagnostic in `outside_extractor`,
with the file, the line where the loader is spelled, and the reason. Each
`from ... import` of any of those names also produces one diagnostic at the import statement,
with or without an alias. References in variable, parameter, and return annotations,
type aliases, and type parameter bounds and defaults are always unresolved. When
code assigns or destructures a loader into an alias, the diagnostic points to the
original loader spelling. Later references using only the alias and dynamic namespace
writes are outside the static analysis. A `runpy.run_path` or `runpy.run_module` call with
`run_name="__main__"` on an unresolved location is still an unresolved path load, but its
loaded names are not used by the caller and it withholds no interface or depth measurement.

The graph parses files classified as shell by the inventory using the shared shfmt reader.
A literal path argument to `source` or `.` gives a `source` edge. A literal command name containing `/`
or a literal script argument to `bash` or `sh` gives an `execute` edge.
Interpreter options and their arguments are consumed before looking for a script. With `--`,
the next word is the script operand. Invocations that read commands from a string or from
standard input carry no script edge.
Relative paths resolve from the calling script's directory and can identify a measured
module in any language.

For `source` and `.`, the extractor reconciles the shfmt word parts with the original
bytes. It accepts static concatenations of literal and quoted parts, including quoted spaces.
A continuation in the command head is accepted when shell quoting removes it. Operand
continuations, unproved escapes and expansions are reported as unresolved. An operand that
decodes to a word beginning with `-` or `+` is treated as an option.

Direct execution and interpreter script arguments retain the single unquoted literal rule.
They accept the character class `[A-Za-z0-9._/+-]+`, with option handling for interpreter
arguments. Source and execution both accept the exact script-directory prefixes
`"$(dirname "$0")"` and `"${BASH_SOURCE%/*}"` when followed by a slash and an unquoted
suffix in the same character class. The pinned shfmt prints the JSON tree and formats the
original source. Those outputs must match byte for byte. Shell syntax, parser protocol, and
reproduction failures are check errors.

The batch Emacs reader uses load-time coding and line-ending detection and applies file-local
`read-symbol-shorthands`. It reads the file without evaluating its forms. Dependency calls
`require`, `load`, and `load-file` resolve at the top level and directly inside a top-level
`eval-when-compile`. In the bodies of `defun`, `defmacro`, `lambda`, and `with-eval-after-load`,
`require` calls produce `deferred-require` edges using the same lookup rules. This includes
nested evaluation positions the walker visits, such as `let` bindings, `cond` branches, and
active quasiquote unquotes. The feature operand of `with-eval-after-load` only controls when the
body runs. In these deferred positions, `provide` and loads outside the file-relative form
below are reported as unresolved. Locations use the position of the head symbol. The walker
reports recognized calls in other visited evaluation positions as unresolved and skips ordinary
quoted data, binding names, and opaque forms.

With an omitted or nil filename, `require` matches a quoted, interned feature against
the unique measured provider file. Providers are literal `provide` declarations at top
level or directly inside a top-level `progn`. They may include literal nil or a quoted list
of subfeatures. The optional `require` NOERROR argument leaves lookup unchanged.
An explicit filename uses nonempty slash components made of ASCII letters, digits, `.`,
`_`, `+`, and `-`, excluding `.` and `..` components. The extractor checks that exact
repository-relative filename and its `.el` variant against measured paths.

`load` looks up a literal path from the repository root and checks the exact name and
its `.el` variant. Literal NOSUFFIX disables appending, and literal MUST-SUFFIX requires
an `.el` candidate. `load-file` uses the exact name relative to the caller's directory.
Both normalize slash components lexically and refuse paths that escape the repository,
need runtime or platform-specific expansion, or contain control characters. These calls
produce `path-load` edges and can reach measured files in any of the supported languages.
Both also accept `(expand-file-name "filename" BASE)` when a top-level definition in
the same file or a directly required file derives `BASE` from the defining file's directory.
The schema documents the supported initializers. The same lookup inside a deferred body produces a
`deferred-path-load` edge.
Missing or ambiguous targets and unsupported arguments produce one located unresolved row
per occurrence.

Reader labels, malformed forms, and file preparation errors can cause Emacs to refuse a
whole file. One located refusal replaces its outgoing evidence and provider declarations.
Incoming literal path loads can still resolve to that file. Launch, protocol, extraction,
and Python syntax failures are hard errors.

The graph reports one finding per strongly connected component with at least two files
and one finding for each file that depends on itself. A finding shows the cycle witness and its edge locations. Deferred dependencies count in all graph
checks, including cycle detection. A shell library sourced with `source` or `.`, or a Lisp
library read by `require`, `load` or `load-file`, forms a cycle when it calls a function
defined only in the file that directly loads it. The graph uses static named calls and
definitions in the measured files. It shows the call and definition as `path:line` and
chooses a cycle that shows that pair. A function defined in the library or another measured
file does not create this edge. Python has no sourcer-call edge.

The graph also reports dependencies between distinct test suites. A suite is a test-flagged file
that defines tests: a Python `test_` function or a class method whose name starts with `test`, or an
Emacs Lisp `ert-deftest`. Test-flagged files that define none are support files, which suites can
share. Bash has no test definition, so a Bash file is never a suite.

The graph also reports each dependency from a non-program module to a policy-declared program.
Each finding names both modules and gives the source file and line of the edge.
The optional `programs` list uses repository-relative path matching.
Only matching modules are programs. Test files are exempt as sources for this rule.

For a repository with `python`, `test`, and `elisp` inventory classes, add this check. The graph
selects the code and test-flagged files its adapter judges.
The optional `classes` key narrows that selection to a subset of classes.

```toml
[checks.module-graph]
adapter = "module_graph"
classes = ["python", "test", "elisp"]  # optional: narrows the classes the graph selects from
programs = ["tools/*.py"]
```

Run the configured check with

```sh
python3 -I qg.py check --only module-graph
```

The check allows zero findings.
The JSON result includes all sorted edge occurrences with kind
(`import`, `path-load`, `deferred-path-load`, `require`, `deferred-require`, `source`,
`execute`, or `sourcer-call`)
and fan-in and fan-out counts of distinct neighboring files. A `sourcer-call` edge records
the definition in `target_line`. Legacy findings use one representative per source,
target, and line. Located unresolved rows do not fail the check.

When a Python import names a symbol bound solely by a same-name relative import
such as `from .origin import name as name`, the graph follows the re-export chain
to its defining file. The edge lists the intermediary files in `via`, starting with
the file named by the caller. Imports of modules and symbols with other bindings
retain their direct targets.

Subprocess dependency discovery is tracked in `GATE-MODULE-GRAPH-SUBPROCESS`.

### Folder interfaces and cycles

The graph evaluates the three folder rules from the same dependency extraction as its file rules.
Each folder finding carries its catalog rule id in its top-level `rule` field, and its
`measurement.rule` holds the local folder rule. The JSON `measurement.rules` lists all evaluated
rules, and `measurement.value` counts findings.

| Rule | Finding |
| --- | --- |
| `subtree-internal` | An edge enters a subtree through a file outside its interface. |
| `ancestor-internal` | An edge reaches into an ancestor folder through a file outside its interface. |
| `folder-cycle` | One finding per cyclic folder component, with the source lines, targets, and destination interfaces of its edges. |

Each folder is a module. A folder exposes its Python `__init__.py`
and any source file named after the folder, such as `tools/tools.el` or `scripts/scripts.sh`.
Declared `[modules.*].entry_points` replace the convention in their containing folders.
A module whose name is the repository-relative folder path can also declare entry points
deeper in that subtree or close its interface with an empty list. Each intervening folder
still controls entry across its boundary.

An edge can reach files in its own folder. An edge that enters another subtree must target
an entry point at each boundary it crosses. For example, `a/x.py` can import `b/__init__.py`,
while importing `b/internal/z.py` directly bypasses `b`'s interface. An edge from a child
into an ancestor folder must likewise target that folder's interface. Test files may reach
internals. All edges, including edges from tests and edges through public interfaces,
participate in folder cycle detection at every depth.

If the consumer still configures the removed `module_tree` adapter, delete
`[checks.module-tree]` at the next gate pin bump.

### Declared module structure

`module-cycle` reports one finding per strongly connected component of two or more
declared modules. It uses resolved file dependencies projected onto their owning modules.
The subject lists the component's sorted module names, and the locations identify one
witness file edge for each step of a cycle within the component.

The rule appears in `measurement.rules`. The repository map reports interface width for each declared
module with the number of owned code files and how many are declared entry points.

### Declared module contracts

When policy declares `[modules]`, the `module-graph` check also applies the
following rules to its inventory and dependency graph. It reports the catalog rule id on each finding's `rule` field
and includes the ownership map in `measurement.owners`. Ownership findings stop evaluation
of cross-module edges. Class selection must include every owned code file.
Test files may import any file of another module listed in their module's `allowed_dependencies`.
Production files must import through the destination module's declared entry points.

| Rule | Finding |
| --- | --- |
| `unused-pattern` | A declared file pattern matches no inventoried code. |
| `invalid-entry-point` | A module or capability entry point is absent, is non-code, or lacks the required unique owner. |
| `ambiguous-ownership` | More than one module claims a code file. |
| `uncovered-file` | An inventoried code file has no declared owner. |
| `module-interface` | A cross-module edge lacks a dependency allowance, or a production edge targets a private file. |
| `capability-owner` | A different module invokes a capability entry point. |
| `module-extraction` | The extractor cannot fully read dependency evidence. |

Module contract findings always fail the check. See the [module graph policy](#module-graph-policy).

## Module graph policy

The `module_graph` adapter reads the supported Python, Emacs Lisp, and Bash files its adapter
judges: production and test-flagged files, never non-code files. The optional `classes` key is a nonempty array of inventory class
names that narrows that selection; an empty array or an unknown class name is a configuration
error. Test suites are the [test-flagged files that define tests](#module-graph), and a `suites` key is refused. The optional `programs` array contains case-sensitive `fnmatch` patterns for
repository-relative paths and defaults to an empty array. The fixed maximum threshold is zero.

A Python `from P import N` edge points to `P.N` when that module is in scope and
otherwise points to `P` when it is in scope. Each measured alias uses the import
statement's start line. The graph measures only edges between measured files.
For a symbol import, when the target file binds the name solely through a same-name relative
import such as `from .origin import N as N`, the graph follows that binding through measured
files and uses the final target for the module interface check. The edge includes `via`, an
ordered list of repository-relative re-exporting paths. Module imports such as `from . import x`,
symbols with other bindings, and cyclic or unmeasured re-export chains retain the direct edge.

Emacs Lisp `load` and `load-file` resolve `(expand-file-name "filename" BASE)`
when `BASE` has a unique top-level `defconst`, `defvar`, or `defcustom` in
the same file or a measured file brought in by a top-level literal feature
`require` with a unique provider. Its initializer must be
`(file-name-directory load-file-name)`, the same form with
`(or load-file-name buffer-file-name)` or
`(or load-file-name byte-compile-current-file)` as its operand, or an
`expand-file-name` of a literal relative directory using one of those forms.
The graph uses the defining file's directory, normalizes the paths inside the
checkout, and applies the usual `load` suffix rules or exact `load-file` lookup.
Calls at top level produce `path-load` edges. Calls in positions recognized for
deferred `require` produce `deferred-path-load` edges. Graph consumers can follow
both kinds to find suites that reach a changed file. Computed operands, shadowed
or ambiguous bases, absolute bases, paths that escape the checkout, and missing
or ambiguous measured targets produce located unresolved rows.

The file graph adds a `sourcer-call` reverse edge when a shell or Emacs Lisp library
calls a statically named function whose only measured definition file is its direct loader.
Shell loaders use `source` or `.`, and Lisp loaders use `require`, deferred `require`,
`load`, or `load-file`. Python has no reverse call edge. The row's `line` is the call
line and `target_line` is the definition line. A cyclic component with such a pair
shows that pair as its cycle witness, with both coordinates in the finding's
`locations`. The reverse edge participates in the module graph's cycle and fan counts.

### Folder rules

At their next gate pin bump, consumers delete the `[checks.module-tree]` table. A policy using
`adapter = "module_tree"` is refused with the check's ID in the error.

The same extraction supplies the file and folder rules. The check's `measurement.rules`
lists the evaluated rule IDs in sorted order, including rules that produced no findings.
`measurement.value` counts findings.

Every folder containing measured sources directly or transitively has an interface.
It exposes Python `__init__.py` and measured files whose name or stem matches the folder
basename. The checkout directory supplies the root folder name. Exact paths from
`[modules.*].entry_points` replace the convention in their containing folders. A module
whose key is a repository-relative folder path can expose descendants of that folder or
declare an empty interface. Each folder crossed on the way to a descendant must expose
that target. `.` is the root's policy key.

Each finding has a value of 1. A bypass finding represents a distinct source, target,
dependency kind, and first bypassed folder. Its `location` describes the source path and
lines, target, and interface, with `no entry points` for a closed interface. Its
`measurement` records `rule`, `folder`, `source`, `target`, `interface` (sorted entry point
paths), and `occurrences` (resolved file edges).

| `rule` | Diagnostic |
| --- | --- |
| `subtree-internal` | `a/x.py:1 -> b/internal/z.py bypasses subtree b interface (b/__init__.py)` |
| `ancestor-internal` | `a/child/x.py:2 -> a/helper.py bypasses ancestor a interface (a/__init__.py)` |
| `folder-cycle` | `Folder cycle [a, b] via a/x.py:1 -> b/b.py (b interface: b/b.py), b/x.py:1 -> a/a.py (a interface: a/a.py)` |

Test paths and configured suite paths are exempt from the two bypass rules. Folder cycles
include every resolved edge, including edges from tests and between entry points. The
check uses the graph's directory rollups and reports each distinct cyclic folder
component once, at its first depth. Cycle `measurement` has `rule`, sorted `component`, an
`interfaces` map from folder to sorted entry point paths, and every cross-folder edge
occurrence within that component.

## Static dependency extraction

The graph uses the classes that select it and the inventory's language classification. File, folder
and contract rules share the same extraction. Configured graph checks can reuse completed
evidence for matching language partitions and effective Python roots. Dispatching another
adapter invalidates extraction and diagnostic reuse. Later consumers reread sources from the
same inventory.

The supported dependency forms and their operands are described in the [module graph
guide](#module-graph). Each recognized occurrence produces an edge or
located unresolved evidence within the measured scope. Measured Python imports preserve
aliases. Bash source words are proved against pinned shfmt output and the original bytes.
Positioned Emacs forms use static, measured-name lookup with lexical path normalization
for `load` and `load-file`. Runtime dispatch and expansion, runtime search paths and
working directories, arbitrary Lisp evaluation, unrecognized forms, and endpoints
outside the measured inventory are outside static resolution.

A valid Emacs preparation or reader refusal replaces a file's outgoing evidence and
providers with one located refusal. Incoming literal path edges may still resolve.
A computed Python dynamic import produces an unresolved reference at the call site.
Its possible targets reflect the portion of the name the resolver could establish. Other
imports in the file remain measurable. Reader refusals and unresolved Python dynamic imports
produce a contract finding when `[modules]` is declared. Inventory or policy failure can
prevent extraction.

A preflight selects the tests of each suite check from the first `module_graph` check's
measured `modules` and `edges` in the same run, so that check must come before the suite check in
policy order. A failed extraction, an unresolved import or a reader refusal makes the suite run whole.

## Module contracts and consumer cutover

With `[modules]` declared, `module-graph` assigns each inventoried code file exactly one module. It uses present tracked
and staged files and nonignored untracked files, excluding gitlinks and non-code files. Each
pattern must match code. Patterns within one module may overlap. A match in multiple modules is
an ownership error. The optional residual module owns exactly the code files that match no module
pattern. A file with no matching pattern or residual module is an ownership error. An empty
`[modules]` requires a code-free tree.

```toml
[modules.application]
files = ["app/*.py"]
entry_points = ["app/api.py"]
allowed_dependencies = []

[modules.remaining]
residual = true
entry_points = []
allowed_dependencies = ["application"]
```

Every module and capability `entry_points` path and every module `allowed_dependencies` target is
recorded as an excluded allowance row in the ledger with its policy key and stable id; `inventory`
lists the same ids.

Entry points must be present, uniquely owned code files of the declaring module. The residual
module uses the same entry point, dependency and capability rules as other modules.
Capability entry points are validated during the same ownership pass, including in a single-module
map. Each must be an inventoried code file uniquely owned by the capability's `owner`. The file
can be private to that module, and multiple capabilities can name the same file with that owner.

A cross-module direct edge requires the source module to list the destination in
`allowed_dependencies`. Test files may import any file of an allowed module. Production edges
must target a file in the destination's `entry_points`. The configured graph runs in policy order
and measures its full class selection, including on an empty diff. Ownership findings stop
interface and capability edge evaluation.
The ownership rules are `unused-pattern`, `invalid-entry-point`, `ambiguous-ownership` and
`uncovered-file`. Cross-module interface violations use `module-interface`. Required extraction
failures, including Emacs preparation and reader errors, use `module-extraction`. The findings
always reject. Ordinary unresolved dependency records do not fail the check.

Only the declared owner can invoke a capability entry point. The `capability-owner` rule matches
the exact resolved target on `path-load` edges from Python `runpy.run_path`,
`runpy.run_module` and `importlib.util.spec_from_file_location`, `require` edges from Emacs
Lisp, and `source` and `execute` edges from the shell. Python `import` edges follow the module interface rule. The rule
uses only resolved graph edges, so an unresolved operand produces no capability finding. Capability
violations are checked across the full graph, regardless of the diff, allowed
dependencies or module entry points. A call can violate both the interface and capability rules.

At their next gate pin bump, consumers delete `[checks.module-contracts]`.
