# module_graph

Standard profile: required; threshold 0; judges test files; skips files the inventory does not decide are code.
Rules: `module_graph/ancestor-internal` (python, lisp, bash); `module_graph/cycle` (python, lisp, bash); `module_graph/folder-cycle` (python, lisp, bash); `module_graph/program-dependency` (python, lisp, bash); `module_graph/subtree-internal` (python, lisp, bash); `module_graph/suite-import` (python, lisp, bash); `module_graph/single-module-package` (python).
Each finding carries its catalog rule id in the `rule` field.

## Module graph

The `module_graph` adapter measures every code and test-flagged file whose language supplies
module edges, using the inventory's language classification. Each language supplies its module
reader, test-definition fact, and interpreter launch contract through the language registry.
Python imports anywhere in a file count, including function bodies and `TYPE_CHECKING` blocks.
The extractor also resolves direct calls bound to `importlib.import_module`, including
aliases imported from `importlib` and aliases for the `importlib` module itself.
Relative names can use `__package__` or a literal package name. A computed module name
or unresolved loader binding produces a `dynamic import not measured` diagnostic
with its file and line.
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

A Python process launch produces a `launch` edge from the launching module to each repository
script it runs. The script path is resolved as a path load resolves its path, by the same rules
and from the same directory. The launches are the calls of an imported `subprocess` function,
`os.exec*`, `os.spawn*`, `os.posix_spawn*`, `os.system`, `os.popen`,
`asyncio.create_subprocess_exec` and `asyncio.create_subprocess_shell`, and of a measured function
whose own code passes its parameters to one of these calls or returns them in a command list. Such a
helper is read as the command its code spells, filled with the arguments of the call; a spread word
that the call computes counts as options. A call of a helper that only returns the command leaves a
row when the script is a path beside `__file__`; any other launch of a returned or computed command
is unresolved where the program starts. The script is the program itself when that is a path, the
first operand of a Python or shell interpreter, or each file that Emacs loads through `-l` or
`--script`. A command that runs a program found by name, `-c` code or a `-m` module has no script
and leaves no row. A computed command or a script path that does not resolve is one
unresolved `launch` row without possible targets. An Emacs Lisp call that starts a
process, such as `call-process`, `make-process` or `shell-command`, is always such a row.
A launch runs its target in another process, so it uses none of the target's names. An unresolved
launch is a located unresolved row; it does not widen preflight selection but marks the graph
incomplete and appears in its unresolved count.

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
loaded names are not used by the caller.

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

Malformed forms and file preparation errors cause Emacs to refuse a whole file. One located
refusal replaces its outgoing evidence and provider declarations. Data that shares structure
through reader labels such as `#1=` and `#1#` is read as data. A label that stands for a form
to evaluate, or for the function of a call, gives one located unresolved row.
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

The graph selects the code and test-flagged files its adapter judges. The standard profile applies
the check, so a policy names it only to list its programs.

```toml
[checks.module-graph]
adapter = "module_graph"
programs = ["tools/*.py"]
```

Run the configured check with

```sh
python3 -I qg.py check --only module-graph
```

The check allows zero findings.
The JSON result includes all sorted edge occurrences with kind
(`import`, `path-load`, `deferred-path-load`, `launch`, `require`, `deferred-require`, `source`,
`execute`, or `sourcer-call`)
and fan-in and fan-out counts of distinct neighboring files. A `sourcer-call` edge records
the definition in `target_line`. Legacy findings use one representative per source,
target, and line. Located unresolved rows do not fail the check.

When a Python import names a symbol bound solely by a same-name relative import
such as `from .origin import name as name`, the graph follows the re-export chain
to its defining file. The edge lists the intermediary files in `via`, starting with
the file named by the caller. Imports of modules and symbols with other bindings
retain their direct targets.

### Folder interfaces and cycles

The graph evaluates the folder rules from the same dependency extraction as its file rules.
Each folder finding carries its catalog rule id in its top-level `rule` field, and its
`measurement.rule` holds the local folder rule. The JSON `measurement.rules` lists all evaluated
rules, and `measurement.value` counts findings.

| Rule | Finding |
| --- | --- |
| `subtree-internal` | An edge enters a subtree through a file outside its interface. |
| `ancestor-internal` | An edge reaches into an ancestor folder through a file outside its interface. |
| `folder-cycle` | One finding per cyclic folder component, with the source lines, targets, and destination interfaces of its edges. |
| `single-module-package` | A Python package holds just one production module with code. |

A directory with `__init__.py` is a Python package. Count production modules throughout
its subtree, including the initializer itself and scripts in other supported languages.
Empty files, comment-only files and Python files containing just a docstring contribute zero. An initializer containing only a docstring, imports and an `__all__` assignment also counts as zero. The finding names the package, the sole module and every source
outside the package with a measured dependency on its subtree. Delete unused code first,
inline it or move it next to its consumer, or merge it into a plain module.

Each folder is a module. A folder exposes its Python `__init__.py`, any source file named after
the folder, such as `tools/tools.el` or `scripts/scripts.sh`, and the checkout directory's own
name. A module has no declared interface: the measured convention alone decides it.

An edge can reach files in its own folder. An edge that enters another subtree must target
an entry point at each boundary it crosses. For example, `a/x.py` can import `b/__init__.py`,
while importing `b/internal/z.py` directly bypasses `b`'s interface. An edge from a child
into an ancestor folder must likewise target that folder's interface. Test files may reach
internals. All edges, including edges from tests and edges through public interfaces, participate
in folder cycle detection at every depth.

### Measured module structure

There is no declared module contract in policy. File cycles, folder cycles, the folder
interfaces, the per-file depth bound and the program dependency rule are measured from the
dependency graph. A policy that still sets `[modules]` or `[capabilities]`, including module
`files`, `allowed_dependencies` or `entry_points`, is refused as an unknown key.

## Module graph policy

The `module_graph` adapter reads the supported Python, Emacs Lisp, and Bash files its adapter
judges: production and test-flagged files, never non-code files. Test suites are the [test-flagged files that define tests](#module-graph), and a `suites` key is refused. The optional `programs` array contains case-sensitive `fnmatch` patterns for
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

A policy using `adapter = "module_tree"` is refused with the check's ID in the error.

The same extraction supplies the file and folder rules. The check's `measurement.rules`
lists the evaluated rule IDs in sorted order, including rules that produced no findings.
`measurement.value` counts findings.

Every folder containing measured sources directly or transitively has an interface.
It exposes Python `__init__.py` and measured files whose name or stem matches the folder
basename. The checkout directory supplies the root folder name.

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

The graph uses the check's selected files and the inventory's language classification. File and
folder rules share the same extraction. Configured graph checks can reuse completed
evidence for matching language partitions and effective Python roots. Dispatching another
adapter invalidates extraction and diagnostic reuse. Later consumers reread sources from the
same inventory.

The supported dependency forms and their operands are described in the [module graph
guide](#module-graph). Each recognized occurrence produces an edge or
located unresolved evidence within the measured scope. Measured Python imports preserve
aliases. Python path loads and launch script operands use one path expression resolver. Bash
source words are proved against pinned shfmt output and the original bytes.
Positioned Emacs forms use static, measured-name lookup with lexical path normalization
for `load` and `load-file`. Runtime dispatch and expansion, runtime search paths and
working directories, arbitrary Lisp evaluation, unrecognized forms, and endpoints
outside the measured inventory are outside static resolution.

A valid Emacs preparation or reader refusal replaces a file's outgoing evidence and
providers with one located refusal. Incoming literal path edges may still resolve.
A computed Python dynamic import produces an unresolved reference at the call site.
Its possible targets reflect the portion of the name the resolver could establish. Other
imports in the file remain measurable. Reader refusals make the check an error; unresolved
Python dynamic imports are reported as located diagnostic rows. Inventory or policy failure can
prevent extraction.

A preflight measures the `module_graph` checks before every other configured check, whatever order
the policy lists them in, and selects the tests of each suite check from the first one's
measured `modules` and `edges`. Unresolved rows do not widen the selection; they mark the graph incomplete and report
their count. A failed extraction, a reader refusal, a diff with no changed path, a deleted or non-module changed path, or a
changed code file no test file reaches makes the suite run whole.
