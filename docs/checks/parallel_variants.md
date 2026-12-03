# parallel_variants

## Parallel variants

    [checks.parallel-variants]
    adapter = "parallel_variants"
    tier = 1
    enforcement = "enforced"
    min_family = 3
    reasons.min_family = "rule of three: a repeated shape becomes a family at its third occurrence"
    min_nodes = 20
    reasons.min_nodes = "not derived: chosen in GDS 12-01 without a measured distribution; derivation is queue row GTD"

`parallel_variants` belongs to the interface layer. Assign it to the production code
classes you want to measure. It reports one finding for each family of at least
`min_family` functions with the same shape and at least `min_nodes` body syntax nodes.
Both keys are required. Functions can share a family across files and modules of the
same language. Test files are excluded.

The reader omits each function's declaration name and uses one placeholder for
strings, numbers and docstrings. It keeps parameter names, identifiers, keywords,
and calls. Python uses `ast` and includes methods and async functions. Emacs Lisp
uses batch Emacs to read `defun` and `cl-defun`. Shell reports
`bash: parallel variants not measured`.

Each finding lists every member's `path:line` and the one-based literal positions
whose values differ. A family of three launchers can produce this message.

    build.py:1, check.py:1, ship.py:1. Differing literal positions: 2. Use one function that takes these values from a table.

The optional baseline accepts an existing family up to its recorded member count.
[Policy and finding format](#parallel-variants-1)

## Parallel variants

The `parallel_variants` adapter runs in the interface layer, uses the metric
version `parallel-variants/1` and has a threshold of zero. Classes select its
source corpus. It takes the following keys in addition to the common check keys.

| Key | Type | Meaning |
| --- | --- | --- |
| `min_family` | Required positive integer | Minimum number of production functions with an equal shape. |
| `min_nodes` | Required positive integer | Minimum syntax nodes in the function body. |
| `baseline` | Optional repository-relative path | Reasoned baseline whose bounds are family sizes. |

A missing minimum is a configuration error naming the missing key. The reader
keeps the definition kind, parameter syntax and body. It omits the declaration
name and replaces strings, numbers, and docstrings with a shared placeholder.
Python counts AST nodes in the body, including operators and expression contexts
where present. Emacs Lisp counts the body forms and their constituent lists,
vectors and atoms. Python functions and methods are read with `ast`. Emacs Lisp
`defun` and `cl-defun` forms are read in batch Emacs. Test paths and configured
native test suites are excluded. Selected shell paths appear in
`measurement.not_measured` with the reason `bash: parallel variants not measured`.

Each family is one finding whose subject is `LANGUAGE/SHA256`, using the digest
of the normalized shape. The value is the number of members. Changing literal
values or moving a member leaves its subject intact. The finding's
`measurement.members` lists the `path`, `line` and `name` in path and line
order, and `locations` contains each definition line. The finding's
`measurement.nodes` is the body size and `measurement.literal_positions` lists
the one-based positions of differing literals in syntax traversal order,
starting with parameter syntax. The report uses the following message format.

    FILE:LINE, FILE:LINE, .... Differing literal positions: POSITION, .... Use one function that takes these values from a table.

When every literal has the same value, the position list is empty and the
message gives `none`.
