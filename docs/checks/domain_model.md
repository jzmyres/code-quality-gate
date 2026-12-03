# domain_model

## Missing domain types

Add the advisory `domain_model` check to the classes whose source it should measure.

| Kind | Finding |
| --- | --- |
| `data_clump` | At least three Python or Emacs Lisp functions declare the same complete set of at least three parameter names, regardless of order. One finding lists every matching function and its location. |
| `primitive_heavy_signature` | A Python function declares at least four parameters, each annotated as `str`, `int`, `float`, or `bool`, or left unannotated. |

Emacs Lisp contributes parameter names to the data-clump measurement.
Bash files are listed as `bash: domain model not measured`. The check reports
counts for both kinds and contributes each finding to advisory debt in the
`shape` layer. See the [policy schema](#domain-model-policy).

## Domain model policy

The `domain_model` adapter belongs to the `shape` layer. It measures files
in classes that list the check and reports metric version `domain-model/1`.
The advisory check collects findings for the first measurement without a
configured threshold or baseline.

```toml
[checks.domain_model]
adapter = "domain_model"
tier = 1
enforcement = "advisory"
```

The check reports `data_clump` and `primitive_heavy_signature` rows in
`findings`. Each row has a `subject`, `kind`, `message`, `parameters`,
`functions` (objects with `path`, `line`, and `name`), and `locations`.
A clump lists the sorted names and all functions with that complete parameter
set across the selected files. A primitive-heavy row lists the Python
function and its parameter names in signature order. Python names include
enclosing classes and functions. Python recognizes primitive annotations as
bare names, `builtins`-qualified names, or quoted versions of those spellings.

`measurement.counts` gives the number of findings for each kind, including
zero. `measurement.not_measured` lists the path and reason for each selected
file whose language has no driver. Emacs Lisp measures parameter names using
the positioned batch reader. Reader errors identify the affected files.
For the finding rules, see the [source guide](#missing-domain-types).
