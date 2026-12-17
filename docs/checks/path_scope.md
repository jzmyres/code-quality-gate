# path_scope

Standard profile: required; threshold 0; judges test files; judges files the inventory does not decide are code.
Rules: `path_scope/path-scope` (repository-wide).
Each finding carries its catalog rule id in the `rule` field.

## Path scope

    [checks.path-scope]
    adapter = "path_scope"

The check judges every kind, so it scans the code, documentation, and configuration files of the
selected classes; narrow it with `classes` to scan only some classes. The check reports absolute paths under the conventional Linux and macOS
home roots, absolute paths equal to or inside the checkout's real path, and relative paths
whose parent-directory segments resolve outside the checkout from the containing file's directory.
Standard system paths such as `/dev/null`, `/bin/sh`, `/usr/bin/env`, and `/tmp` are allowed, as
are URLs with a scheme.

In test-flagged classes (`test = true`), only absolute checkout paths fail. Fixtures may
use home-root paths and escaping relative paths.
With `--diff-base REV`, the check judges added lines. Without a diff base, it scans the whole
selected tree. The standard profile requires this check. A class outside the check's
`classes` narrowing, such as one for CI workflows that declare paths in their own container layout, is
exempt: the check prints `PATH: not measured (class 'NAME' is not selected)` for each of its files.

The diagnostic reads `path_scope/path-scope: FILE:LINE: 'PATH': expected a path relative to the checkout, or a location from $HOME, XDG or a named variable`.
See the [policy and finding fields](#path-scope-1).

## Path scope

Declare a check such as `[checks.path-scope]` with `adapter = "path_scope"`,
narrowed by its optional `classes` key.
The adapter supplies static evidence in the detail layer with metric version `path-scope/1`
and a zero-finding threshold. The standard profile requires it. Every
inventoried file outside the selected classes is printed as `not measured`.

The check scans regular text files in the selected inventory classes. Paths in a user
directory under Linux's `/home` or macOS's `/Users`, or in the Linux root user's home, fail.
An absolute path equal to or inside the checkout's real path also fails. A relative path
with a parent segment fails if it resolves outside the checkout from the directory of the
file that contains it. The standard system paths `/dev/null`, `/bin/sh`, `/usr/bin/env`,
and `/tmp`, and URLs of the form `scheme://…`, are allowed.

In test-flagged classes (`[classes.NAME].test = true`), only absolute checkout paths fail.
Home-root paths and escaping relative paths are allowed.
With `--diff-base REV`, the adapter judges only added lines, including all lines in new files.
With no diff base, it scans the whole selected tree.

Each finding groups one offending literal in one file. Its `subject` combines the
repository-relative path with a fingerprint of the literal. Its `value` counts
the distinct scanned lines containing the literal, and its `threshold` is `0`.
`location` gives the first matching line, and `locations` contains a point range
for every matching line. `measurement` contains the source `path`, the first
one-based `line`, and the offending `literal`.

The check writes the diagnostic for each matching line to stderr.

    path_scope/path-scope: FILE:LINE: 'PATH': expected a path relative to the checkout, or a location from $HOME, XDG or a named variable
