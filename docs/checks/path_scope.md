# path_scope

Standard profile: required; threshold 0; skips test files; judges files the inventory does not decide are code.
Rules: `path_scope/path-scope` (repository-wide).
Each finding carries its catalog rule id in the `rule` field.

## Path scope

    [checks.path-scope]
    adapter = "path_scope"

The check judges code, documentation, CI and configuration files. It does not read files of the convention test classes,
so fixtures may use home-root paths and escaping relative paths. The check reports absolute paths
under the conventional Linux and macOS home roots, and relative paths whose parent-directory segments
climb out of the checkout from the containing file's directory. Other absolute paths, such as
`/dev/null`, `/bin/sh`, `/usr/bin/env`, and `/tmp`, are allowed, as are URLs with a scheme. The same
tree gives the same findings wherever the checkout sits.
The check judges the whole selected tree, with or without a diff base.

The diagnostic reads `path_scope/path-scope: FILE:LINE: 'PATH': expected a path relative to the checkout, or a location from $HOME, XDG or a named variable`.
See the [policy and finding fields](#path-scope-1).

## Path scope

The adapter supplies static evidence in the detail layer with metric version `path-scope/1`
and a zero-finding threshold. The standard profile requires it.

The check scans regular text files outside the convention test
classes, and prints each test file as `not measured`. Paths in a user
directory under Linux's `/home` or macOS's `/Users`, or in the Linux root user's home, fail.
Other absolute paths, such as `/dev/null`, `/bin/sh`, `/usr/bin/env`, and `/tmp`, and URLs of the
form `scheme://…`, are allowed. A relative path with a parent segment fails if it climbs out of
the checkout from the directory of the file that contains it, even when it then names its way
back in. The walk follows symlinks in the tree. An absolute link target leaves the checkout.
Revisiting a resolved link uses its destination again. A cycle in a link target stops the check
with an error naming the link.
The adapter judges the whole selected tree, with or without `--diff-base`.

Each finding groups one offending literal in one file. Its `subject` combines the
repository-relative path with a fingerprint of the literal. Its `value` counts
the distinct scanned lines containing the literal, and its `threshold` is `0`.
`location` gives the first matching line, and `locations` contains a point range
for every matching line. `measurement` contains the source `path`, the first
one-based `line`, and the offending `literal`.

The check writes the diagnostic for each matching line to stderr.

    path_scope/path-scope: FILE:LINE: 'PATH': expected a path relative to the checkout, or a location from $HOME, XDG or a named variable
