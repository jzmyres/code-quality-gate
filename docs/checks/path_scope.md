# path_scope

## Path scope

    [checks.path-scope]
    adapter = "path_scope"
    tier = 1
    enforcement = "enforced"
    test_classes = ["test", "fixture"]

Add `path-scope` to `[classes.NAME].checks` for the code, documentation, and configuration
you want to scan. The check reports absolute paths under the conventional Linux and macOS
home roots, absolute paths equal to or inside the checkout's real path, and relative paths
whose parent-directory segments resolve outside the checkout from the containing file's directory.
Standard system paths such as `/dev/null`, `/bin/sh`, `/usr/bin/env`, and `/tmp` are allowed, as
are URLs with a scheme.

The optional `test_classes` list defaults to empty. In listed classes, only absolute checkout
paths fail. Fixtures may use home-root paths and escaping relative paths.
With `--diff-base REV`, the check judges added lines. Without a diff base, it scans the whole
selected tree. The standard profile leaves this check optional.

The diagnostic reads `FILE:LINE: 'PATH': expected a path relative to the checkout, or a location from $HOME, XDG or a named variable`.
See the [policy and finding fields](#path-scope-1).

## Path scope

Declare a check such as `[checks.path-scope]` with `adapter = "path_scope"`,
`tier = 1`, and `enforcement = "enforced"`. Assign its ID through `[classes.NAME].checks`.
The adapter supplies static evidence in the detail layer with metric version `path-scope/1`
and a zero-finding threshold. The standard profile makes it optional.

The check scans regular text files in the selected inventory classes. Paths in a user
directory under Linux's `/home` or macOS's `/Users`, or in the Linux root user's home, fail.
An absolute path equal to or inside the checkout's real path also fails. A relative path
with a parent segment fails if it resolves outside the checkout from the directory of the
file that contains it. The standard system paths `/dev/null`, `/bin/sh`, `/usr/bin/env`,
and `/tmp`, and URLs of the form `scheme://…`, are allowed.

`test_classes` is an optional array of declared class names and defaults to empty.
In those classes, only absolute checkout paths fail. Home-root paths and escaping relative
paths are allowed.
With `--diff-base REV`, the adapter judges only added lines, including all lines in new files.
With no diff base, it scans the whole selected tree.

Each finding includes `path` for the source file, the one-based `line`, the offending
`literal`, `locations`, and the `message`.

    FILE:LINE: 'PATH': expected a path relative to the checkout, or a location from $HOME, XDG or a named variable

The check runs whole in preflight because resolving a relative path can depend
on filesystem entries outside the file that names it.
