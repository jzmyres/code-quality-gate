# inventory

Rules: `inventory/unsupported-file` (repository-wide); `inventory/unreadable-file` (repository-wide); `inventory/empty-pattern` (repository-wide); `inventory/empty-reason` (repository-wide); `inventory/unknown-class` (repository-wide); `inventory/unclassified-file` (repository-wide); `inventory/ambiguous-file` (repository-wide); `inventory/misclassified-code` (repository-wide); `inventory/misplaced-code` (repository-wide); `inventory/unused-module-directory` (repository-wide); `inventory/unused-rule` (repository-wide); `inventory/classification` (repository-wide); `inventory/unknown-check` (repository-wide).
Each finding carries its catalog rule id in the `rule` field.

Every gate run starts with this built-in check. It has no policy table of its own, so it has no
standard profile rule: it judges every tracked or stageable file against the policy's classes,
`[[rule]]` entries and `module_dirs`. See the [inventory command](../../README.md#inventory).

| Rule | Finding |
| --- | --- |
| `unsupported-file` | A path is neither a regular file nor a symlink. |
| `unreadable-file` | A path cannot be inspected, or its shebang cannot be read. |
| `empty-pattern` | A `[[rule]]` has an empty `pattern`. |
| `empty-reason` | A `[[rule]]` has an empty `reason`. |
| `unknown-class` | A `[[rule]]` names a class the policy does not declare. |
| `unclassified-file` | A file matches no `[[rule]]`. |
| `ambiguous-file` | A file matches more than one `[[rule]]`. |
| `misclassified-code` | A code file is placed in a class whose `code` is not true. |
| `misplaced-code` | A code file lies outside every declared `module_dirs` entry. |
| `unused-module-directory` | A `module_dirs` entry contains no tracked file. |
| `unused-rule` | A `[[rule]]` matches no file. |

A finding has `subject`, `rule`, `message` and `blocking`. The subject is the path, the
`rule[INDEX]` policy entry or the module directory. Each printed line starts with
`inventory: inventory/<rule>: `.

The inventory command also prints one `allowance <id> <kind> <key> <subject>` line for every
classification rule whose target class has `code = false` or `test = true`: its kind is
`classification`, its key is `rule`, and its subject is `<pattern>:<class>`. `inventory --listing`
prints only allowance lines, including one `unknown-check` entry with key `checks.<id>.adapter` and
subject `<id>:<adapter>` for every configured check whose adapter the gate does not know, and exits
0 for land-time comparison without deciding a gate result.
