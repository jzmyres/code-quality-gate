# hygiene

Rules: `hygiene/ignored-file` (repository-wide); `hygiene/unreadable-file` (repository-wide); `hygiene/unsupported-file` (repository-wide); `hygiene/oversized-file` (repository-wide); `hygiene/forbidden-path` (repository-wide).
Each finding carries its catalog rule id in the `rule` field.

Every gate run includes this built-in check. Its settings are the `[hygiene]` table, described in the
[hygiene path policy](../SCHEMA.md#hygiene-path-policy), so it has no standard profile rule.

| Rule | Finding |
| --- | --- |
| `ignored-file` | A tracked file matches Git's ignore rules outside every declared publication tree. |
| `unreadable-file` | A path's size cannot be measured. |
| `unsupported-file` | A path is neither a regular file nor a symlink. |
| `oversized-file` | A file is larger than `[hygiene].max_bytes`. |
| `forbidden-path` | A path matches a `[hygiene].forbidden_paths` pattern. |

A finding has `subject`, the path, and `rule`, `message` and `blocking`. Each printed line starts with
`hygiene: hygiene/<rule>: `. An `ignored-file` finding stops the check before it measures the other
rules.
