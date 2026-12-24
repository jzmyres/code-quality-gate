# secrets

Standard profile: required; no threshold; judges test files; judges files the inventory does not decide are code.
Rules: `secrets/secret` (repository-wide).
Each finding carries its catalog rule id in the `rule` field.

## Secrets

Every consumer policy requires a `secrets` check. A minimal declaration is

```toml
[checks.secrets]
adapter = "secrets"
```

When included in a gate run, the check copies the working-tree contents of
tracked and stageable files into a private snapshot directory and invokes
pinned Betterleaks 1.10.1 once on that directory. When the snapshot has a root
`.betterleaksignore` or `.gitleaksignore`, the check temporarily removes it during
the directory scan, then restores it and scans it as an explicit file target.
This keeps candidate ignore rules from suppressing findings and covers the
ignore files' contents. The scanner runs offline with credential validation
disabled. A missing or modified installation makes the check unsupported.

The check prints each unresolved finding to stderr with its repository-relative
path, line, column and rule, never its value. Gate checks print paths, so a
credential in a filename is visible. Each one is also a blocking finding in result JSON: `subject` is
the printed path, `rule` is `secrets/secret`, `code` is the scanner's own rule ID, and `line` and
`column` give the start position. The finding never holds the value.

The scanner's JSON report shows a filename's undecodable UTF-8 bytes as U+FFFD.
The check relies on one rule: a run of U+FFFD in the report stands for one or
more undecodable bytes, however many U+FFFD characters the report spends on it.
A selected file matches a reported name when each run of U+FFFD in the name
stands for a run of undecodable bytes in the file's name and every other
character is equal. The check prints the one file it matches, with each
undecodable byte as a `\udcNN` escape. When several selected files match, the
finding prints every candidate, sorted, after `path candidates:`.

## Tracked digests and guidance

The check reports every match the pinned scanner finds in the candidate snapshot,
including hexadecimal digests written in tracked content. The gate does not
recompute a checksum or declare a tracked digest public to suppress a finding;
a matching value remains a blocking `secrets/secret` finding, and the check's
`measurement` is `{}`.

A repository does not track checksums, because the scanner cannot tell a checksum
from a credential. Keeping checksums out of tracked content avoids both a false
alarm on a harmless checksum and an exemption that could hide a real credential.
The adapter's guidance states this rule: remove a reported credential and revoke
or rotate it if exposed, supply required credentials through a secret store or
runtime interface, and delete a reported digest from tracked content. Do not
encode, split or rename a credential, exempt a value or file from the scanner,
or track checksums or declare a digest public to excuse a finding.

The removed digest-proof policy keys (`sha256_provenance`, `digest_fields` and
the retired public prover keys) are refused as ordinary unknown keys. The
scanner's report still supplies `RuleID`, `File`, `StartLine`, `EndLine`,
`StartColumn` and `EndColumn`; the check validates those fields and rejects a
malformed or inconsistent report.
