# secrets

Standard profile: required; no threshold.

## Secrets

Every consumer policy requires an enforced `secrets` check. A minimal declaration is

```toml
[checks.secrets]
adapter = "secrets"
tier = 1
enforcement = "enforced"
```

When included in a gate run, the check copies the working-tree contents of
tracked and stageable files into a private snapshot directory and invokes
pinned Betterleaks 1.10.1 once on that directory. When the snapshot has a root
`.betterleaksignore` or `.gitleaksignore`, the check temporarily removes it during
the directory scan, then restores it and scans it as an explicit file target.
This keeps candidate ignore rules from suppressing findings and covers the
ignore files' contents. The scanner runs offline with credential validation
disabled. A missing or modified installation makes the check unsupported.

Betterleaks prints redacted findings to stderr with the repository-relative
path, line, and rule. Gate checks print paths, so a credential in a filename
is visible.

In a trusted policy, use `sha256_provenance` when the public value is the
SHA-256 digest of a whole payload. The gate recomputes the digest from the
payload bytes and verifies that the entire reported value matches. Use
`digest_fields` when a named writer owns a field that holds a public digest.
The gate verifies the field location and the whole digest's format.
Only `digest_fields` declarations from the trusted directory take effect.
Whole-value `sha256_provenance` declarations also take effect from an
authorized replacement policy.

```toml
[[checks.secrets.digest_fields]]
paths = ["reports/*.json"]
pointer = ["content_sha256"]
algorithm = "sha256"
writer = "report publisher"
reason = "The report publisher hashes the public input bytes."
```

See the [SHA-256 provenance policy](#sha-256-provenance-policy)
for supported formats and proof requirements.

To recover a removed project-specific prover from the archive tag, for example
the published vocabulary prover, run
`git show archive/public-provers-2026-11-29:quality_gate/public_vocab.py`.

## SHA-256 provenance policy

A publisher can declare public content identities by record and field in a
trusted policy. The declaration makes the writer responsible for that field.
`digest_fields` declarations take effect only when the effective policy
comes from the `--policy-from` directory.

```toml
[[checks.secrets.digest_fields]]
paths = ["reports/*.json", "reports/*.json.gz"]
pointer = ["summary", "content_sha256"]
algorithm = "sha256"
writer = "report publisher"
reason = "The report publisher hashes the public input bytes for reproducibility."
```

`paths` uses repository-relative shell-style patterns. Each `pointer` item
matches one field name or decimal array index. A leading `**` matches any
number of enclosing fields. A selector must end with a named field pattern.
The algorithm must be `sha256`, `sha384` or `sha512`. The value must be one
whole lowercase hexadecimal string of the exact algorithm width.

The gate verifies scanner coordinates against regular tracked files. It
accepts JSON, single-member gzip JSON, TOML, unambiguous YAML block-mapping
scalars, and Python literal string values in a named top-level dictionary.
For Python the pointer begins with the exact assignment name. YAML sequence
contents, block scalars and ambiguous constructs do not qualify.
Only direct `generic-api-key`, `generic-password` and `generic-username`
findings can be classified this way. All format-specific rules run on the
same original bytes. Ambiguous or transformed matches remain findings.
Reports include `measurement.verified_digest_fields` and redacted
`measurement.digest_field_locations`.

A `secrets` adapter can also declare an array of `sha256_provenance` tables. For
example, this policy is for a JSON record whose first pack records the digest
of a four-byte payload containing `abc` and a newline.

```toml
[checks.secrets]
adapter = "secrets"
tier = 1
enforcement = "enforced"

[[checks.secrets.sha256_provenance]]
record = "evidence/report.json"
pointer = "/packs/0/tokens_sha256"
payload = "evidence/pack.raw"
payload_sha256 = "edeaaff3f1774ad2888673770c6d64097e391bc362d7d6fb34982ddf0efd18cb"
```

Choose the payload and independently verify its digest before adding the
declaration to the policy used by `--policy-from`. Whole-value
`sha256_provenance` declarations also take effect from an authorized
replacement policy. Use exact repository-relative paths to separate regular
files. With a string `payload`, the gate hashes the captured working-tree bytes
of a Git-tracked file.

A compressed payload uses an inline table for the same `payload` field.

```toml
payload = { path = "evidence/pack.gz", compressed_sha256 = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", decoded_size = 4 }
```

Replace the sample `compressed_sha256` with the 64 lowercase hex digits of
the captured Git-tracked archive's SHA-256. The archive can be up to 16 MiB
and must contain one complete gzip member with a valid checksum and no
trailing bytes. `decoded_size` is the exact decoded byte count, from zero
through 32 MiB. The policy parser enforces this range, and the proof checks
that the decoded bytes have the declared length. `payload_sha256` is the
SHA-256 of the decoded bytes. The archive remains a regular input to the
standard scanner. These fields belong inside the `payload` table and are
independent of the pins on a gzip record.

A historical payload uses an inline table for the same `payload` field:

```toml
payload = { path = "evidence/pack.raw", commit = "1111111111111111111111111111111111111111", blob = "2222222222222222222222222222222222222222", size = 4 }
```

Replace the sample IDs with full lowercase hexadecimal commit and blob IDs in
the repository's object format. The commit must be an ancestor of the
candidate HEAD captured by the check, or equal to it. Git lookups ignore
replacement references and grafts and do not fetch. Repositories configured
for promisor lookups leave historical proofs unresolved. The literal path
must identify exactly one regular blob at that commit. The policy parser
requires a declared size from zero through 16 MiB. The gate verifies the
blob's object ID, byte length and `payload_sha256` within the check's budget.
This lookup does not add its historical contents to the working-tree scan.
The rest of the declaration uses the same record and pointer fields.

A plain `.json` record can contain up to 16 MiB of UTF-8 JSON. The JSON
Pointer uses `~0` and `~1` escapes and zero-based array indices. Each
record and pointer pair can appear once.

A Git-tracked `.py` record can contain up to 16 MiB of UTF-8 Python source.
Use `/ASSIGNMENT/literal-key` for a key in a single top-level assignment
such as `DIGESTS = {"token_config.json": "…"}`. Use a separate tracked
payload path or a bounded gzip payload table. The assignment uses one ASCII
identifier and a dictionary of unique, unescaped string literal keys and values. The selected
value must be one single- or double-quoted lowercase digest on the scanner's
reported line. A bare carriage return or a syntax warning rules out the
Python proof. Each dictionary key and value must occupy a single physical line.
The gate parses the source without executing it and compares
the literal's byte span against the scanner's match. The proof covers that
literal occurrence. Findings on later dictionary mutations follow standard
enforcement.

For a Git-tracked `.json.gz` record, add `compressed_sha256` for the exact
captured gzip bytes and `decoded_sha256` for the exact UTF-8 JSON bytes. Both
fields require 64 lowercase hex digits and belong only on `.json.gz` rows.
Compressed and decoded bytes each have a 16 MiB limit. The record must have
one complete gzip member with a valid checksum and no trailing bytes.

Use the exact bytes the producer hashed. For example, when a producer hashes
the contents of a tensor, a serialized tensor container with a header is a
different payload. Both the policy pin and the selected scalar must equal the
recomputed digest.

The pinned scanner scans every selected input under its standard rules.
Betterleaks v1.10.1 can report columns relative to a fragment that starts
mid-line. The gate requires exactly one location on the reported line at or
after the reported start column with the same byte width and redacted match
template. It then checks that the location identifies the declared lowercase
digest string. A verified finding counts in
`measurement.verified_sha256_provenance`. For gzip and Python proof
candidates, the gate reruns the pinned scanner on the same captured file
with secondary decoding disabled. The replay reads one archive layer for
gzip and zero for Python. The original scan and this replay must each
report exactly one identical finding at that coordinate. Python requires a
unique matching shape across the entire physical line.
The standard scan retains its usual archive and decoding settings. Other
findings, including adjacent credentials and findings in secondary decoded
content, retain their normal enforcement.

A check without `--policy-from` scans without applying these declarations.
Missing payloads, changed bytes, duplicate JSON member names, and findings
whose location cannot be verified leave the scanner finding in place. A
failed, incomplete, or invalid replay leaves the original finding in
place. The check rejects a failed standard scan or an incomplete or invalid
standard scanner report.
