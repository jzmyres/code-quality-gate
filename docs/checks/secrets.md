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

## Public digests

A value that is provably public does not fail the check, in any run. A value
that is only claimed to be public stays a finding.
A proof is a digest the gate recomputes from bytes it read. Nobody can choose
bytes whose SHA-256, SHA-384 or SHA-512 digest equals a given credential, so a
recomputed match needs no trust. The policy has no key that declares a value
public without such a proof.

Two proofs apply in every run:

* A tracked file's digest. A flagged value is verified, with no declaration,
  when its whole value equals the SHA-256, SHA-384 or SHA-512 hexadecimal
  digest, in either letter case, of the captured bytes of a Git-tracked regular
  file. A value that contains a digest, is part of one, has another width, or
  matches the digest of an untracked, ignored or non-regular file remains a
  finding. The gate locates the value on the reported line as described
  [below](#sha-256-provenance-policy) and replays the pinned scanner on that file with
  secondary decoding disabled, so a value found only in decoded content
  remains a finding. Hashing runs only when an unverified finding's value is
  64, 96 or 128 hexadecimal characters long. It then hashes the tracked
  regular files with only the algorithms of the widths that appear, reading
  each file once per needed algorithm. A run with no such value hashes
  nothing. Reports count these findings in
  `measurement.verified_tracked_file_digests`, without values or locations.
* A declared `sha256_provenance` proof. The gate recomputes the digest from
  the declared payload's bytes and verifies that the entire reported value
  matches. It applies in every run, because the candidate cannot
  choose bytes that match a credential.

The proof boundary is the captured snapshot and, for a historical payload,
the candidate's Git history. A digest of bytes outside them, such as a
download or a file that is not tracked, remains a finding. The tracked-file rule fails safe in two
further cases. A value stays a finding when the file that holds it is larger
than 16 MiB, because the gate does not read that file. It also stays a finding
unless every candidate location it can denote holds a digest of a tracked
file: every location of the same byte width and redacted match template on
the reported line at or after the reported start column, or across the whole
physical line for Python. The gate does not decide which one the scanner
reported.

See the [SHA-256 provenance policy](#sha-256-provenance-policy)
for supported formats and proof requirements.

To recover a removed project-specific prover from the archive tag, for example
the published vocabulary prover, run
`git show archive/public-provers-2026-11-29:quality_gate/public_vocab.py`.

## SHA-256 provenance policy

A `secrets` adapter can declare an array of `sha256_provenance` tables. For
example, this policy is for a JSON record whose first pack records the digest
of a four-byte payload containing `abc` and a newline.

```toml
[checks.secrets]
adapter = "secrets"

[[checks.secrets.sha256_provenance]]
record = "evidence/report.json"
pointer = "/packs/0/tokens_sha256"
payload = "evidence/pack.raw"
payload_sha256 = "edeaaff3f1774ad2888673770c6d64097e391bc362d7d6fb34982ddf0efd18cb"
```

Each declaration is an excluded allowance row in the ledger, named by its record and
pointer, with its policy key and stable id; `inventory` lists the same id.

Choose the payload and independently verify its digest before adding the
declaration. Use exact repository-relative paths to separate regular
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
literal occurrence. Findings on later dictionary mutations fail the check
as usual.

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
mid-line, so two slots on one line can produce identical findings. The gate
does not decide which location the scanner matched. Its candidates are every
location on the reported line at or after the reported start column with the
same byte width and redacted match template. For Python they are every
location of that shape across the entire physical line. A finding is verified
only when it has at least one candidate and every candidate verifies: here,
each identifies a declared lowercase digest string. The same rule applies to
tracked-file digests. A verified finding counts in
`measurement.verified_sha256_provenance`. For gzip and Python proof
candidates, the gate reruns the pinned scanner on the same captured file
with secondary decoding disabled. The replay reads one archive layer for
gzip and zero for Python. The original scan and this replay must report the
same number of identical findings at that coordinate, and no more than the
finding has candidates. Otherwise every finding at that coordinate remains.
The standard scan retains its usual archive and decoding settings. Other
findings, including adjacent credentials and findings in secondary decoded
content, still fail the check.

Missing payloads, changed bytes, duplicate JSON member names, and findings
whose location cannot be verified leave the scanner finding in place. A
failed, incomplete, or invalid replay leaves the original finding in
place. The check rejects a failed standard scan or an incomplete or invalid
standard scanner report.
