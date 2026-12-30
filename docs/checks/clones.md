# clones

Standard profile: required; threshold 0; `min_tokens` at most 50; judges test files; skips files the inventory does not decide are code.
Rules: `clones/clone` (repository-wide).
Each finding carries its catalog rule id in the `rule` field.

## Clone checks

    python3 -I qg.py check

`check` runs every configured check, including those whose adapter is `clones`. The shape check's
`RFB` rule compares the meaning of a function body, while this check compares text anywhere. The
inventory alone decides which files are code: a file is code when its detected language is a programming language, or
when it sits in a code class of the inventory's convention table. A repository with no code files
reports the clone check not applicable and runs no detector; a clone check that selects no file
while code files exist fails as before. Each clone check takes every code file from the inventory,
including test files, whatever class the convention gives them; no policy setting or pattern
excludes a code file from a clone check, and giving
a `classes` key is refused as an unknown key. Each clone check runs jscpd with its JSON and SARIF reporters
in a temporary directory, groups the SARIF clone fingerprints into subjects, and sends every fingerprint
occurrence count through threshold evaluation. The adapter owns the detection configuration with
filename format mappings from inventory, the standard `--min-tokens`, `--min-lines 5`, `--max-size` at the hygiene limit, an ignore
pattern that matches nothing, `--no-gitignore` and a format list based on the languages recorded by
inventory when they are all known. A selected file whose inventory language has no jscpd format is
reported `not measured`, naming the file and language, and the check's outcome is `error`. Inline
jscpd ignore directives are refused: the check reads every selected file with
the bounded regular-file reader and fails on any line containing either directive, naming the first file,
line and directive and the total count.
The JSON report's `statistics.total.sources` normally equals the number of selected files. On a
count deficit, a second scan tokenizes every selected path without a minimum and proves that the
missing count consists only of files below the configured token or line limit. An unproved deficit
is `unsupported`. The SARIF report must contain exactly one run
produced by jscpd with a `results` list; absent, malformed or foreign evidence is `unsupported`
(`no completed jscpd run`), never zero clones. A clone fingerprint is a subject; its value is the total
`nodes` across its locations (statements plus normalized expression structure ignoring identifier
spelling, qualification, and line wrapping; at least one per location), and `measurement` records
`occurrences` and `nodes`.
Any node count exceeds the threshold of `0`.

If either jscpd scan times out or terminates
by signal, the raw outcome is `fail` with that scan's execution and diagnostics. The raw outcome is
`unsupported` for unavailable or invalid evidence such as a missing report or a source-count mismatch.
