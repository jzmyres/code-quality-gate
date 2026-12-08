# clones

Standard profile: required; threshold 0; `min_tokens` at most 50; judges test files; judges `code = false` files.

## Clone checks

    python3 -I qg.py check
    python3 -I qg.py check --prune clones

`check` runs every configured check, including those whose adapter is `clones`. Each clone check takes
the files of the classes that list it from the inventory, runs jscpd with its JSON and SARIF reporters
in a temporary directory, groups the SARIF clone fingerprints into subjects, and sends every fingerprint
occurrence count through the generic ratchet. The adapter owns the detection configuration with
filename format mappings from inventory, the configured `--min-tokens`, `--min-lines 5`, `--max-size` at the hygiene limit, an ignore
pattern that matches nothing, `--no-gitignore` and a format list based on the languages recorded by
inventory when they are all known. Inline jscpd ignore directives are refused: the check reads every selected file with
the bounded regular-file reader and fails on any line containing either directive, naming the first file,
line and directive and the total count. A clone needs a baseline entry that covers its count.
The JSON report's `statistics.total.sources` normally equals the number of selected files. On a
count deficit, a second scan tokenizes every selected path without a minimum and proves that the
missing count consists only of files below the configured token or line limit. An unproved deficit
is `unsupported`. The SARIF report must contain exactly one run
produced by jscpd with a `results` list; absent, malformed or foreign evidence is `unsupported`
(`no completed jscpd run`), never zero clones. A clone fingerprint is a subject; its value is how many reported clones have that
fingerprint; the threshold is `0`, so any occurrence needs a baseline entry.

A clone baseline entry is bound to its measured scope through its `files` metadata. An entry without `files`
cannot be scoped and is resolved by the completed scan. If either jscpd scan times out or terminates
by signal, the raw outcome is `fail` with that scan's execution and diagnostics. The raw outcome is
`unsupported` for unavailable or invalid evidence such as a missing report or a source-count mismatch.

`check --prune clones` lowers each surviving bound in the `clones` check to the measured occurrence count
and drops resolved entries. It never adds an entry and never raises a bound, and it refuses (exit 1,
writing nothing) while that check fails. Add new entries by hand and supply a reason for each accepted
entry. A baseline whose entries all resolve keeps its header and no entries, and prune prints that the
baseline is now empty, so the check's `baseline` key and file can then be deleted by hand.
