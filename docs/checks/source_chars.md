# source_chars

## Source-character checks

    [checks.source-chars]
    adapter = "source_chars"
    tier = 1
    enforcement = "enforced"
    scope = "all"                       # all | changed
    base = "HEAD^"                      # used when scope = "changed"
    include_untracked = true            # used when scope = "changed"
    allow = ["tab", "lf", "crlf", "form-feed-at-line-start"]
    deny = ["nul", "bare-cr", "esc", "del", "c1", "bidi"]
    baseline = "quality-gate-source-chars.toml"  # optional; must name an existing file

`source-chars` reads the files of every class that lists it and scans their actual characters. Only a
regular file is read: a tracked symlink, FIFO, socket or device is reported as `PATH:not-scanned` and is
never followed and never read, and that subject gates like any other.
The table is fixed: TAB, LF, and CR only as part of CRLF are allowed; a form feed is allowed only at
the start of a line as an Emacs page separator. NUL and the other C0 controls, bare CR, ESC, DEL,
C1 controls (`U+0080`–`U+009F`), and bidi controls (`U+202A`–`U+202E`, `U+2066`–`U+2069`) are
rejected. The two-character escape `\r` is text, not a CR byte, and is not flagged. `allow` and `deny`
name the standard table and may be omitted; any other values are a configuration error, so the table
cannot be tuned to one case. `scope = "all"` is the default and scans the whole selected tree; the
scan is cheap enough for every run. `scope = "changed"` limits it to files changed from `base` and,
when enabled, untracked files. An invalid base is a check error, never a pass.

Each finding has a `subject` of `PATH:U+XXXX`, a `value` equal to the number of occurrences, a
`location` of `PATH:LINE:COLUMN` for the first occurrence, and a `measurement` containing that same
path, line, column and code point plus every occurrence. A `PATH:not-scanned` finding has the path as
its `location` and no line, and its `measurement` holds only that path. The threshold is `0`, so a new
subject needs a baseline entry:

    check = "source-chars"
    metric_version = "source-chars/1"

    [[entry]]
    subject = "tests/fixtures/page-break.el:U+000C"
    bound = 2
    reason = "Emacs page separators in a fixture, not control data"

A file that does not decode as UTF-8 is a finding, never a pass. It uses the subject
`PATH:decode`, reports the first invalid byte offset and its line and column, and can be baselined
like any other subject. Do not baseline a bare CR that changes line-ending behaviour: replace it
with an explicit escape or remove it.

Preflight intersects the configured file selection with the planner's affected files.
With `scope = "changed"`, the check still uses the live diff against the judged base and
honors `include_untracked`. An expired baseline entry outside the affected files widens the
preflight so the check can evaluate the expiry within its full policy selection.
