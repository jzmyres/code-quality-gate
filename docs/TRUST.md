# The trust root: `qg check --policy-from DIR`

A gate that reads its policy, baselines and tool lock from the tree it is
checking cannot measure that tree honestly: the same working tree can weaken
the policy, add a baseline exception, raise a threshold, remove a check, change
a tool pin, narrow test discovery or edit a script a check executes. The trust
root makes the enforcement inputs come from a directory the caller extracted
from a revision the candidate cannot change. A candidate therefore cannot
commit a protected change that the trusted gate did not apply.

```
python3 -I qg.py check --full --policy-from DIR
python3 -I qg.py check --only CHECK --policy-from DIR
python3 -I qg.py check --preflight --diff-base REV --policy-from DIR
python3 -I qg.py check --full --policy-from DIR --allow-protected PATH
```

`DIR` is an absolute path to an existing directory outside the candidate.
Any other value, including a Git revision or a relative path, is a usage error
(exit 2) naming it and saying an absolute trusted directory is expected.
`--allow-protected` is repeatable and requires `--policy-from`.
A `--preflight` run takes its plan of checks and every check's settings from the
trusted policy, or from the changed policy when `--allow-protected` authorizes
it.

## Parties

* The **candidate** is the working tree being checked. It is untrusted.
* The **trusted directory** `DIR` is the caller's extracted tree, outside the
  candidate and made read-only by the caller. The gate reports its path as
  `trust.path` and a digest of the trusted files it read as `trust.digest`.
* The **gate program** is trusted only when it runs from a copy the candidate
  cannot modify. With `--policy-from`, the gate refuses to run (exit 2) when
  its own program files lie inside the candidate root, naming both paths. Run a
  trusted copy instead.

A developer checking their own tree without `--policy-from` trusts that tree.

## Who judges each CI event

For every push to `main`, the Debian and Ubuntu check jobs wait for the owner's
approval in the GitHub environment `judge-change`. After approval, the candidate
gate fetches the pinned tools and runs `make -k check` with `DIFF_BASE` set to the
pushed commit's first parent. Earlier commits in the push were judged by their
own landing gates. The candidate program and policy can then move together
when a push introduces a baseline format or metric version the base cannot read.
The push checkout leaves no repository token in `.git/config` because the
candidate's own code runs after approval.

**Owner's one-time setup.** In GitHub, go to **Settings → Environments**, create
the environment `judge-change`, and add yourself under **Required reviewers**.
Leave **Prevent self-review** off so you can approve pushes from your own account.
Click **Save protection rules**.
[GitHub environment setup](https://docs.github.com/en/actions/how-tos/deploy/configure-and-manage-deployments/manage-environments)

Pull requests do not start CI. Before reviewing a pull request targeting `main`,
run the base's program against the candidate from the pull request checkout.
Use a read-only copy of the base for `--policy-from` to apply the existing
policy and protected inputs.

```sh
git fetch origin
base_commit=$(git rev-parse --verify 'origin/main^{commit}')
base_dir=$(mktemp -d /tmp/qg-base.XXXXXXXX)
git archive "$base_commit" | tar --no-same-owner -x -C "$base_dir"
chmod -R a-w "$base_dir"
python3 -I -B "$base_dir/qg.py" tools fetch
python3 -I -B "$base_dir/qg.py" --repo "$PWD" check --full \
  --diff-base "$base_commit" --policy-from "$base_dir"
```

Manual dispatch runs the candidate's self-check against the merge base with the
default branch and runs the separate mutation job.

The pre-push hook runs the candidate's `make -k check` in a detached worktree,
using the destination's advertised `main` commit as `DIFF_BASE` for pushes to
`main` and the remote-tracking `main` for other refs. The owner approves the CI
run in GitHub.

## The trusted directory

`--policy-from DIR` reads the policy, baselines, tools lock and protected
files from `DIR` with plain file reads. It reads nothing from the candidate's
`.git` for these inputs. A symlink inside `DIR` is never followed: a
protected path that is not a regular file reads as missing. The policy and
baselines get the same tighten-only merge with the candidate's entries as
other trust runs. Protected files are compared by SHA-256 against the
candidate's non-following read. The directory compares files and globs only, so
the caller checks a protected submodule pin.

Make the copy from the trusted repository, outside the candidate, then make it
read-only:

```
git -C TRUSTED_REPO archive REV | tar -x -C DEST
chmod -R a-w DEST
```

A missing directory, one that is not a directory, or one inside the candidate
root is a usage error (exit 2) naming it.

## Protected inputs

For every `--policy-from` run, the protected inputs are, in the trusted
directory:

* the policy file, `quality-gate.toml`;
* every baseline file the policy names, which must be a regular file in both
  the trusted directory and the candidate: a `baseline` key naming a file
  either side lacks is a usage error (exit 2) naming the check, the key and the
  repository-relative path, whether or not `--allow-protected` names it. An
  authorized candidate policy that removes the key may delete the file in the
  same change;
* the tools lock, `tools.lock.toml` at the candidate root; and
* every path or glob listed in the trusted policy under `[protect] paths`, for
  example `ruff.toml`, `Makefile`, CI workflows, or a test runner such as
  `tests/run_tests.py`:

  ```toml
  [protect]
  paths = ["ruff.toml", "Makefile", ".github/workflows/*.yml", "tests/run_tests.py"]
  ```

This repository's own policy protects `ruff.toml`, and its Ruff check names
that file with `--config ruff.toml`, so a discovered configuration file
elsewhere cannot change lint policy.
An explicit `ruff_config` in an effective lint policy must appear as a literal
path in that policy's `[protect] paths`. The gate requires a regular file under
the candidate root and refuses `extend`, so the declared path covers all Ruff
configuration used by the check.

A literal path is protected whether or not it exists. A glob is matched against
the union of the trusted directory's files and the candidate's tracked and
untracked paths, so a new candidate path under a protected glob is a protected
input too. The protected scope includes every path from the trusted policy and
every baseline or `[protect]` path introduced by an authorized replacement.
Newly protected files with identical trusted and candidate bytes are unchanged.
New or changed files in the added scope require their own `--allow-protected`
grants.

Candidate versions are read from the working tree only to compare them with the
trusted directory, to apply an allowed tightening, or after the caller
authorizes the path. A protected file in the candidate must be reached without
following a symlink: a symlink, a FIFO or another non-regular file, or a
symlink among the path's parent components inside the candidate, is refused
(exit 2) with a message naming the path before anything is read.

## Effective inputs

Before any candidate check command runs, the gate validates and fixes the
effective policy, tool pins and every baseline in its own process. The merged
baseline entries, including an authorized replacement or a baseline introduced
by an authorized policy, are held in memory and supplied directly to the
checks. Candidate commands cannot change the entries by editing a temporary
file or the original baseline. No baseline file is passed to a child process.

Python coverage collection uses a gate-owned configuration file. After the
tests, the gate opens it without following symlinks or blocking, requires a
regular file and compares its contents with the canonical settings. A difference or
non-regular file is a configuration error. Coverage combination and CRAP analysis use the canonical
settings passed as data, even if the file changes after that comparison.
When the policy selects `{python} quality_gate/test_shards.py`, the trusted
gate uses its bundled shard runner to discover and execute the candidate tests.

For each protected input whose candidate content differs from the trusted
directory:

### Baseline files

Baselines tighten only:

* a candidate removal takes effect for a `max` entry, and does not for a
  `min` floor: the removed entry keeps the trusted bound;
* an entry whose bound the candidate tightens takes effect (a lower `max`
  bound or a higher `min` bound), together with every other field the candidate
  left at least as strict (an earlier expiry);
* an entry the candidate adds, a bound it loosens, an expiry it later removes,
  reasons it changes and metadata it changes do not take effect, and the
  trusted entry is used;
* a candidate baseline that cannot be parsed does not take effect, and every
  trusted entry is used unchanged.

Each entry and finding use the same `max` or `min` direction for their
subject. The adapter's per-subject rule, descriptor default or check's
configured `direction` decides it, including before any finding exists.

The entry set used for the run is therefore the trusted entries with candidate
removals of `max` entries and tightened bounds applied. Merged fields are taken
per field, so an entry the candidate tightens in its bound and loosens in its
expiry yields the tighter bound and the trusted expiry. The entries whose
candidate form the run did not apply, including a removed `min` floor and any
entry whose merged form differs from the candidate's in any field, are listed
in the protected input's `ignored_entries`.

A baseline whose every candidate entry is at least as strict as its trusted
entry in every field is `tightened` and does not block the decision. Every
other changed baseline is `blocked` (exit 1) and makes the decision
`blocked`, naming the path. That covers three cases: the baseline cannot be
parsed, so no candidate entry is applied; some candidate entries are listed in
`ignored_entries`; or the file bytes differ while the entries are identical
(a comment or a reordering), which is blocked with an empty `ignored_entries`.
Identical content is `unchanged`.

### Authorized paths

When the caller passes `--allow-protected PATH` (a reviewed spec authorizes
it), the candidate's version of that path is used and reported as
`authorized`. This applies to the policy file, a baseline, the tools lock and
any `[protect]` path. For a protected baseline it uses the candidate's entries
as written; the candidate is then the reviewed replacement.

### The policy file and the tools lock

An unauthorized change to the policy file or the tools lock makes the decision
`blocked` (exit 1), naming the path in the result and on stderr. The checks
still run with the trusted version, so the report shows the trusted checks,
thresholds, classes, exemptions and pinned tool set, not the candidate's, and
the protected entry is reported as `blocked`.

The secrets check applies `digest_fields` only when the effective policy comes
from the trusted directory, because a `digest_fields` row is a claim the gate
does not recompute. In every run, trusted or not, the check applies the
effective policy's `sha256_provenance` declarations and verifies a flagged
value that equals the SHA-256, SHA-384 or SHA-512 digest of a tracked regular
file's captured bytes. Both are digests the gate recomputes from bytes it
read, and a candidate cannot choose bytes whose digest equals a credential.
See [Public digests](checks/secrets.md#public-digests).

An authorized lock is the effective lock for the whole run. The coverage
adapter passes that lock's coverage version and payload digest to each coverage
invocation, and the invocations verify the install against them with the same
payload encoding before importing it. An authorized coverage upgrade therefore
does not fall back to the bundled pin.

### Any other protected path

An unauthorized change to any other protected path makes the decision
`blocked` (exit 1), naming the path in the result and on stderr. The gate
cannot substitute the trusted version of a file another program reads or executes
(for example Ruff's configuration or a test runner), so it refuses to accept
the run: the check that reads such a file reads the candidate's version, and
the gate never accepts a candidate whose protected content the trusted gate did
not apply. The checks still run against the candidate and are reported in full.

## Prune under `--policy-from`

Use `check --prune ID --policy-from DIR` to measure with the trusted policy,
including its provenance declarations. Put an approved replacement policy in
the trusted directory before pruning. A candidate policy grant alone does
not authorize it for a trusted prune.

The before and after identities cover the measurement. A blocked or unstable
trust result cannot publish a prune. Once measurement succeeds, the gate
rechecks the measured bytes of each destination and replaces only existing
candidate baselines. The trusted directory stays unchanged. A byte-identical
baseline is left in place. Pruning applies measured improvements in every selected layer.

## Identity

The gate records in `trust.identity_before`:

* `DIR`'s path as `revision`;
* each protected file's trusted and candidate SHA-256 (stored per path);
* the effective policy and tool lock file SHA-256, a digest of the captured
  tool pins, and a digest of each effective baseline held in memory;
* each tool the run resolves, with its version and actual install-tree
  payload digest (the M2a encoding) at first resolution; and
* a digest and per-file SHA-256 of the gate program's own files
  (`qg.py` and every file under `quality_gate/`, regardless of extension or
  tracking status, except the running interpreter's `__pycache__` directories).

The gate captures the other entries before any check runs. The initial
protected identity must match the protected dispositions recorded before the
run. The gate enumerates the same scope again after the checks, including ignored
untracked files, and compares those facts. Any protected path added, removed or
changed under that scope, any effective input whose recorded value changed, and
any resolved tool payload or gate file that changed during the run makes the
decision `error` (exit 2) with a message naming what changed.
`trust.identity_after` records the snapshot captured after the checks, including
the version and end-of-run payload digest for each resolved tool. A missing
resolved tool install is recorded as `null`; a tree that has no payload digest
is recorded as `invalid`; a candidate
path that is refused as a non-regular file is recorded as `refused`.

The `effective_inputs` identity maps `policy quality-gate.toml` and
`tool lock tools.lock.toml` to file SHA-256 values. Each `baseline PATH` value
is the SHA-256 of the canonical UTF-8 file text the baseline writer produces
for the effective entries, check id, and metric version. The `tool pins`
digest hashes compact UTF-8 JSON with sorted keys. Each pin includes exactly
the lock keys `name`, `version`, `url`, `sha256`, `payload_sha256`, `binary`,
and `format`, with `name` taken from the lock's table name.

Expect a one-time change to every recorded trust identity at the next pin bump
as the canonical baseline digests take effect.

## Result document

A trusted invocation evaluates the current candidate with the effective inputs and
retains the requested scope in its result. Trusted full verification requires an
explicit `--full` run with an accepted decision and `scope: full`.

A trust run writes result `schema = 4` and adds:

```json
{
  "schema": 4,
  "trust": {
    "path": "/trusted/tree",
    "digest": "9e12...",
    "protected": [
      {
        "path": "quality-gate-clones.toml",
        "rev_sha256": "c2a2...",
        "candidate_sha256": "d29f...",
        "status": "tightened",
        "ignored_entries": []
      }
    ],
    "identity_before": {
      "revision": "/trusted/tree",
      "protected": {"quality-gate-clones.toml": {"rev_sha256": "c2a2...", "candidate_sha256": "d29f..."}},
      "effective_inputs": {
        "policy quality-gate.toml": "5a37...",
        "tool lock tools.lock.toml": "8c51...",
        "tool pins": "a43d...",
        "baseline quality-gate-clones.toml": "e137..."
      },
      "tools": {"ruff": {"version": "0.17.0", "payload_sha256": "720b..."}},
      "gate": {"digest": "...", "files": {"qg.py": "...", "quality_gate/checks.py": "..."}}
    },
    "identity_after": {}
  }
}
```

The source keys are `{"path": DIR, "digest": SHA256}`. The digest hashes, in
sorted path order, each trusted file's repository-relative path, a NUL byte and
the SHA-256 of its bytes, each followed by a newline.

`status` is one of `unchanged`, `tightened`, `authorized` or `blocked`.
An unauthorized changed protected input reports `blocked`, so it blocks the
decision. Every baseline carries `ignored_entries`, the subjects whose
candidate entry the run did not apply, and it is empty for an unchanged or
authorized baseline. The text report includes each protected file's trusted
and candidate SHA-256, and a blocked baseline names the unapplied subjects
before its status. The result `decision` adds `blocked`; exit codes remain `0`
for accepted results, `1` for `rejected`/blocked or a failed prune, and `2`
for usage or configuration errors and an identity change. Without `--policy-from`, the result remains
schema 3 and has no `trust` key.

## Out of scope

* **Evidence produced by test code.** Tests are executed candidate code, and
  the gate trusts their measurements. A Python test process can write a
  coverage dataset that is merged even with the gate-owned configuration. An
  ERT suite runs in the same Emacs as the staged helper and can redefine it or
  write its result file. In-process measurement cannot be protected from the
  process being measured. Review test diffs and use mutation testing to assess
  the tests. These mitigations do not make in-process evidence tamper-proof.
* **A consumer's pinned gate commit.** The submodule pin is a candidate input.
  The trusted directory compares files and globs only, so the caller checks the
  pin. An unprotected pin can change and become the trusted gate in a later run
  whose trusted directory contains that change.
* **CI trust.** A change to `.github/workflows/check.yml` runs its edited
  workflow on the approved push to `main`, so CI alone cannot stop a change that
  removes the check. The maintainer owns the branch protection settings **Require status
  checks to pass before merging** for the gate and **Require pull request reviews
  before merging** for workflow changes. Since 2026-11-29, repository ruleset
  `28362135` on `main` blocks deletion and force-pushes and requires linear
  history. Required pull requests, required reviews and required status checks
  are unset because the agents push with the owner's own account.
  [GitHub branch protection settings](https://docs.github.com/en/repositories/configuring-branches-and-merges-in-your-repository/managing-protected-branches/about-protected-branches)
* **Verification loss inside test code.** Deleted tests, added skips and grown
  pragmas are measured by the `verification` adapter (M2c), not by this
  contract; its baseline is protected like every other baseline.
