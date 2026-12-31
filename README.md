# code-quality-gate

One command that tells whether a repository, or one change to it, meets a fixed code standard. It
runs your tests and checks structure, duplication, dead code, types, lint, secrets and more. It
works offline, for Python, Emacs Lisp and shell, and runs only what the languages in your
repository need.

## Quick start

You need Linux on x86_64, Git with `--attr-source` and Python 3.12 or 3.13. Emacs Lisp checks need Emacs 30.1 or later;
shell lint needs ShellCheck 0.7 or later.

1. Add the gate to your repository and fetch its pinned tools once:

       git submodule add https://github.com/jzmyres/code-quality-gate.git code-quality-gate
       python3 -I code-quality-gate/qg.py tools fetch

2. Write `quality-gate.toml` with the two things the gate cannot know, your base error class and
   how to run your tests:

       schema = 2

       [api_shape]
       error_root = "app.errors.AppError"

       [checks.tests]
       adapter = "tests"

       [checks.tests.python]
       run = ["{python}", "-m", "unittest", "discover", "-s", "tests"]

3. Run it:

       python3 -I code-quality-gate/qg.py check --full

Every standard check is on, with fixed settings.

## Optional checks

### Single-owner calls (`call_owner`)

Add an optional `call_owner` check when a specific low-level Python callable should be invoked by
exactly one production file:

    [checks.call-owner]
    adapter = "call_owner"
    calls = ["sqlite3.connect", "subprocess.Popen"]

Each entry in `calls` must be a unique qualified callable name with at least two identifier
segments. The gate infers the owner from resolved production call sites across the whole tree and
reports one `call_owner/multiple-owners` finding per target with value `owners - 1`. Test files and
non-code languages are excluded. Unresolved ambiguities, cyclic re-exports, dynamic lookups tracked
through simple attribute, alias, `getattr`, `vars`, `globals`, `locals` and `sys.modules` chains
for configured targets and their owner modules, and targets with zero resolved production calls
withhold a clean result. Unrelated root-package lookups pass. The check does not pin which file
must own a target, accept owner lists or exemptions, or inspect instance-method dispatch by
attribute suffix. Omitting the check disables it with no extra work.

## Daily use

The commands below are run as `python3 -I code-quality-gate/qg.py COMMAND`.

| When | Command |
| --- | --- |
| While you work: a quick look at your change | `check --preflight --diff-base main` |
| Before you merge: the full answer | `check --full --diff-base main` |
| One check only | `check --only lint` |
| Every detail, for a program | `check --full --json` |
| What the standard asks for | `standard` |
| How well the tests catch faults (slow) | `mutate` |

A preflight never accepts a change. A targeted run can report `accepted`. Full verification
requires `--full`.

## Reading the result

| Exit code | Meaning |
| --- | --- |
| 0 | passed |
| 1 | a check failed, or a tool it needs is missing |
| 2 | the policy, the command line or the repository is not usable |

Each check that passes prints one line. A failure prints what is wrong, where, and by how much.
A rejected run lists `fix first` items before its verdict: start there. Findings are ordered so that
no work is wasted:

1. delete what nothing uses,
2. put code in the right module,
3. simplify interfaces, fix types and remove duplicates,
4. shape the functions,
5. then lint and complexity.

`not measured` means that the gate could not judge something. It is always shown, with the reason.

## Learn more

| Question | Where |
| --- | --- |
| What does each check want, what does it not see, and how do I fix a finding? | `standard` |
| Which commands and options are there? | `--help`, also after a command |
| What may `quality-gate.toml` hold? | errors give the allowed keys or the expected value |
| What must the gate guarantee, and what will it never do? | [DESIGN.md](DESIGN.md) |
