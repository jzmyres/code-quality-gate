# Lessons

Traps that cost time. Drop an entry when a check or a test prevents it.

## Changing the gate

* A change to a verdict costs every consumer a pin job. Land such changes together, then
  move each pin once. The job that moves a pin also fixes everything the new gate finds
  there. Findings cannot be fixed under the old pin, because it cannot show the fix.
* A deletion can leave a kept function without the only test of one branch. The CRAP
  check then fails. Look for orphaned branches before deleting tests.
* A finding about how a language or tool behaves is a premise. Probe it with one line
  first. A job was once built on the claim that Emacs Lisp evaluates code while reading.
  It does not.
* A finding may be called unreachable only after tracing the real caller, its process and
  its order in the code.
* When a second review round finds the same guarantee broken in a new way, stop patching.
  Look for the design choice that creates the failures and remove it.

## Tests

* One small unit owns a guarantee and is tested there. Running the whole system for every
  input took 326 of 1,297 seconds and proved less.
* Rule-like code gets a reference model or a full decision table. A format that one part
  writes and another reads gets a round trip.
* A test that passes here and fails in CI nearly always depends on the environment. CI
  runs in containers as root, with no locale, no COLORTERM and few cores.
* Tests that depend on wall-clock time fail on small machines.
* A fix needs a test that failed before it. From 13 to 27 December 2026, 7 of 119 fixes
  in three repositories touched no test file.

## Runs

* A memory limit inside a sandbox kills a process while the host still has room. More
  memory in the machine does not help. ShellCheck following many sourced files has
  reached 4 GB.
* Never run a whole suite by hand without a memory limit. One test process reached 10 GB.
* A command that passed on a tree is not run again on the same tree.
* `/tmp` can be memory. Keep clones and measurements on disk.

## GitHub

* The repository is public. Nothing about people, accounts, machines or private
  consumers belongs in it.
* The default branch keeps a linear history and refuses force pushes and deletion. Pull
  requests do not start CI. A pull request that edits a workflow would run its own edit.
* Commits from other servers may not have passed the gate. Verify them before building
  on them, and never rewrite what is published.
* Issues and pull requests report real problems. Reproduce each one on current main and
  port the cause's fix. Do not close one as unneeded without the owner.
