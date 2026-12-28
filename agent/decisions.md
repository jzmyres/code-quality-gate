# Decisions

What the owner decided and why. Keep an entry only while the code, `standard` or
DESIGN.md does not already say it. Replace an entry instead of adding a second one.

## How to design

* Say what must be guaranteed, derive the smallest design that guarantees it, then
  compare it with what exists. Ask first whether the mechanism behind a problem should
  exist. Delete it, else replace it with something simpler, and patch only a sound part
  with a local fault.
* When failures repeat, find their cause. A workaround, special case, retry or extra
  stage that leaves the cause in place is no fix. If no sound fix is in reach, say so.
* One mechanism for each concept, with variants as data. A step done twice by hand goes
  into that mechanism.
* A design relies on what its parts guarantee, never on their versions, output formats
  or internals.
* Code enforces every fix: a check, a refusal or a test shown failing on the original
  fault. A rule that is only written down is not a fix.
* Work found on the way becomes its own item.

## What a rule may be

* Every rule works for any repository. A trial on 13 outside projects showed whole runs
  stopped by ordinary files, because the rules had been shaped on three repositories.
  Try a new rule on code nobody wrote for the gate before it blocks.
* A new check enters only with true cases counted in real trees.
* Rules are strict and have no exception lists. A list is a second copy of something
  outside the rule, needs approval to grow and hides code. Add a general rule only where
  an outside contract forces a name.
* No baselines or floors. A stored number judges history. The suite once had a floor of
  668 tests while 2,858 ran. Find the fact that must hold for the finished tree and
  enforce it at zero.
* Findings of a check come from the tree, never from history. A change cannot clear a
  finding about past commits. Co-change stays a report.
* Bound the cost that callers pay, such as names they must know. Do not bound lines or
  punish small cohesive files.
* Fragmentation is caught by checks, not by reviewers. Splitting a function to lower its
  score must not help.
* A rule is defined once for all languages. A language gives evidence only. A language
  that the gate cannot measure fails by name until it has a reader.
* The gate depends on no outside consumer. Whether someone uses a part is no reason to
  keep it or drop it. Each part must serve the standard.

## Time and cost

* Time and processor use decide no verdict. Readings move with load even as a ratio, and
  splitting tests evades a limit. Of 989 runs, 19 failed on such a limit alone, by a few
  seconds. Prevent waste that can be counted: run only what is needed, once, and stop
  early. Measured time only finds what to fix. Limits against hanging stay.
* A preflight accepts nothing. One that selects too few tests only delays an answer, so
  widen with a reason and never treat a narrow selection as unsafe.
* Mutation testing stays out of regular runs. A whole-tree run needs the owner's word.
* An optimisation that adds machinery waits for a measurement on a real consumer.

## Text and secrets

* No code comments. Names, types and tests carry the meaning.
* Three short pages and this folder are the only documents. Agents had changed the
  README in 118 of 415 commits within 14 days.
* Repositories track no checksums. The fix for a reported digest is to delete it, not a
  proof or an allowed list.
* A caller's choice is a flag, never an environment variable.
* Tracked files hold no path into a home directory and none that leaves the checkout.

## Dropped on purpose

* Recorded per-test maps for selecting tests. A replay still selected about half of the
  test time, and the record needs upkeep.
* Taking out each changed function to see whether a test notices. It would add minutes
  to every run and overlaps with mutation testing.
* A check for files that hold several modules. Only the language readers stood out, and
  they get one folder for each language.
