# Design

The gate should make a quality decision reproducible across repositories and explain
the evidence behind it. A pass means the measured work meets the standard. It says
nothing about the quality of a design beyond those measurements.

## One standard for every repository

Every rule must work for any repository, including the gate itself. No rule may
depend on a particular project's names, layout or launch helpers. A small application
should need only the facts the gate cannot infer. A policy error must identify the
file and offending key and give the allowed choices or the expected and actual values.

The gate owns the standard, including file classification, check selection, bounds
and what counts as a refactor. Consumers may supply project facts and impose stricter
checks. They cannot narrow the standard, set its thresholds, declare module contracts
or excuse findings through baselines, exemptions or inline suppressions. Each limit
on a part must have a corresponding rule against meeting it by spreading the work.
Rejection must identify the offending input and explain what would satisfy the rule.
Missing or invalid inputs must never trigger a silent default.

Every tracked or stageable file has one classification shared by all checks. Moving
code into a data directory cannot hide it. Ordinary data can belong to a repository
without a language reader. Unclassifiable code fails inventory while checks continue
on known files. Submodule contents belong to a separate tree.
Paths must work wherever the tree is checked out. Language readers supply evidence.
The same rules judge that evidence across languages. A project's launch helpers must
be understood from their source or reported as unresolved.

## Evidence and its limits

Every check needs a measurable quantity, a way to fail and guidance that states its
limits. A rule must withstand changes of spelling, spacing or grouping that preserve
meaning. Examples on each side of a bound establish that boundary for the cases
tested. A rule or language without such evidence remains visibly unproven.
Every failure mode needs a test that triggers it through the real interface.

What is not measured is shown and never passed over. Distinguish deliberate exclusions,
missing measurements and measured results. Give a reason for each omission, including
unresolved dependencies, incomplete coverage and missing readers. A check with no
applicable input earns no credit. Losing an applicable input, failing to read a source,
encountering dynamic evaluation or receiving an incomplete tool report cannot yield a
clean result for the affected work. Never substitute zero for missing evidence.

Report execution, raw outcome and satisfaction separately. Machine output must contain
one result, free of human log lines. Identify the revision, local changes, scope, rules
run and rules left out. Locate findings wherever the evidence allows. Distinguish root
failures from their consequences. History, cost and resource measurements help order
work but do not decide compliance. A survey makes no quality decision.

## Judging a change

Pin the comparison commit once. Include committed changes, staged and unstaged edits,
both ends of moves and new stageable files. Git inspection must detect content and mode
changes despite stale timestamps, respect the user's index and resist local diff settings.

A preflight accepts nothing. It gives the same early evidence as the first stage of a
full change check. Report what ran, what widened and why, and any incomplete graph.
Static dependencies cannot reveal every runtime data read or computed launch. A test
change can also reduce coverage of untouched code.

Only a failure that later evidence cannot cure may stop a full run early. Account for
all work left unrun. Otherwise full verification must cover the whole tree and all
tests the suites discover, including those outside the inventory. Staging must preserve
the verdict. A partial run cannot certify the tree.

Require a measuring suite for each production language. A full suite must execute tests.
Skipped, unfinished and unasserted cases cannot prove success. Aggregate counts cannot
overrule individual outcomes. Measure coverage under gate control. A passing run must
leave its private temporary directory empty.
Mutation testing is a separate assessment and has no bearing on acceptance.

Behaviour changes require evidence that fails by assertion on the base for the defect.
Preserving changes keep the public interface and behaviour and cannot increase total
production complexity. A label cannot turn a behaviour change into a refactor.

## Trust boundary

The judged tree cannot change its judge unseen. The candidate carries its gate revision,
policy and tool configuration. A change to the program, configuration, lock or resolved
tools during judgment invalidates the run. Refuse unsafe or unreadable inputs. The gate
trusts consumer tests and their measurements. It cannot establish their honesty.

Checks run offline on pinned tools. Installation is explicit and separate. Verify
downloaded archives and verify installed payloads on every run. Identify missing or
altered tools and the language affected. Host runtimes and system utilities remain
prerequisites. A delegated analyser's configuration cannot weaken the standard.

Keep consumer imports out of the gate. Bound subprocesses, terminate and reap their
groups on failure, report cleanup errors and propagate interrupts. Never disclose
matched secret values in findings. Treat scanner matches as blocking even when a
value looks like a checksum. Credential validation is outside the gate.
