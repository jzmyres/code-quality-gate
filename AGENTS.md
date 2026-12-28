# Working on code-quality-gate

Use the code, tests and program output to learn current behaviour. Consult the design
page when a proposed change raises a question about the gate's guarantees. Use Git
history for the reasons behind earlier changes.

`agent/` holds decisions and lessons to read before a design or a change. A new entry
replaces or removes an old one: each file stays under 1,000 words, and what the code,
a check or `DESIGN.md` already says goes.

## Plan the change

* State the guarantee and find the smallest design that meets it. Look for an existing
  owner before adding a new mechanism. Delete unnecessary behaviour and its callers.
  Keep unrelated discoveries separate.
* Follow the gate's fix order. Recheck after each higher-level change before working
  through the remaining findings.
* Keep the pinned judge unchanged unless the task explicitly changes it. Never adjust
  a bound, baseline, threshold, allowance, suppression, exemption or selection to make
  a finding pass.
* Prefer maintained analysers where they fit. Keep the isolated core in standard-library
  Python. Route every subprocess through the bounded runner.
* Keep language-specific knowledge in the language readers. Shared checks judge their
  evidence. Register new checks with their own policy parser, rules and guidance.
* Write no code comments. Use names, types and executable tests to carry intent. Remove
  obsolete paths instead of adding shims, aliases, migrations or silent defaults.

## Prove the change

* Exercise the real surface and its failure paths on disposable repositories. Keep
  tests offline and use a disposable home. Never fabricate totals or treat a skip,
  collection failure or missing definition as evidence.
* Replay each new or altered behaviour test against the base. Keep test files loadable
  there. Reach a new definition inside the test that uses it. Verify the cause of
  each assertion failure.
* Change setup only where the change makes the original input invalid and only enough
  to restore validity. Change an assertion only when the behaviour it specifies changes.
  Delete tests whose only subject goes away.
* For source rules, exercise unfamiliar code and small consumer applications. Cover
  each language, both sides of each bound, and cases that spread the same work. Report
  any case that cannot be proved.
* Keep downloads and binaries outside the checkout. Update pins only for a requested
  tool change and verify the source, version and both digests together. Remove tracked
  credentials and checksums. Revoke or rotate exposed credentials.
* Run mutation testing separately when requested. Record surviving mutants as backlog.

## Before landing

* This repository gates itself. Start from a passing base. Check the candidate with
  its own program and policy against the exact target before review. Pull requests
  do not start CI. Require a passing full run before landing. Approved push CI checks
  the whole pushed tree.
* Commit preserving refactors separately using the gate's refactor prefix. Keep
  defaults, ordering, side effects, return values and error messages intact.
* Keep the three pages and `agent/` short and distinct. Reserve the README for users,
  this page for work rules, the design page for lasting requirements and `agent/` for
  decisions and lessons. Keep implementation details, measurements and dated notes out
  of the pages. Do not copy removed prose into code or create another reference page.
