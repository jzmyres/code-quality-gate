# profile

Rules: `profile/ruff-floor` (repository-wide).

The standard profile refuses a Ruff configuration that narrows a gate-owned standard.
`profile/ruff-floor` names the omitted Ruff rule or loosened limit, and also names the setting and
entry of any Ruff name exemption (`ignore-names` or `extend-ignore-names`) or any ignore (`ignore`,
`extend-ignore`, `per-file-ignores` or `extend-per-file-ignores`) that exempts a floor rule. These
refusals are checked while the policy loads. Policy values the standard fixes, including `[names]`,
are refused by their key name.
