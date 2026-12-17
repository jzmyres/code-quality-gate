# profile

Rules: `profile/ruff-floor` (repository-wide); `profile/names-floor` (repository-wide).

The standard profile refuses a policy or Ruff configuration that narrows a gate-owned standard. `profile/ruff-floor`
names the omitted Ruff rule or loosened limit, and `profile/names-floor` names a missing banned name or a length
below the standard. These refusals are checked while the policy loads.
