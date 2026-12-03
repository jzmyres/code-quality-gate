# change_hub

## Change hub check

```toml
[checks.change-hub]
adapter = "change_hub"
tier = 1
enforcement = "enforced"
min_cross_module_changes = 5
reasons.min_cross_module_changes = "flag files repeatedly changed alongside other modules"
baseline = "quality-gate-change-hub.toml"
```

The repository-wide check uses the configured `[history]` window and requires available
module ownership. `min_cross_module_changes` is a positive integer and requires a
non-empty reason. Each file at or above the cutoff produces one finding, with the Git
path as its subject and the count in `measurement.cross_module_changes`.

The optional baseline uses metric version `change-hub/1` and a bound of `1` for each
recorded path. The bound accepts the presence of a hub, so increases in the count
remain covered. When the count falls below the cutoff or the path ages out of the
window, `check --prune change-hub` can remove the resolved entry.
