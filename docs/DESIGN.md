# Quality gate design

## Parsed tool reports

The gate captures a tool report in full when it parses the subprocess output.
This includes Ruff JSON in `python_lang._run_ruff`, mypy JSON in
`python_types.measure`, and Emacs byte-compile output in
`elisp_lint._batch_diagnostics`.
