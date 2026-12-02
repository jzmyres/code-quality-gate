PYTHON ?= python3

SHELL := /bin/bash
.SHELLFLAGS := -eu -o pipefail -c
.DEFAULT_GOAL := check

.PHONY: check mutation install-hooks

unexport DIFF_BASE

check:
	@result=$$(mktemp); \
	trap 'rm -f -- "$$result"' EXIT; \
	status=0; \
	map_status=0; \
	$(PYTHON) -I qg.py check --full $(if $(DIFF_BASE),--diff-base '$(subst ','"'"',$(DIFF_BASE))') --json > "$$result" || status=$$?; \
	$(PYTHON) -I qg.py map "$$result" --output /dev/null || map_status=$$?; \
	if [ "$$status" -ne 0 ]; then exit "$$status"; fi; \
	exit "$$map_status"

mutation:
	$(PYTHON) -I tests/mutate_gate.py

install-hooks:
	git config --local core.hooksPath scripts
