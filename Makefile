PYTHON ?= python3

SHELL := /bin/bash
.SHELLFLAGS := -eu -o pipefail -c
.DEFAULT_GOAL := check

.PHONY: check preflight mutation install-hooks

unexport DIFF_BASE

check:
	$(PYTHON) -I qg.py check --full $(if $(DIFF_BASE),--diff-base '$(subst ','"'"',$(DIFF_BASE))') --json --map /dev/null

preflight:
	$(PYTHON) -I qg.py check --preflight $(if $(DIFF_BASE),--diff-base '$(subst ','"'"',$(DIFF_BASE))')

mutation:
	$(PYTHON) -I tests/mutate_gate.py

install-hooks:
	git config --local core.hooksPath scripts
