PYTHON ?= python3

SHELL := /bin/bash
.SHELLFLAGS := -eu -o pipefail -c
.DEFAULT_GOAL := check

.PHONY: check mutation install-hooks

unexport DIFF_BASE

check:
	$(PYTHON) -I qg.py check --full $(if $(DIFF_BASE),--diff-base '$(subst ','"'"',$(DIFF_BASE))') --json --map /dev/null

mutation:
	$(PYTHON) -I tests/mutate_gate.py

install-hooks:
	git config --local core.hooksPath scripts
