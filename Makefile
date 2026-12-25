PYTHON ?= python3

SHELL := /bin/bash
.SHELLFLAGS := -eu -o pipefail -c
.DEFAULT_GOAL := check

.PHONY: check preflight mutation install-hooks

unexport DIFF_BASE

DIFF_BASE_OPTION := $(if $(DIFF_BASE),--diff-base '$(subst ','"'"',$(DIFF_BASE))')

check:
	$(PYTHON) -I qg.py check --full $(DIFF_BASE_OPTION) --json --map /dev/null

preflight:
	$(PYTHON) -I qg.py check --preflight $(DIFF_BASE_OPTION)

mutation:
	$(PYTHON) -I qg.py mutate --budget-seconds 3600

install-hooks:
	git config --local core.hooksPath scripts
