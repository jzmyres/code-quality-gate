"""Emacs Lisp source, ERT suite and policy fixtures."""
from __future__ import annotations

__all__ = ()


MODULE = """\
;;; core.el --- fixture -*- lexical-binding: t -*-
(defun sample-used (number)
  (funcall (lambda (value) (+ value 1)) number))
(defun sample-unused (number)
  (+ number 2))
(provide 'core)
"""


SUITE = """\
(require 'ert)
(ert-deftest sample-one () (should (= (sample-used 1) 2)))
(ert-deftest sample-two () (should (= (sample-used 4) 5)))
(ert-run-tests-batch-and-exit t)
"""


COST_CASES = """\
(require 'ert)
(defvar sample-cost-ready nil)
(defun sample-cost-burn (seconds)
  (let* ((start (current-cpu-time))
         (deadline (+ (car start) (ceiling (* seconds (cdr start))))))
    (while (< (car (current-cpu-time)) deadline))))
(ert-deftest sample-cost-first ()
  (setq sample-cost-ready t)
  (sample-cost-burn 0.01)
  (should t))
(ert-deftest sample-cost-middle () (sample-cost-burn 0.01) (should t))
"""


def config(
    extra: str = "", *, extra_rules: str = "", instrument_suite: bool = False, test: bool = True,
) -> str:
    suite_class = "module" if instrument_suite else "suite"
    return f'''\
schema = 2
[code]
patterns = ["*.el"]
shebangs = []
[levels]
required_tiers = [1]
[classes.module]
code = true
description = "Measured modules"
checks = ["legacy-tests"]
[classes.suite]
code = true
test = {"true" if test else "false"}
description = "Suite and supporting files"
checks = ["smoke"]
[classes.config]
code = false
description = "Configuration"
[classes.doc]
code = false
description = "Documentation"
[checks.legacy-tests]
adapter = "tests"
tier = 1
enforcement = "enforced"
[checks.legacy-tests.lisp]
suite = "tests/suite.el"
{extra}
[checks.smoke]
adapter = "command"
tier = 1
enforcement = "enforced"
run = ["python3", "-c", "print(1)"]
tests_pattern = '(\\d+)'
[[rule]]
pattern = "src/*.el"
class = "module"
reason = "measured modules"
[[rule]]
pattern = "tests/*.el"
class = "{suite_class}"
reason = "suite"
[[rule]]
pattern = "*.toml"
class = "config"
reason = "configuration"
[[rule]]
pattern = "*.md"
class = "doc"
reason = "documentation"
[[rule]]
pattern = ".gitignore"
class = "config"
reason = "ignore rules"
{extra_rules}
'''
