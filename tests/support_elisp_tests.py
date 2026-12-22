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


def config(extra: str = "") -> str:
    return f'''\
schema = 2
[checks.legacy-tests]
adapter = "tests"
[checks.legacy-tests.lisp]
suite = "tests/suite.el"
{extra}
[checks.smoke]
adapter = "command"
run = ["python3", "-c", "print(1)"]
tests_pattern = '(\\d+)'
'''
