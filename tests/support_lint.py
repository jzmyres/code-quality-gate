"""Lint policy and Emacs Lisp source fixtures."""
from __future__ import annotations

from support import BASE_CONFIG

__all__ = ()


LISP_SOURCE = """\
;;; lint-sample.el --- Lint fixture  -*- lexical-binding: t; -*-

;;; Commentary:
;; A module with a compiler warning and a documentation issue.

;;; Code:

(defun lint-sample-value ()
  "Return the fixture value"
  lint-sample-missing-value)

(provide 'lint-sample)
;;; lint-sample.el ends here
"""


LINT_CONFIG = """\
[checks.lint]
adapter = "lint"
tier = 1
enforcement = "enforced"
"""


CLEAN_MODULE = LISP_SOURCE.replace('value"', 'value."').replace("lint-sample-missing-value)", "42)")


def config(options: str = "", extra_rules: str = "") -> str:
    return BASE_CONFIG.replace('checks = ["smoke"]', 'checks = ["smoke", "lint"]').replace(
        'pattern = "*.py"', 'pattern = "src/*.el"',
    ) + LINT_CONFIG + options + extra_rules
