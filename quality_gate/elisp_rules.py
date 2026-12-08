"""The Emacs Lisp decision rules: the forms each complexity family counts.

REPEATED_FAMILIES lists the two families whose forms may repeat forms
from other families.
"""
from __future__ import annotations


REPEATED_FAMILIES = ("loop_clauses", "catch_all")

DEFAULT_RULES = {
    "branch": ("if", "when", "unless", "while", "dolist", "dotimes", "cl-dolist", "cl-dotimes",
               "cl-do", "cl-do*", "dolist-with-progress-reporter", "ignore-errors", "bound-and-true-p"),
    "operands": ("and", "or"),
    "cond": ("cond",),
    "bindings": ("if-let", "if-let*", "when-let", "when-let*", "and-let*"),
    "handlers": ("condition-case", "condition-case-unless-debug"),
    "case": ("pcase", "pcase-exhaustive", "cl-case", "cl-ecase", "cl-typecase"),
    "loop": ("cl-loop",),
}
DEFAULT_RULES[REPEATED_FAMILIES[0]] = (
    "when", "if", "unless", "while", "until", "always", "never", "thereis",
)
DEFAULT_RULES[REPEATED_FAMILIES[1]] = ("t", "_", "otherwise")

