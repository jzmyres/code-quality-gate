;;; qg-vocabulary.el --- Shared vocabulary values for Lisp readers  -*- lexical-binding: t; -*-
;;; Commentary:
;;; Code:

(defconst qg-vocabulary-deferred-definition-heads
  `(defun defmacro)
  "Definition heads whose bodies run with deferred evaluation.")

(defconst qg-vocabulary-definition-head
  'defun
  "Definition head symbol for a function placeholder stub.")

(provide 'qg-vocabulary)
;;; qg-vocabulary.el ends here
