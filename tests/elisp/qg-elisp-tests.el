;;; qg-elisp-tests.el --- ERT suite for the gate's Emacs Lisp helpers  -*- lexical-binding: t; -*-

;;; Commentary:
;;; Code:

(defconst qg-elisp-tests-root (file-name-directory (or load-file-name buffer-file-name)))
(eval-and-compile
  (load (concat (file-name-directory (or load-file-name byte-compile-current-file))
                "support/qg-elisp-tests.el")
        nil t))
(require 'qg-elisp-tests-support)
(require 'qg-elisp-complexity)
(load (expand-file-name "qg-elisp-tests-complexity.el" qg-elisp-tests-root) nil t)
(load (expand-file-name "qg-elisp-tests-child.el" qg-elisp-tests-root) nil t)
(load (expand-file-name "qg-elisp-tests-lint.el" qg-elisp-tests-root) nil t)
(load (expand-file-name "qg-elisp-tests-env-surface.el" qg-elisp-tests-root) nil t)
(load (expand-file-name "qg-elisp-tests-shape.el" qg-elisp-tests-root) nil t)
(load (expand-file-name "qg-elisp-tests-variant.el" qg-elisp-tests-root) nil t)
(load (expand-file-name "qg-elisp-tests-mutation.el" qg-elisp-tests-root) nil t)
(load (expand-file-name "qg-elisp-tests-generality.el" qg-elisp-tests-root) nil t)
(load (expand-file-name "qg-elisp-tests-surface-owner.el" qg-elisp-tests-root) nil t)
(load (expand-file-name "qg-elisp-tests-list.el" qg-elisp-tests-root) nil t)
(load (expand-file-name "qg-elisp-tests-swallowed.el" qg-elisp-tests-root) nil t)
(load (expand-file-name "qg-elisp-tests-readers.el" qg-elisp-tests-root) nil t)
(load (expand-file-name "qg-elisp-tests-graph.el" qg-elisp-tests-root) nil t)
(load (expand-file-name "qg-elisp-tests-contracts.el" qg-elisp-tests-root) nil t)
(setq qg-elisp-complexity--rules qg-elisp-tests--rules)
(provide 'qg-elisp-tests)
(ert-run-tests-batch-and-exit t)
;;; qg-elisp-tests.el ends here
