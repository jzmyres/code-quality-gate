;;; qg-elisp-tests-generality.el --- ERT tests for generality  -*- lexical-binding: t; -*-

;;; Commentary:
;;; Code:

(eval-and-compile
  (load (concat (file-name-directory (or load-file-name byte-compile-current-file))
                "support/qg-elisp-tests.el")
        nil t))
(require 'qg-elisp-tests-support)
(require 'qg-elisp-generality)

(ert-deftest qg-elisp-generality-selects-the-special-form-reader ()
  (should (eq (qg-elisp-generality-form-reader 'function) #'ignore))
  (should (eq (qg-elisp-generality-form-reader 'cond) #'qg-elisp-generality-cond-body))
  (should-not (qg-elisp-generality-form-reader 'identity)))

(ert-deftest qg-elisp-tests-generality-local-table ()
  "Report a local binding table only for its matching kind."
  (with-temp-buffer
    (set-syntax-table emacs-lisp-mode-syntax-table)
    (insert "table")
    (goto-char (point-min))
    (let* ((symbols-with-pos-enabled t)
           (name (read-positioning-symbols (current-buffer)))
           (binding (list 'table '(quote ((key . 1))) name)))
      (should (equal (qg-elisp-generality--local-table binding "alist")
                     (list (vector 1 "literal_lookup" "table"))))
      (should-not (qg-elisp-generality--local-table binding "plist")))))
(provide 'qg-elisp-tests-generality)
;;; qg-elisp-tests-generality.el ends here
