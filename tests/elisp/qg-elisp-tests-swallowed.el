;;; qg-elisp-tests-swallowed.el --- ERT tests for swallowed  -*- lexical-binding: t; -*-

;;; Commentary:
;;; Code:

(eval-and-compile
  (load (concat (file-name-directory (or load-file-name byte-compile-current-file))
                "support/qg-elisp-tests.el")
        nil t))
(require 'qg-elisp-tests-support)
(require 'qg-elisp-swallowed)

(ert-deftest qg-elisp-tests-swallowed-uses-condition ()
  "Find a caught variable in nested evaluated forms."
  (should (eq (qg-elisp-swallowed--uses-condition
               '((work) (log failure)) 'failure)
              t))
  (should-not (qg-elisp-swallowed--uses-condition
               '((work) (log other)) 'failure))
  (should (eq (qg-elisp-swallowed--uses-condition
               '((let ((binding failure)) binding)) 'failure)
              t)))
(provide 'qg-elisp-tests-swallowed)
;;; qg-elisp-tests-swallowed.el ends here
