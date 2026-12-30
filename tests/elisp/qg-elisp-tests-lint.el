;;; qg-elisp-tests-lint.el --- ERT tests for lint  -*- lexical-binding: t; -*-

;;; Commentary:
;;; Code:

(eval-and-compile
  (load (concat (file-name-directory (or load-file-name byte-compile-current-file))
                "support/qg-elisp-tests.el")
        nil t))
(require 'qg-elisp-tests-support)
(require 'qg-elisp-lint)

(ert-deftest qg-elisp-tests-lint-compile ()
  "Compile a clean and a warning fixture into a temporary directory."
  (let ((directory (qg-elisp-tests--temporary-directory))
        (output (qg-elisp-tests--temporary-directory)))
    (unwind-protect
        (progn
          (qg-elisp-tests--write
           directory "clean.el"
           (concat ";;; clean.el --- Clean fixture -*- lexical-binding: t -*-\n\n"
                   ";;; Commentary:\n"
                   ";; A clean fixture.\n\n"
                   ";;; Code:\n\n"
                   "(defun qg-elisp-tests-clean () \"Return one.\" 1)\n\n"
                   "(provide 'clean)\n"
                   ";;; clean.el ends here\n"))
          (qg-elisp-tests--write
           directory "warning.el"
           (concat ";;; warning.el --- Warning fixture -*- lexical-binding: t -*-\n\n"
                   ";;; Commentary:\n"
                   ";; A warning fixture.\n\n"
                   ";;; Code:\n\n"
                   "(defun qg-elisp-tests-warning ()"
                   " \"Return a free variable.\" qg-elisp-tests-free-variable)\n\n"
                   "(provide 'warning)\n"
                   ";;; warning.el ends here\n"))
          (let ((default-directory (file-name-as-directory directory)))
            (qg-elisp-lint--compile
             (directory-files directory nil "\\.el\\'") output
             (expand-file-name "compile.json" directory)))
          (let ((report (qg-elisp-tests--read
                         (expand-file-name "compile.json" directory))))
            (should (equal (alist-get 'mode report) "compile"))
            (should (equal (append (alist-get 'files report) nil)
                           '("clean.el" "warning.el")))
            (should (equal (append (alist-get 'failed report) nil)
                           '("warning.el")))
            (should (= (length (alist-get 'issues report)) 0)))
          (qg-elisp-tests--write
           directory "quiet.el"
           (concat ";;; quiet.el --- Warning fixture -*- lexical-binding: t -*-\n"
                   "(defun fixture-read () (with-no-warnings fixture-unknown))\n"))
          (let ((default-directory (file-name-as-directory directory)))
            (qg-elisp-lint--compile '("quiet.el") output (expand-file-name "strict.json" directory)))
          (should (equal (append (alist-get 'failed (qg-elisp-tests--read
                                                     (expand-file-name "strict.json" directory))) nil)
                         '("quiet.el")))
          (let ((default-directory (file-name-as-directory directory)))
            (qg-elisp-lint--compile '("quiet.el") output (expand-file-name "ordinary.json" directory) t))
          (should (equal (length (alist-get 'failed (qg-elisp-tests--read
                                                     (expand-file-name "ordinary.json" directory)))) 0)))
      (qg-elisp-tests--delete directory)
      (qg-elisp-tests--delete output))))

(ert-deftest qg-elisp-tests-lint-checkdoc ()
  "Report a checkdoc issue with its file, line and message."
  (let ((directory (qg-elisp-tests--temporary-directory)))
    (unwind-protect
        (progn
          (qg-elisp-tests--write
           directory "documented.el"
           (concat ";;; documented.el --- Documented fixture -*- lexical-binding: t -*-\n\n"
                   ";;; Commentary:\n"
                   ";; A documented fixture.\n\n"
                   ";;; Code:\n\n"
                   "(defun qg-elisp-tests-documented ()"
                   " \"Return one.\" 1)\n\n"
                   "(provide 'documented)\n"
                   ";;; documented.el ends here\n"))
          (qg-elisp-tests--write
           directory "undocumented.el"
           (concat ";;; undocumented.el --- Undocumented fixture"
                   " -*- lexical-binding: t -*-\n\n"
                   ";;; Commentary:\n"
                   ";; An undocumented fixture.\n\n"
                   ";;; Code:\n\n"
                   "(defun qg-elisp-tests-undocumented () 1)\n\n"
                   "(provide 'undocumented)\n"
                   ";;; undocumented.el ends here\n"))
          (let ((default-directory (file-name-as-directory directory)))
            (qg-elisp-lint--checkdoc
             '("documented.el")
             (expand-file-name "clean.json" directory)))
          (should (= (length (alist-get 'issues
                                        (qg-elisp-tests--read
                                         (expand-file-name "clean.json" directory))))
                     0))
          (let ((default-directory (file-name-as-directory directory)))
            (qg-elisp-lint--checkdoc
             '("undocumented.el")
             (expand-file-name "issues.json" directory)))
          (let* ((report (qg-elisp-tests--read
                          (expand-file-name "issues.json" directory)))
                 (issues (alist-get 'issues report))
                 (issue (aref issues 0)))
            (should (equal (alist-get 'mode report) "checkdoc"))
            (should (> (length issues) 0))
            (should (equal (alist-get 'file issue) "undocumented.el"))
            (should (> (alist-get 'line issue) 0))
            (should (stringp (alist-get 'message issue)))
            (should (string-match-p "documentation"
                                    (downcase (alist-get 'message issue))))))
      (qg-elisp-tests--delete directory))))
(provide 'qg-elisp-tests-lint)
;;; qg-elisp-tests-lint.el ends here
