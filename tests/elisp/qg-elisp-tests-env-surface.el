;;; qg-elisp-tests-env-surface.el --- ERT tests for env-surface  -*- lexical-binding: t; -*-

;;; Commentary:
;;; Code:

(eval-and-compile
  (load (concat (file-name-directory (or load-file-name byte-compile-current-file))
                "support/qg-elisp-tests.el")
        nil t))
(require 'qg-elisp-tests-support)
(require 'qg-env-surface)

(ert-deftest qg-env-surface-reports-reader-results ()
  "Exercise nested forms, computed names, and reader errors."
  (let ((directory (make-temp-file "qg-env-surface-" t)))
    (unwind-protect
        (let* ((default-directory (file-name-as-directory directory))
               (report (expand-file-name "result.json" directory)))
          (with-temp-file "valid.el"
            (insert "(progn\n  ;; Ignore (getenv \"COMMENT\")\n"
                    "  (getenv \"READ\")\n  (setenv key \"value\")\n"
                    "  (push \"PUSH=value\" process-environment)\n"
                    "  (copy-sequence process-environment)\n"
                    "  (with-environment-variables ((\"WITH\" \"v\") (key \"v\")) nil)\n"
                    "  #'(lambda () (getenv \"LAMBDA\"))\n"
                    "  process-environment\n  '(setenv \"QUOTED\" nil))\n"))
          (with-temp-file "broken.el" (insert "(getenv"))
          (qg-env-surface--run (directory-files directory nil "\\.el\\'") report)
          (let* ((result (qg-elisp-tests--read report))
                 (rows (alist-get 'findings result))
                 (errors (alist-get 'errors result)))
            (should (equal (mapcar (lambda (row) (alist-get 'name row)) rows)
                           '("READ" nil "PUSH" nil "WITH" nil "LAMBDA" nil)))
            (should (equal (mapcar (lambda (row) (alist-get 'line row)) rows)
                           '(3 4 5 6 7 7 8 9)))
            (should (string-match-p "broken.el" (aref errors 0)))))
      (qg-elisp-tests--delete directory))))

(ert-deftest qg-env-surface-reports-mutations-once ()
  "Inventory distinct read and write sites in the same forms."
  (should (equal (qg-env-surface--other-value-names
                  '(cons "MODE=checked" process-environment))
                 '("MODE")))
  (should (equal (qg-env-surface--other-value-names 'unknown)
                 '(nil)))
  (with-temp-buffer
    (set-syntax-table emacs-lisp-mode-syntax-table)
    (insert "(progn\n"
            "  (add-to-list 'process-environment \"ADD=1\")\n"
            "  (add-to-list 'other \"IGNORED=1\")\n"
            "  (push source process-environment)\n"
            "  (setq unrelated 0 process-environment (cons \"SET=1\" process-environment))\n"
            "  (let ((process-environment '(\"LET=1\")))\n"
            "    (member \"READ=1\" process-environment))\n"
            "  (copy-sequence initial-environment)\n"
            "  (setq process-environment (append '(\"KNOWN=1\") unknown))\n"
            "  (push (member \"NESTED=1\" process-environment) process-environment))")
    (goto-char (point-min))
    (let ((rows (qg-env-surface--read "fixture.el" nil nil)))
      (should
       (equal (mapcar (lambda (row)
                        (list (alist-get 'name row)
                              (alist-get 'line row)
                              (alist-get 'access row)))
                      rows)
              '(("ADD" 2 "write") (nil 4 "write") ("SET" 5 "write")
                ("LET" 6 "write") ("READ" 7 "read") (nil 8 "computed")
                ("KNOWN" 9 "write") (nil 9 "write")
                (nil 10 "write") ("NESTED" 10 "read")))))))

(ert-deftest qg-elisp-tests-env-surface-reference ()
  "Report each environment read from assignment names or an unknown access."
  (with-temp-buffer
    (insert "\n")
    (should (equal (qg-env-surface--reference
                    '(list "MODE=checked" "OTHER=value" process-environment)
                    "fixture.el" 1)
                   '(((name . "MODE") (path . "fixture.el") (line . 1) (access . "read")
                      (read . t))
                     ((name . "OTHER") (path . "fixture.el") (line . 1)
                      (access . "read") (read . t)))))
    (should (equal (qg-env-surface--reference 'process-environment "fixture.el" 1)
                   '(((name) (path . "fixture.el") (line . 1)
                      (access . "computed") (read . t)))))))

(ert-deftest qg-elisp-tests-env-surface-setq-values ()
  "Return process environment values assigned by a setq."
  (should (equal (qg-env-surface--setq-values
                  '(first 1 process-environment "ONE=1"
                    other 2 process-environment "TWO=2"))
                 '("ONE=1" "TWO=2")))
  (should-not (qg-env-surface--setq-values '(first 1 other 2)))
  (should-not (qg-env-surface--setq-values nil)))

(ert-deftest qg-elisp-tests-env-surface-writes ()
  "Report each literal assignment and unknown environment write."
  (with-temp-buffer
    (insert "\n")
    (should (equal (qg-env-surface--writes
                    '("MODE=checked" (cons "OTHER=value" process-environment) unknown)
                    "fixture.el" 1)
                   '(((name . "MODE") (path . "fixture.el") (line . 1) (access . "write")
                      (read . :json-false))
                     ((name . "OTHER") (path . "fixture.el") (line . 1)
                      (access . "write") (read . :json-false))
                     ((name) (path . "fixture.el") (line . 1)
                      (access . "write") (read . :json-false)))))))
(ert-deftest qg-env-surface-child-bindings-and-launches ()
  "Distinguish a launch binding from an inherited environment."
  (with-temp-buffer
    (set-syntax-table emacs-lisp-mode-syntax-table)
    (insert "(progn (let ((process-environment (cons \"MODE=1\" process-environment)))"
            " (process-lines \"env\" \"-u\" key \"worker\"))"
            " (with-environment-variables ((\"ONLY\" \"1\")) (process-lines \"worker\")))")
    (goto-char (point-min))
    (let ((rows (qg-env-surface--read "launch.el" nil nil)))
      (should (equal (mapcar (lambda (row) (or (alist-get 'words row)
                                               (list (alist-get 'access row)
                                                     (alist-get 'child row)))) rows)
                     '(("write" t) ("read" nil) ["env" "-u" nil "worker"]
                       ("write" t) ["worker"]))))))

(provide 'qg-elisp-tests-env-surface)
;;; qg-elisp-tests-env-surface.el ends here
