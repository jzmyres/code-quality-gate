;;; qg-elisp-tests-complexity.el --- ERT tests for complexity  -*- lexical-binding: t; -*-

;;; Commentary:
;;; Code:

(eval-and-compile
  (load (concat (file-name-directory (or load-file-name byte-compile-current-file))
                "support/qg-elisp-tests.el")
        nil t))
(require 'qg-elisp-tests-support)
(require 'qg-elisp-complexity)

(ert-deftest qg-elisp-tests-complexity-rule-families ()
  "Score every complexity rule family on forms given as data."
  (dolist (case qg-elisp-tests--complexity-cases)
    (should (= (qg-elisp-complexity--decisions (car case)) (cdr case))))
  (let ((qg-elisp-complexity--rules '((catch_all nil))))
    (should (= (qg-elisp-complexity--clauses nil) 0)))
  (should-not (qg-elisp-complexity--rule 'no-such-rule))
  (should (eq (qg-elisp-complexity--rule 'if)
              'qg-elisp-complexity--branch))
  (should (eq (qg-elisp-complexity--rule 'and)
              'qg-elisp-complexity--operands))
  (dolist (entry '((if-let . qg-elisp-complexity--bindings)
                   (cond . qg-elisp-complexity--cond)
                   (condition-case . qg-elisp-complexity--handlers)
                   (pcase . qg-elisp-complexity--case)
                   (cl-loop . qg-elisp-complexity--loop)))
    (should (eq (qg-elisp-complexity--rule (car entry)) (cdr entry)))))

(ert-deftest qg-elisp-tests-complexity-file ()
  "Read definitions from a file and write their complexities."
  (let ((directory (qg-elisp-tests--temporary-directory)))
    (unwind-protect
        (progn
          (qg-elisp-tests--write
           directory "module.el"
           (concat ";;; module.el -*- lexical-binding: t -*-\n"
                   "(defvar qg-elisp-tests-ignored nil)\n"
                   "(defun qg-elisp-tests-first (x) (if x 1 2))\n"
                   "(defun qg-elisp-tests-second (x) (cond (x 1) (t 0)))\n"))
          (qg-elisp-complexity--run
           (file-name-as-directory directory) '("module.el")
           (expand-file-name "result.json" directory))
          (let* ((report (qg-elisp-tests--read
                          (expand-file-name "result.json" directory)))
                 (first (qg-elisp-tests--entry report "qg-elisp-tests-first"))
                 (second (qg-elisp-tests--entry report "qg-elisp-tests-second")))
            (should (= (length (alist-get 'definitions report)) 2))
            (should (equal (alist-get 'file first) "module.el"))
            (should (= (alist-get 'cc first) 2))
            (should (= (alist-get 'cc second) 2))
            (should (> (alist-get 'line first) 0))))
      (qg-elisp-tests--delete directory))))

(ert-deftest qg-elisp-tests-complexity-nested-functions ()
  "Read nested, anonymous and array-named functions from one file."
  (let ((directory (qg-elisp-tests--temporary-directory)))
    (unwind-protect
        (progn
          (qg-elisp-tests--write
           directory "nested.el"
           (concat
            "(defun nested-outer (x)\n"
            "  (cl-labels ((inner () (if x 1 2))) #'inner))\n"
            "(defun two-locals ()\n"
            "  (cl-labels ((inner () 1)) #'inner)\n"
            "  (cl-labels ((inner () 2)) #'inner))\n"
            "(defun colon-outer ()\n"
            "  (cl-labels ((inner:part () 1)) #'inner:part))\n"
            "(defun with-lambda () (lambda (v) (when v v)))\n"
            "(defun with-quote () '(lambda (v) v))\n"
            "(defun with-unquote () `((lambda () 1) ,(lambda (v) v)))\n"
            "(defun with-hash-quote () #'(lambda (v) v))\n"
            "(defun with-dotted () `(a . ,(lambda (v) v)))\n"
            "(defun \\[bracket () 1)\n"
            "(defun colon:name () 1)\n"))
          (qg-elisp-complexity--run
           (file-name-as-directory directory) '("nested.el")
           (expand-file-name "result.json" directory))
          (let* ((report (qg-elisp-tests--read (expand-file-name "result.json" directory)))
                 (definitions (append (alist-get 'definitions report) nil))
                 (identities (mapcar (lambda (item) (alist-get 'identity item)) definitions)))
            (should (equal (mapcar #'json-encode identities)
                           '("[\"nested-outer\"]" "[\"nested-outer\",[\"inner\",1]]"
                             "[\"two-locals\"]" "[\"two-locals\",[\"inner\",1]]"
                             "[\"two-locals\",[\"inner\",2]]"
                             "[\"colon-outer\"]" "[\"colon-outer\",[\"inner:part\",1]]"
                             "[\"with-lambda\"]" "[\"with-lambda\",[null,1]]"
                             "[\"with-quote\"]" "[\"with-unquote\"]" "[\"with-unquote\",[null,1]]"
                             "[\"with-hash-quote\"]" "[\"with-hash-quote\",[null,1]]"
                             "[\"with-dotted\"]" "[\"with-dotted\",[null,1]]"
                             "[\"[bracket\"]" "[\"colon:name\"]")))))
        (qg-elisp-tests--delete directory))))

(ert-deftest qg-elisp-tests-complexity-error-document ()
  "Write the complexity error document when a file cannot be read."
  (let* ((outcome (qg-elisp-tests--error-document
                   (lambda (directory result)
                     (qg-elisp-tests--write directory "broken.el"
                                            "(defun unfinished (\n")
                     (qg-elisp-complexity--run
                      (file-name-as-directory directory) '("broken.el") result))))
         (killed (car outcome))
         (report (cdr outcome)))
    (should (= killed 1))
    (should (stringp (alist-get 'error report)))
    (should (string-match-p "broken.el" (alist-get 'error report)))
    (should-not (alist-get 'definitions report))))
(provide 'qg-elisp-tests-complexity)
;;; qg-elisp-tests-complexity.el ends here
