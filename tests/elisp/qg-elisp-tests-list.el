;;; qg-elisp-tests-list.el --- ERT tests for list  -*- lexical-binding: t; -*-

;;; Commentary:
;;; Code:

(eval-and-compile
  (load (concat (file-name-directory (or load-file-name byte-compile-current-file))
                "support/qg-elisp-tests.el")
        nil t))
(require 'qg-elisp-tests-support)
(require 'qg-elisp-swallowed)
(require 'qg-elisp-list)
(require 'qg-elisp-complexity)

(ert-deftest qg-elisp-list-reports-source-error-line ()
  "Report malformed and missing sources with their line through the batch reader."
  (let ((source (make-temp-file "qg-reader-source-"))
        (manifest (make-temp-file "qg-reader-manifest-")))
    (unwind-protect
        (progn
          (with-temp-file source
            (insert "(require 'fixture)\n(defun broken ("))
          (with-temp-file manifest
            (insert (json-encode (vector source (concat source "/missing")))))
          (let* ((command-line-args-left (list manifest))
                 (report (json-parse-string (with-output-to-string (qg-elisp-swallowed--main))))
                 (failure (aref (aref report 0) 2))
                 (missing (aref (aref report 1) 2)))
            (should (stringp failure))
            (should (string-match-p "line 2 at" failure))
            (should (string-match-p "reader error" failure))
            (should (stringp missing))
            (should (string-match-p "preparation error" missing))))
      (delete-file source)
      (delete-file manifest))))

(ert-deftest qg-elisp-list-reads-shorthands-and-preparation-errors ()
  "Read local symbol shorthands and locate malformed file-local preparation."
  (let ((short (make-temp-file "qg-reader-short-"))
        (broken (make-temp-file "qg-reader-shorthand-"))
        (manifest (make-temp-file "qg-reader-shorthand-manifest-")))
    (unwind-protect
        (progn
          (with-temp-file short
            (insert "(provide 'short)\n"
                    ";; Local Variables:\n"
                    ";; read-symbol-shorthands: ((\"s-\" . \"ignore-\"))\n"
                    ";; End:\n"
                    "(s-errors (work))\n"))
          (with-temp-file broken
            (insert "(provide 'broken)\n"
                    ";; Local Variables:\n"
                    ";; read-symbol-shorthands: #1=((\"s-\" . \"fixture-\"))\n"
                    ";; End:\n"))
          (with-temp-file manifest
            (insert (json-encode (vector short broken))))
          (let* ((command-line-args-left (list manifest))
                 (report (json-parse-string (with-output-to-string (qg-elisp-swallowed--main))))
                 (failure (aref (aref report 1) 2)))
            (should (equal (mapcar (lambda (row) (list (aref row 0) (aref row 1)))
                                   (aref (aref report 0) 1))
                           '((5 "ignore-errors"))))
            (should (stringp failure))
            (should (string-match-p "line 3 at" failure))
            (should (string-match-p "preparation error" failure))))
      (delete-file short)
      (delete-file broken)
      (delete-file manifest))))

(ert-deftest qg-elisp-list-masks-spaced-and-escaped-progn ()
  "Mask spaced, commented and escaped top-level progn wrappers without erasing comments."
  (let ((sample (make-temp-file "qg-reader-progn-")))
    (unwind-protect
        (progn
          (with-temp-file sample
            (insert "(\n  progn (provide 'a))\n"
                    "(; note (\n  progn ; )\n (provide 'b))\n"
                    "(\\progn (provide 'c))\n"))
          (let* ((input (qg-elisp-list-read-file sample))
                 (content (car input))
                 (forms (cadr input)))
            (should (equal content
                           (concat " \n        (provide 'a) \n"
                                   " ; note (\n        ; )\n (provide 'b) \n"
                                   "        (provide 'c) \n")))
            (should (equal (mapcar (lambda (form) (bare-symbol (car form))) forms)
                           '(provide provide provide)))))
      (delete-file sample))))

(ert-deftest qg-elisp-tests-embedded-programs ()
  "Report string literals that read as Emacs Lisp programs."
  (qg-elisp-tests--current
  (should (fboundp 'qg-elisp-list--string-values))
  (condition-case failure
      (should (= (qg-elisp-list--definition-count '(quote (defun ignored () nil))) 0))
    (error (should (equal failure "missing definition counter"))))
  (should (= (qg-elisp-list--definition-count '(defun sample () nil)) 1))
  (should (= (qg-elisp-list--definition-count
              '(progn (defun first () nil) (progn (defclass second () nil))))
             2))
  (should (= (qg-elisp-list--definition-count '(cl-defstruct sample field)) 1))
  (should (= (qg-elisp-list--definition-count '(define-global-minor-mode sample-mode sample-on)) 1))
  (should (= (qg-elisp-list--definition-count 'atom) 0))
  (should (= (qg-elisp-list--definition-count '(a . b)) 0))
  (should (= (qg-elisp-list--program-definitions "(defun sample () nil)") 1))
  (should-not (qg-elisp-list--program-definitions "not (valid"))
  (should-not (qg-elisp-list--program-definitions "#1=(defun sample () #1#)"))
  (should (= (qg-elisp-list--program-definitions "prose without definitions") 0))
  (with-temp-buffer
    (delay-mode-hooks (emacs-lisp-mode))
    (insert "\"(defun one () nil)\"\n\"prose\"\n")
    (goto-char (point-min))
    (let ((rows (qg-elisp-list--string-values)))
      (should (equal (mapcar (lambda (row) (list (aref row 0) (aref row 1)))
                             (append rows nil))
                     '((1 "(defun one () nil)") (2 "prose"))))
      (should (equal (mapcar (lambda (row)
                               (qg-elisp-list--program-definitions (aref row 1)))
                             (append rows nil))
                     '(1 0)))))
  (let ((source (make-temp-file "qg-embedded-")))
    (unwind-protect
        (progn
          (with-temp-file source
            (insert "\"(defun embedded () nil)\\n\"\n"
                    "\"(defclass Embedded () ())\"\n"
                    "\"prose\"\n"))
          (let* ((report (qg-elisp-tests--batch-report
                          (list source) #'qg-elisp-list--string-values-main))
                 (rows (aref (aref report 0) 1)))
            (should (equal (mapcar (lambda (row) (list (aref row 0) (aref row 1)))
                                   (append rows nil))
                           '((1 "(defun embedded () nil)\n")
                             (2 "(defclass Embedded () ())")
                             (3 "prose"))))
            (should (equal (mapcar (lambda (row)
                                     (qg-elisp-list--program-definitions (aref row 1)))
                                   (append rows nil))
                           '(1 1 0)))))
      (delete-file source)))))

(ert-deftest qg-elisp-tests-program-counts-and-complexity ()
  "Count program definitions and exercise the public complexity helpers."
  (qg-elisp-tests--current
  (should (fboundp 'qg-elisp-list--program-counts-main))
  (let ((directory (qg-elisp-tests--temporary-directory))
        (qg-elisp-complexity--rules qg-elisp-tests--rules))
    (unwind-protect
        (let* ((manifest (qg-elisp-tests--json-file
                          directory "texts.json"
                          (vector "(defun sample () nil)"
                                  "(defclass Sample () nil)"
                                  "plain prose")))
               (command-line-args-left (list manifest))
               (counts (json-parse-string (with-output-to-string
                                            (qg-elisp-list--program-counts-main))
                                          :array-type 'list)))
          (should (equal counts '(1 1 0)))
          (should (eq (qg-elisp-complexity-rule 'if)
                      'qg-elisp-complexity--branch))
          (qg-elisp-complexity-set-rules qg-elisp-tests--rules)
          (with-temp-buffer
            (insert "(defun sample () (if value 1 2))")
            (goto-char (point-min))
            (let* ((symbols-with-pos-enabled t)
                   (form (read-positioning-symbols (current-buffer)))
                   (end (point)))
              (goto-char end)
              (let ((row (qg-elisp-complexity-definition "sample.el" form end)))
                (should (= (alist-get 'cc row) 2))
                (should (= (alist-get 'line row) 1))))))
      (qg-elisp-tests--delete directory)))))
(provide 'qg-elisp-tests-list)
;;; qg-elisp-tests-list.el ends here
