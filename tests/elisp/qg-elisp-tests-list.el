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

(defvar qg-elisp-tests-list--level nil
  "Level that a walked form sees.")

(defun qg-elisp-tests-list--walked (form)
  "Return each atom of the tree FORM with the level it is seen at."
  (if (atom form)
      (list (cons (symbol-name form) qg-elisp-tests-list--level))
    (let ((qg-elisp-tests-list--level (1+ qg-elisp-tests-list--level)))
      (mapcan (lambda (part) (qg-elisp-walk-later #'qg-elisp-tests-list--walked part)) form))))

(defun qg-elisp-tests-list--nested (depth)
  "Return a list nested DEPTH levels deep."
  (let (form)
    (dotimes (_ depth form)
      (setq form (list form)))))

(ert-deftest qg-elisp-walk-keeps-order-and-scope-at-any-depth ()
  "Return rows in source order with the bindings of the form that postponed them."
  (let ((qg-elisp-walk--scope nil)
        (qg-elisp-tests-list--level 0))
    (qg-elisp-tests--outcome #'qg-elisp-walk-keep 'qg-elisp-tests-list--level)
    (should (equal (qg-elisp-tests--outcome
                    #'qg-elisp-walk-rows #'qg-elisp-tests-list--walked '(a (b (c) d) e))
                   '(("a" . 1) ("b" . 2) ("c" . 3) ("d" . 2) ("e" . 1))))
    (should (equal (qg-elisp-tests--outcome
                    #'qg-elisp-walk-rows #'qg-elisp-tests-list--walked (qg-elisp-tests-list--nested 5000))
                   '(("nil" . 5000))))
    (should (= qg-elisp-tests-list--level 0))))

(defun qg-elisp-tests-list--sum (form)
  "Return the sum of the numbers in the tree FORM as one row."
  (if (numberp form)
      (list form)
    (qg-elisp-walk-gather
     (mapcar (lambda (part) (qg-elisp-walk-later #'qg-elisp-tests-list--sum part)) form)
     (lambda (groups) (list (apply #'+ (apply #'append groups)))))))

(ert-deftest qg-elisp-walk-gathers-parts-and-contains-odd-shapes ()
  "Combine finished parts, drop a form of the wrong shape and raise other errors."
  (should (equal (qg-elisp-tests--outcome #'qg-elisp-walk-rows #'qg-elisp-tests-list--sum '(1 (2 (3)) 4))
                 '(10)))
  (should (equal (qg-elisp-tests--outcome #'qg-elisp-walk-rows #'qg-elisp-tests-list--sum '(1 (2 . odd) 4))
                 '(5)))
  (should (equal (qg-elisp-tests--outcome #'qg-elisp-walk-rows (lambda () (error "Broken reader")))
                 "Broken reader")))

(ert-deftest qg-elisp-walk-prints-as-the-printer-does ()
  "Print every shape as the printer does and lists deeper than it can print."
  (dolist (form (list 'plain "te\nxt" nil [] '[a "" (b . c)] '(a . b) '(quote . b) '(quote a b)
                      '('a #'b `(c ,d ,@e (f . ,g)) \, (\, a)) (record 'sample 1 '(two))))
    (should (equal (qg-elisp-tests--outcome #'qg-elisp-walk-print form) (prin1-to-string form))))
  (should (equal (qg-elisp-tests--outcome #'qg-elisp-walk-print (qg-elisp-tests-list--nested 2000))
                 (concat (make-string 1999 ?\() "(nil)" (make-string 1999 ?\))))))

(defun qg-elisp-tests-list--source-read (text)
  "Return the decoded text and the bare forms of the source TEXT."
  (let ((directory (qg-elisp-tests--temporary-directory)))
    (unwind-protect
        (pcase (qg-elisp-list-read-file (qg-elisp-tests--write directory "sample.el" text))
          (`((reader-error ,line ,stage . ,_)) (list line stage))
          (`(,content ,forms) (list content (mapcar #'prin1-to-string forms))))
      (qg-elisp-tests--delete directory))))

(defvar qg-elisp-list--read-forms)
(declare-function qg-elisp-list--code-forms "qg-elisp-list" ())

(ert-deftest qg-elisp-list-code-keeps-returned-and-quoted-strings ()
  "Read code without documentation, retaining literal data and string results."
  (let* ((qg-elisp-list--read-forms #'qg-elisp-list--code-forms)
         (input (concat
                 ";; comment\n(defun sample (x) \"Doc\" x)\n"
                 "(defvar sample-var 1 \"Doc\")\n"
                 "(defvar-keymap sample-map :doc \"Doc\" \"a\" #'ignore)\n"
                 "(cl-defmethod sample-m :extra \"tag\" (x) \"Doc\" x)\n"
                 "(defun sample-ret () \"keep\")\n"
                 "(defalias 'sample-alias #'sample-ret \"Doc\")\n"
                 "(defclass sample-class () () \"Doc\")\n"
                 "(setq sample-fn (lambda (x) \"Doc\" x))\n"
                 "(defgroup sample nil \"Doc\")\n"
                 "(defconst sample-q '((defun data () \"keep\" 1) . [1 #1=(a) #1#]))\n")))
    (should (equal (cadr (qg-elisp-tests-list--source-read input))
                   (list (prin1-to-string
                          (concat "((defun sample (x) x) (defvar sample-var 1) "
                                  "(defvar-keymap sample-map \"a\" #'ignore) "
                                  "(cl-defmethod sample-m :extra \"tag\" (x) x) "
                                  "(defun sample-ret nil \"keep\") (defalias 'sample-alias #'sample-ret) "
                                  "(defclass sample-class nil nil) (setq sample-fn (lambda (x) x)) "
                                  "(defgroup sample nil) "
                                  "(defconst sample-q '((defun data nil \"keep\" 1) . [1 #1=(a) #1#])))")))))))

(ert-deftest qg-elisp-list-reads-shared-structure-and-character-literals ()
  "Read labels as plain data of the same width and locate an undefined label."
  (let ((print-symbols-bare t))
    (should (equal (qg-elisp-tests-list--source-read "(use '(#1=(a b) #1#))\n")
                   '("(use '(   (a b) \\# ))\n" ("(use '((a b) \\#))"))))
    (should (equal (qg-elisp-tests-list--source-read "(progn (use ?\" ?) ?() (use))\n")
                   (list "       (use ?\" ?) ?() (use) \n"
                         (list (format "(use %d %d %d)" ?\" ?\) ?\() "(use)"))))
    (should (equal (qg-elisp-tests-list--source-read "#!/usr/bin/emacs --script\n(progn (use))\n")
                   '("#!/usr/bin/emacs --script\n       (use) \n" ("(use)"))))
    (should (equal (qg-elisp-tests-list--source-read "(use)\n'(#1=(a) #2#)\n") '(2 "reader")))))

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
  (should (equal (qg-elisp-list--program-definitions "#1=(defun sample () #1#)") 1))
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
