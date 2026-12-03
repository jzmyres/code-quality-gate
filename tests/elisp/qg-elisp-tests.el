;;; qg-elisp-tests.el --- ERT suite for the gate's Emacs Lisp helpers  -*- lexical-binding: t; -*-

;;; Commentary:

;;; Code:

(require 'cl-lib)
(require 'ert)
(require 'json)
(require 'qg-elisp-child)
(require 'qg-elisp-complexity)
(require 'qg-elisp-list)
(require 'qg-elisp-lint)
(require 'qg-elisp-mutation)
(require 'qg-elisp-numeric)
(require 'qg-elisp-shape)
(require 'qg-elisp-swallowed)
(require 'qg-env-surface)

(declare-function qg-elisp-surface-owner-main "qg-elisp-surface-owner" ())

(defconst qg-elisp-tests--rules
  '((branch if when unless while dolist dotimes cl-dolist cl-dotimes cl-do cl-do*
            dolist-with-progress-reporter ignore-errors bound-and-true-p)
    (operands and or)
    (cond cond)
    (bindings if-let if-let* when-let when-let* and-let*)
    (handlers condition-case condition-case-unless-debug)
    (case pcase pcase-exhaustive cl-case cl-ecase cl-typecase)
    (loop cl-loop)
    (loop_clauses when if unless while until always never thereis)
    (catch_all t _ otherwise))
  "Emacs Lisp default rules supplied as test data.")

(setq qg-elisp-complexity--rules qg-elisp-tests--rules)

(defconst qg-elisp-tests--complexity-cases
  '(((if x 1 2) . 1)
    ((when x 1) . 1)
    ((unless x 1) . 1)
    ((while x 1) . 1)
    ((dolist (v nil) v) . 1)
    ((dotimes (v 0) v) . 1)
    ((cl-dolist (v nil) v) . 1)
    ((cl-dotimes (v 0) v) . 1)
    ((cl-do ((v 0)) ((> v 0)) v) . 1)
    ((cl-do* ((v 0)) ((> v 0)) v) . 1)
    ((dolist-with-progress-reporter (v nil "fixture") v) . 1)
    ((ignore-errors x) . 1)
    ((bound-and-true-p x) . 1)
    ((and a b c) . 2)
    ((or a b) . 1)
    ((cond (a 1) (b 2) (t 3)) . 2)
    ((cond (a 1) (otherwise 2)) . 1)
    ((if-let ((a x) (b y)) a b) . 2)
    ((if-let* ((a x) (b y)) a b) . 2)
    ((when-let ((a x)) a) . 1)
    ((when-let* ((a x)) a) . 1)
    ((and-let* ((a x) (b y)) a) . 2)
    ((condition-case e (if x 1 2) (error e) (quit e)) . 3)
    ((condition-case-unless-debug e x (error e)) . 1)
    ((pcase x ('a 1) (_ 0)) . 1)
    ((pcase-exhaustive x ('a 1) (_ 0)) . 1)
    ((cl-case x (a 1) (otherwise 0)) . 1)
    ((cl-ecase x (a 1) (b 2)) . 2)
    ((cl-typecase x (integer 1) (t 0)) . 1)
    ((cl-loop for v in x when v collect v) . 2)
    ((cl-loop for v in x when v collect v if v collect v while v until nil
              always v never nil thereis v) . 8)
    ((quote (if x 1 2)) . 0)
    ((list '(if x 1 2)) . 0)
    ((if (and a b) 1 2) . 2)
    ((when (or a b) a) . 2))
  "Each complexity rule family as a form and the decisions it adds.")

(defun qg-elisp-tests--temporary-directory ()
  "Create and return a temporary directory."
  (make-temp-file "qg-elisp-tests-" t))

(defun qg-elisp-tests--write (directory name contents)
  "Write CONTENTS to NAME in DIRECTORY and return the file name."
  (let ((file (expand-file-name name directory)))
    (make-directory (file-name-directory file) t)
    (with-temp-file file
      (insert contents))
    file))

(defun qg-elisp-tests--read (file)
  "Read JSON FILE and return its value."
  (json-read-file file))

(defun qg-elisp-tests--delete (directory)
  "Delete DIRECTORY and its contents."
  (delete-directory directory t))

(defun qg-elisp-tests--entry (report name)
  "Return REPORT's definition entry named NAME, or nil."
  (cl-find name (append (alist-get 'definitions report) nil)
           :key (lambda (item) (alist-get 'name item))
           :test #'equal))

(ert-deftest qg-elisp-tests-complexity-rule-families ()
  "Score every complexity rule family on forms given as data."
  (dolist (case qg-elisp-tests--complexity-cases)
    (should (= (qg-elisp-complexity--decisions (car case)) (cdr case))))
  (let ((qg-elisp-complexity--rules '((catch_all nil))))
    (should (= (qg-elisp-complexity--clauses nil) 0)))
  (should-not (qg-elisp-complexity-rule 'no-such-rule))
  (should (eq (qg-elisp-complexity-rule 'if)
              'qg-elisp-complexity--branch))
  (should (eq (qg-elisp-complexity-rule 'and)
              'qg-elisp-complexity--operands))
  (dolist (entry '((if-let . qg-elisp-complexity--bindings)
                   (cond . qg-elisp-complexity--cond)
                   (condition-case . qg-elisp-complexity--handlers)
                   (pcase . qg-elisp-complexity--case)
                   (cl-loop . qg-elisp-complexity--loop)))
    (should (eq (qg-elisp-complexity-rule (car entry)) (cdr entry)))))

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
          (qg-elisp-complexity-run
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

(ert-deftest qg-elisp-tests-complexity-error-document ()
  "Write the complexity error document when a file cannot be read."
  (let ((directory (qg-elisp-tests--temporary-directory))
        (killed nil))
    (unwind-protect
        (progn
          (qg-elisp-tests--write directory "broken.el"
                                 "(defun unfinished (\n")
          (cl-letf (((symbol-function 'kill-emacs)
                     (lambda (&optional code) (setq killed code))))
            (qg-elisp-complexity-run
             (file-name-as-directory directory) '("broken.el")
             (expand-file-name "result.json" directory)))
          (let ((report (qg-elisp-tests--read
                         (expand-file-name "result.json" directory))))
            (should (= killed 1))
            (should (stringp (alist-get 'error report)))
            (should (string-match-p "broken.el" (alist-get 'error report)))
            (should-not (alist-get 'definitions report))))
      (qg-elisp-tests--delete directory))))

(defun qg-elisp-tests--enter-fixture (name args body)
  "Run NAME with ARGS and keep its Edebug hooks active in BODY.
The outer coverage run installs its own hooks when entering the fixture's
instrumented entry hook.  Restore the fixture's hooks for its body."
  (let ((before (symbol-function 'edebug-before))
        (after (symbol-function 'edebug-after)))
    (qg-elisp-child--enter
     name args (lambda ()
                 (cl-letf (((symbol-function 'edebug-before) before)
                           ((symbol-function 'edebug-after) after))
                   (funcall body))))))

(ert-deftest qg-elisp-tests-child-stop-points ()
  "Instrument a fixture and count its stop points directly."
  (let ((directory (qg-elisp-tests--temporary-directory)))
    (unwind-protect
        (progn
          (qg-elisp-tests--write
           directory "module.el"
           (concat ";;; module.el -*- lexical-binding: t -*-\n"
                   "(defun qg-elisp-tests-fixture (value) (if value 1 2))\n"
                   "(provide 'qg-elisp-tests-fixture)\n"))
          (let* ((root (file-name-as-directory directory))
                 (names (qg-elisp-child--instrument root '("module.el")))
                 (definition (cl-find 'qg-elisp-tests-fixture names :key #'car)))
            (should definition)
            (should (eq (get 'qg-elisp-tests-fixture 'edebug-behavior)
                        'qg-elisp-child))
            (should (> (length (nth 2 definition)) 0))
            (let ((fixture (symbol-function (car definition)))
                  (edebug-behavior-alist
                   (cons '(qg-elisp-child qg-elisp-tests--enter-fixture
                                          qg-elisp-child--before qg-elisp-child--after)
                         edebug-behavior-alist)))
              (should (= (funcall fixture t) 1))
              (should (= (funcall fixture nil) 2)))
            (let ((json (qg-elisp-child--definition root definition)))
              (should (equal (alist-get 'symbol json)
                             "qg-elisp-tests-fixture"))
              (should (equal (alist-get 'file json) "module.el"))
              (should (> (alist-get 'position json) 0))
              (should (> (alist-get 'stop_points json) 0))
              (should (> (alist-get 'reached json) 0)))))
      (qg-elisp-tests--delete directory))))

(ert-deftest qg-elisp-tests-child-instrument-error ()
  "Name the file that fails instrumentation."
  (let ((directory (qg-elisp-tests--temporary-directory)))
    (unwind-protect
        (progn
          (qg-elisp-tests--write
           directory "broken.el"
           (concat ";;; broken.el -*- lexical-binding: t -*-\n"
                   "(error \"fixture module failed\")\n"))
          (let ((failure (should-error
                          (qg-elisp-child--instrument
                           (file-name-as-directory directory) '("broken.el")))))
            (should (string-match-p "broken.el" (error-message-string failure)))
            (should (string-match-p "fixture module failed"
                                    (error-message-string failure)))))
      (qg-elisp-tests--delete directory))))

(ert-deftest qg-elisp-tests-child-run-tests ()
  "Intercept exactly one ERT batch call and report its statistics.
This suite exercises the complexity, child and lint helpers in one
batch process.  Tests call the loaded definitions to preserve the
gate's instrumentation."
  (let* ((first (make-ert-test :name 'first :body #'ignore))
         (second (make-ert-test :name 'second :body #'ignore))
         (positions (qg-elisp-child--positions (list first second)))
         (qg-elisp-child--assignment (list positions 1 2)))
    (should (qg-elisp-child--assigned-p second))
    (should-not (qg-elisp-child--assigned-p first))
    (should-not (qg-elisp-child--assigned-p
                 (make-ert-test :name 'outside :body #'ignore))))
  (let ((directory (qg-elisp-tests--temporary-directory)))
    (unwind-protect
        (progn
          (qg-elisp-tests--write
           directory "suite.el"
           (concat "(require 'ert)\n"
                   "(ert-deftest qg-elisp-tests-nested-passing () (should t))\n"
                   "(ert-run-tests-batch-and-exit"
                   " \"qg-elisp-tests-nested-passing\")\n"))
          (let ((stats (qg-elisp-child--run-tests directory "suite.el")))
            (should (= (ert-stats-total stats) 1))
            (should (= (ert-stats-completed-expected stats) 1))
            (should (= (ert-stats-completed-unexpected stats) 0)))
          (qg-elisp-tests--write
           directory "twice.el"
           (concat "(require 'ert)\n"
                   "(ert-run-tests-batch-and-exit"
                   " \"qg-elisp-tests-nested-twice\")\n"
                   "(ert-run-tests-batch-and-exit"
                   " \"qg-elisp-tests-nested-twice\")\n"))
          (let ((failure (should-error
                          (qg-elisp-child--run-tests directory "twice.el"))))
            (should (string-match-p "more than once"
                                    (error-message-string failure))))
          (qg-elisp-tests--write directory "none.el"
                                 "(require 'ert)\n(message \"none\")\n")
          (let ((failure (should-error
                          (qg-elisp-child--run-tests directory "none.el"))))
            (should (string-match-p "called 0 times"
                                    (error-message-string failure)))))
      (qg-elisp-tests--delete directory))))

(ert-deftest qg-elisp-tests-child-results ()
  "Describe both unexpected ERT outcomes with their native types and conditions."
  (let ((directory (qg-elisp-tests--temporary-directory)))
    (unwind-protect
        (progn
          (qg-elisp-tests--write
           directory "failing.el"
           (concat "(require 'ert)\n"
                   "(ert-deftest qg-elisp-tests-nested-failing-broken ()"
                   " (should (= 1 2)))\n"
                   "(ert-deftest qg-elisp-tests-nested-failing-surprising ()"
                   " :expected-result :failed (should t))\n"
                   "(ert-run-tests-batch-and-exit"
                   " \"qg-elisp-tests-nested-failing\")\n"))
          (let* ((stats (qg-elisp-child--run-tests directory "failing.el"))
                 (report (qg-elisp-child--test-results stats))
                 (rows (alist-get 'test_results report))
                 (broken (aref rows 0))
                 (surprising (aref rows 1)))
            (should (equal (alist-get 'selected_ids report)
                           ["qg-elisp-tests-nested-failing-broken"
                            "qg-elisp-tests-nested-failing-surprising"]))
            (should (equal (alist-get 'outcome broken) "ert-test-failed"))
            (should (equal (alist-get 'outcome surprising) "ert-test-passed"))
            (dolist (row (append rows nil))
              (should (eq (alist-get 'expected row) :json-false))
              (should (stringp (alist-get 'condition row))))))
      (qg-elisp-tests--delete directory))))

(ert-deftest qg-elisp-tests-child-result-document ()
  "Write the child result document for a passing fixture suite."
  (let ((directory (qg-elisp-tests--temporary-directory)))
    (unwind-protect
        (progn
          (qg-elisp-tests--write
           directory "module.el"
           (concat ";;; module.el -*- lexical-binding: t -*-\n"
                   "(defun qg-elisp-tests-fixture (value) (if value 1 2))\n"
                   "(provide 'qg-elisp-tests-fixture)\n"))
          (let ((suite (qg-elisp-tests--write
                        directory "suite.el"
                        (concat "(require 'ert)\n"
                                "(ert-deftest qg-elisp-tests-nested-result ()"
                                " (should (= (qg-elisp-tests-fixture t) 1)))\n"
                                "(ert-run-tests-batch-and-exit"
                                " \"qg-elisp-tests-nested-result\")\n"))))
            (qg-elisp-child-run
             (file-name-as-directory directory) '("module.el")
             (file-relative-name suite directory)
             (expand-file-name "result.json" directory)))
          (let* ((report (qg-elisp-tests--read
                          (expand-file-name "result.json" directory)))
                 (entry (cl-find "qg-elisp-tests-fixture"
                                 (append (alist-get 'definitions report) nil)
                                 :key (lambda (item) (alist-get 'symbol item))
                                 :test #'equal)))
            (should (stringp (alist-get 'emacs_version report)))
            (should (= (alist-get 'selected report) 1))
            (should (= (alist-get 'passed report) 1))
            (should (= (alist-get 'failed report) 0))
            (should (equal (alist-get 'selected_ids report) ["qg-elisp-tests-nested-result"]))
            (should (equal (alist-get 'outcome (aref (alist-get 'test_results report) 0))
                           "ert-test-passed"))
            (should (equal (alist-get 'file entry) "module.el"))
            (should (> (alist-get 'stop_points entry) 0))))
      (qg-elisp-tests--delete directory))))

(ert-deftest qg-elisp-tests-child-error-document ()
  "Write the child error document when a fixture module fails."
  (let ((directory (qg-elisp-tests--temporary-directory))
        (killed nil))
    (unwind-protect
        (progn
          (qg-elisp-tests--write
           directory "broken.el"
           (concat ";;; broken.el -*- lexical-binding: t -*-\n"
                   "(error \"fixture module failed\")\n"))
          (cl-letf (((symbol-function 'kill-emacs)
                     (lambda (&optional code) (setq killed code))))
            (qg-elisp-child-run
             (file-name-as-directory directory) '("broken.el") "suite.el"
             (expand-file-name "result.json" directory)))
          (let ((report (qg-elisp-tests--read
                         (expand-file-name "result.json" directory))))
            (should (= killed 1))
            (should (stringp (alist-get 'error report)))
            (should (string-match-p "fixture module failed"
                                    (alist-get 'error report)))))
      (qg-elisp-tests--delete directory))))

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
            (qg-elisp-lint-compile
             (directory-files directory nil "\\.el\\'") output
             (expand-file-name "compile.json" directory)))
          (let ((report (qg-elisp-tests--read
                         (expand-file-name "compile.json" directory))))
            (should (equal (alist-get 'mode report) "compile"))
            (should (equal (append (alist-get 'files report) nil)
                           '("clean.el" "warning.el")))
            (should (equal (append (alist-get 'failed report) nil)
                           '("warning.el")))
            (should (= (length (alist-get 'issues report)) 0))))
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
            (qg-elisp-lint-checkdoc
             '("documented.el")
             (expand-file-name "clean.json" directory)))
          (should (= (length (alist-get 'issues
                                        (qg-elisp-tests--read
                                         (expand-file-name "clean.json" directory))))
                     0))
          (let ((default-directory (file-name-as-directory directory)))
            (qg-elisp-lint-checkdoc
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

(ert-deftest qg-elisp-tests-numeric-literal-positions ()
  "Exercise constant exemptions and literal positions in the batch reader."
  (let ((directory (make-temp-file "qg-elisp-numeric-" t)))
    (unwind-protect
        (let ((default-directory (file-name-as-directory directory))
              (command-line-args-left '("sources.json")))
          (with-temp-file "sources.json" (insert "[\"sample.el\"]"))
          (with-temp-file "sample.el"
            (insert "(defconst sample-limit 7)\n"
                    "(defcustom sample-step (- 7) \"7\")\n"
                    "(list \"7\" ?7 '(1 . 7) [#x7]) ; 7\n"
                    "(nth 2 x)\n"
                    "(defconst my-pair '(3 4))\n"
                    "(sleep-for 5)\n"
                    "(list (nthcdr 6 x) (aref x 7) (elt x 8))\n"
                    "(list '(nth 9 x) (nth (+ 10 1) x) (elt 11 2))\n"))
          (should (equal
                   (json-parse-string (with-output-to-string (qg-elisp-numeric-main))
                                      :array-type 'list :null-object nil)
                   '(("sample.el" ((3 "1" "1") (3 "7" "7") (3 "#x7" "7")
                                   (6 "5" "5") (8 "9" "9") (8 "10" "10")
                                   (8 "1" "1") (8 "11" "11")) nil)))))
      (qg-elisp-tests--delete directory))))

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
          (qg-env-surface-run (directory-files directory nil "\\.el\\'") report)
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
              '(("ADD" 2 "write") (nil 4 "computed") ("SET" 5 "write")
                ("LET" 6 "write") ("READ" 7 "read") (nil 8 "computed")
                ("KNOWN" 9 "write") (nil 9 "computed")
                (nil 10 "computed") ("NESTED" 10 "read")))))))

(ert-deftest qg-elisp-shape-visits-symbols-in-data ()
  (let* ((symbols-with-pos-enabled t)
         (form (read-positioning-symbols
                (concat "[(defun owner () '(key . callback)) callback \"callback\" "
                        "#s(fixture callback) #s(hash-table data (key callback))]")))
         (definitions (make-hash-table :test 'eq))
         sites)
    (puthash (aref form 0) "owner" definitions)
    (qg-elisp-list-map-symbols
     form definitions
     (lambda (symbol enclosing)
       (when (eq symbol 'callback)
         (push enclosing sites))))
    (should (equal (nreverse sites) '(("owner") nil nil nil)))))

(declare-function qg-elisp-variant-rows "qg-elisp-variant" (owner-reader forms))

(ert-deftest qg-elisp-variant-locates-vocabulary-literals ()
  "Locate operands in positioned forms and exclude the declaring expression and docstring."
  (should (require 'qg-elisp-variant nil t))
  (with-temp-buffer
    (set-syntax-table emacs-lisp-mode-syntax-table)
    (insert "(defconst variants '(\n"
            "  (\"alpha\" . \"alpha\") (\"beta\" . 2)))\n"
            "(defcustom preferred\n"
            "  \"alpha\" \"Supplier to use.\")\n"
            "(cl-defun dispatch (&optional (kind \"alpha\"))\n"
            "  \"alpha\"\n"
            "  (let ((mode \"alpha\"))\n"
            "    (cond ((equal kind\n"
            "                  \"alpha\") (send \"alpha\"))))\n"
            "  (cl-case kind ((\"alpha\" \"beta\") (send \"tail\")))\n"
            "  (pcase kind ((or \"alpha\" \"beta\") (list '((\"alpha\" . 1)))))\n"
            "  (condition-case nil (send \"payload\") (error (send \"recovery\")))\n"
            "  (funcall #'(lambda () (send \"scoped\")))\n"
            "  \`((\"alpha\" . ,(send \"quasi\")))\n"
            "  (assq kind variants)\n"
            "  ((lambda () (send \"inline\"))))\n")
    (goto-char (point-min))
    (let (forms)
      (dotimes (_ 3)
        (push (read (current-buffer)) forms))
      (cl-letf (((symbol-function 'qg-variant-atom)
                 (lambda (form) (and (stringp form) form)))
                ((symbol-function 'qg-variant-literal)
                 (lambda (form) (and (stringp form) form)))
                ((symbol-function 'qg-variant-table)
                 (lambda (form) (when (consp form) ["alpha" "beta"]))))
        (should (equal (qg-elisp-variant-rows #'ignore (nreverse forms))
                       [[4 "alpha" nil] [5 "alpha" nil] [9 "alpha" "equal"] [9 "alpha" "send"]
                        [10 "alpha" nil] [10 "beta" nil] [10 "tail" "send"] [11 "alpha" nil]
                        [11 "beta" nil] [11 "alpha" nil] [12 "payload" "send"] [12 "recovery" "send"]
                        [13 "scoped" "send"] [14 "alpha" nil] [14 "quasi" "send"] [16 "inline" "send"]
                        ["dispatch" ["kind" "variants"]]]))))))

(defun qg-elisp-tests--mutation-edits (reader &rest source)
  "Call READER on a definition composed of SOURCE fragments."
  (with-temp-buffer
    (emacs-lisp-mode)
    (apply #'insert source)
    (goto-char (point-min))
    (let* ((symbols-with-pos-enabled t)
           (form (read-positioning-symbols (current-buffer))))
      (funcall reader (car form)))))

(defun qg-elisp-tests--mutation-replacements (edits)
  "Read the operator and replacement text from mutation EDITS."
  (mapcar (lambda (edit) (list (aref edit 4) (aref edit 5))) edits))

(ert-deftest qg-elisp-mutation-spells-operators-with-original-spans ()
  (let ((edits (qg-elisp-tests--mutation-edits
                #'qg-elisp-mutation-definition
                "(defun example (item)\n"
                "  \"Café.\"\n"
                "  (let ((value -2))\n"
                "    (list (< item value) (<= item value) (> item value) (>= item value)\n"
                "          (= item value) (/= item value) (eq item value) (not (eq item value))\n"
                "          (and item value) (or item value) (not item) '(not 7))\n"
                "    (if item t nil)))\n")))
    (should (equal
             (qg-elisp-tests--mutation-replacements edits)
             '(("n+1" "-1") ("<=" "<=") ("<" "<") (">=" ">=") (">" ">")
               ("/=" "/=") ("=" "=") ("not eq" "(not (eq item value))") ("eq" "(eq item value)")
               ("or" "or") ("and" "and") ("drop not" "item") ("nil" "nil") ("t" "t"))))
    (should (equal (car edits) [3 15 3 17 "n+1" "-1"]))))

(ert-deftest qg-elisp-mutation-walks-executable-forms-and-returned-values ()
  (let ((edits (qg-elisp-tests--mutation-edits
                #'qg-elisp-mutation-definition
                "(defun example (name)\n"
                "  (identity 4)\n"
                "  (setq other t temp 8)\n"
                "  (when name nil)\n"
                "  (unless name (not (not name)))\n"
                "  (function (lambda () 9))\n"
                "  (defun nested () 10)\n"
                "  (let* ((saved 6))\n"
                "    (progn (list nil) (cond (name (setq other nil temp t)) (t name)))))\n")))
    (should (equal (qg-elisp-tests--mutation-replacements edits)
                   '(("n+1" "5") ("n+1" "9") ("drop not" "(not name)")
                     ("drop not" "name") ("n+1" "7") ("nil" "nil"))))))

(ert-deftest qg-elisp-mutation-does-not-treat-atoms-and-improper-lists-as-calls ()
  (let ((edits (qg-elisp-tests--mutation-edits
                #'qg-elisp-mutation-definition
                "(defun example ()\n"
                "  (let ((plain) spread) (a . b))\n"
                "  (not (eq 2 3))\n"
                "  ())\n")))
    (should (equal (qg-elisp-tests--mutation-replacements edits)
                   '(("eq" "(eq 2 3)") ("n+1" "3") ("n+1" "4"))))))

(ert-deftest qg-elisp-binding-body-retains-the-first-statement ()
  (should (equal (qg-elisp-swallowed-binding-body '(shadow ((name 1)) (first) (second)))
                 '(1 (first) (second)))))

(ert-deftest qg-elisp-generality-selects-the-special-form-reader ()
  (should (eq (qg-elisp-generality-form-reader 'function) #'ignore))
  (should (eq (qg-elisp-generality-form-reader 'cond) #'qg-elisp-generality-cond-body))
  (should-not (qg-elisp-generality-form-reader 'identity)))

(ert-deftest qg-elisp-surface-owner-locates-literal-operands ()
  "Report the literal operands of commands, file operations and alists."
  (require 'qg-elisp-surface-owner)
  (let ((source (make-temp-file "qg-surfaces-"))
        (manifest (make-temp-file "qg-surfaces-manifest-")))
    (unwind-protect
        (progn
          (with-temp-file source
            (insert "(call-process \"cat\" nil nil nil \"argument\")\n"
                    "(process-file \"tar\")\n"
                    "(start-process \"process\" nil \"git\")\n"
                    "(make-process :name \"worker\" :command '(\n"
                    "  \"make\" \"argument\"))\n"
                    "(let* ((path (expand-file-name \"cache.json\" root))\n"
                    "       (alias path))\n"
                    "  (find-file-noselect alias))\n"
                    "(write-region start end \"report.json\")\n"
                    "(list (cons 'schema \"response/2\"))\n"
                    "'((version . \"response/3\"))\n"
                    "(message \"cat\")\n"
                    "'(call-process \"quoted\")\n"
                    "(expand-file-name \"unused.json\" root)\n"
                    "(make-process :command (list \"cp\" dynamic-argument))\n"
                    "(let ((path \"input.txt\")) (insert-file-contents path))\n"
                    "(list (list :version \"response/4\"))\n"
                    "`((schema . \"response/5\"))\n"))
          (with-temp-file manifest
            (insert (json-encode (vector source))))
          (let* ((command-line-args-left (list manifest))
                 (report (json-parse-string (with-output-to-string (qg-elisp-surface-owner-main))
                                            :null-object nil))
                 (rows [[1 "command" "cat"] [2 "command" "tar"] [3 "command" "git"]
                        [5 "command" "make"] [6 "state path" "cache.json"]
                        [9 "state path" "report.json"] [10 "data format" "response/2"]
                        [11 "data format" "response/3"] [15 "command" "cp"]
                        [16 "state path" "input.txt"] [17 "data format" "response/4"]
                        [18 "data format" "response/5"]]))
            (should (equal report (vector (vector source rows nil))))))
      (delete-file source)
      (delete-file manifest))))

(ert-deftest qg-parallel-variants-reader ()
  (let ((source (make-temp-file "qg-parallel-variants"))
        (manifest (make-temp-file "qg-parallel-variants-manifest")))
    (unwind-protect
        (progn
          (with-temp-file source
            (insert "(when enabled\n"
                    "  (cl-defun first (value &optional (scale 2))\n"
                    "    \"First.\"\n"
                    "    (emit value scale [1] '(key . \"first\")))\n"
                    "  (cl-defun second (value &optional (scale 2))\n"
                    "    \"Second.\"\n"
                    "    (emit value scale [1] '(key . \"second\"))))\n"
                    "'(defun quoted () (emit \"ignored\"))\n"))
          (with-temp-file manifest
            (insert (json-encode (vector source))))
          (let* ((command-line-args-left (list manifest))
                 (output (with-output-to-string (qg-elisp-shape-main)))
                 (report (json-parse-string output :null-object nil))
                 (rows (aref (aref report 0) 1))
                 (first (aref rows 0))
                 (second (aref rows 1)))
            (should (= (length rows) 2))
            (should (equal (cl-subseq first 0 2) [2 "first"]))
            (should (equal (cl-subseq second 0 2) [5 "second"]))
            (should (equal (cl-subseq first 2 4) (cl-subseq second 2 4)))
            (should (equal (aref first 4) ["2" "\"First.\"" "1" "\"first\""]))
            (should (equal (aref second 4) ["2" "\"Second.\"" "1" "\"second\""]))))
      (delete-file source)
      (delete-file manifest))))

(provide 'qg-elisp-tests)
(ert-run-tests-batch-and-exit t)
;;; qg-elisp-tests.el ends here
