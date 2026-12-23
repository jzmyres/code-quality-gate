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
(require 'qg-elisp-swallowed)
(require 'qg-elisp-variant)
(require 'qg-env-surface)

(declare-function qg-elisp-surface-owner--main "qg-elisp-surface-owner" ())
(declare-function qg-elisp-surface-owner--lists "qg-elisp-surface-owner" (form))
(declare-function qg-elisp-lint--compile "qg-elisp-lint" (files output result))
(declare-function qg-elisp-lint--checkdoc "qg-elisp-lint" (files result))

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

(defun qg-elisp-tests--batch-report (files function)
  "Return FUNCTION's batch report for FILES through a temporary manifest."
  (let ((manifest (make-temp-file "qg-elisp-tests-manifest-")))
    (unwind-protect
        (progn
          (with-temp-file manifest
            (insert (json-encode (apply #'vector files))))
          (let ((command-line-args-left (list manifest)))
            (json-parse-string (with-output-to-string (funcall function))
                               :null-object nil)))
      (delete-file manifest))))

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

(defun qg-elisp-tests--error-document (writer)
  "Call WRITER with a fresh directory and its result path.
Stub `kill-emacs' during the call.  Return the exit code WRITER
requested, with the report left in the result file."
  (let ((directory (qg-elisp-tests--temporary-directory))
        (killed nil))
    (unwind-protect
        (progn
          (cl-letf (((symbol-function 'kill-emacs)
                     (lambda (&optional code) (setq killed code))))
            (funcall writer directory (expand-file-name "result.json" directory)))
          (cons killed (qg-elisp-tests--read (expand-file-name "result.json" directory))))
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
            (qg-elisp-child--run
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
            (should (equal (alist-get 'file (aref (alist-get 'test_results report) 0))
                           "suite.el"))
            (should (equal (alist-get 'file entry) "module.el"))
            (should (> (alist-get 'stop_points entry) 0))))
      (qg-elisp-tests--delete directory))))

(ert-deftest qg-elisp-tests-child-test-file-outside-any-file ()
  "Name no file for a test defined outside any file."
  (should-not (qg-elisp-child--test-file
               (make-ert-test :name 'qg-elisp-tests-unfiled :body #'ignore))))

(ert-deftest qg-elisp-tests-child-error-document ()
  "Write the child error document when a fixture module fails."
  (let* ((outcome (qg-elisp-tests--error-document
                   (lambda (directory result)
                     (qg-elisp-tests--write
                      directory "broken.el"
                      (concat ";;; broken.el -*- lexical-binding: t -*-\n"
                              "(error \"fixture module failed\")\n"))
                     (qg-elisp-child--run
                      (file-name-as-directory directory) '("broken.el") "suite.el"
                      result))))
         (killed (car outcome))
         (report (cdr outcome)))
    (should (= killed 1))
    (should (stringp (alist-get 'error report)))
    (should (string-match-p "fixture module failed"
                            (alist-get 'error report)))))

(ert-deftest qg-elisp-tests-child-worker-count ()
  "Publish the shard count from worker zero and write nothing for others."
  (let* ((directory (qg-elisp-tests--temporary-directory))
         (ready (expand-file-name "ready.json" directory))
         (other (expand-file-name "other.json" directory)))
    (unwind-protect
        (progn
          (should (= (qg-elisp-child--worker-count 0 4 '(first second) ready)
                     2))
          (should (= (qg-elisp-tests--read ready) 2))
          (should-not (file-exists-p (concat ready ".tmp")))
          (should (= (qg-elisp-child--worker-count 1 4 '(first second) other)
                     4))
          (should-not (file-exists-p other)))
      (qg-elisp-tests--delete directory))))

(ert-deftest qg-elisp-tests-child-execution-selector ()
  "Select the whole selection with one worker and its share with several."
  (should (equal (qg-elisp-child--execution-selector 'selector '(first second) 1)
                 '(member first second)))
  (should (equal (qg-elisp-child--execution-selector 'selector '(first second) 2)
                 '(and selector (satisfies qg-elisp-child--assigned-p)))))

(ert-deftest qg-elisp-tests-child-run-shard ()
  "Run worker zero's share of a three-test suite and publish the count."
  (let* ((directory (qg-elisp-tests--temporary-directory))
         (root (file-name-as-directory directory))
         (ready (expand-file-name "ready.json" directory))
         (qg-elisp-child--shard (list 0 2 ready))
         (qg-elisp-child--cpu-times (make-hash-table :test 'eq)))
    (unwind-protect
        (progn
          (qg-elisp-tests--write
           directory "shard.el"
           (concat "(require 'ert)\n"
                   "(ert-deftest qg-elisp-tests-shard-first () (should t))\n"
                   "(ert-deftest qg-elisp-tests-shard-second () (should t))\n"
                   "(ert-deftest qg-elisp-tests-shard-third () (should t))\n"
                   "(ert-run-tests-batch-and-exit \"^qg-elisp-tests-shard-\")\n"))
          (pcase-let ((`(,stats ,ids ,positions ,sharded)
                       (qg-elisp-child--suite-report root "shard.el")))
            (should (equal ids ["qg-elisp-tests-shard-first"
                                "qg-elisp-tests-shard-second"
                                "qg-elisp-tests-shard-third"]))
            (should sharded)
            (should (= (ert-stats-total stats) 2))
            (let ((rows (alist-get 'test_results
                                   (qg-elisp-child--test-results
                                    stats ids positions))))
              (should (equal (mapcar (lambda (row) (alist-get 'position row))
                                     (append rows nil))
                             '(0 2)))))
          (should (= (qg-elisp-tests--read ready) 2)))
      (qg-elisp-tests--delete directory))))

(ert-deftest qg-elisp-tests-child-run-alone ()
  "Run only the test named by `qg-elisp-child--only' and refuse a missing one."
  (let* ((directory (qg-elisp-tests--temporary-directory))
         (root (file-name-as-directory directory))
         (qg-elisp-child--cpu-times (make-hash-table :test 'eq)))
    (unwind-protect
        (progn
          (qg-elisp-tests--write
           directory "alone.el"
           (concat "(require 'ert)\n"
                   "(ert-deftest qg-elisp-tests-alone-first () (should t))\n"
                   "(ert-deftest qg-elisp-tests-alone-second () (should t))\n"
                   "(ert-run-tests-batch-and-exit \"^qg-elisp-tests-alone-\")\n"))
          (let* ((qg-elisp-child--only "qg-elisp-tests-alone-second")
                 (stats (car (qg-elisp-child--suite-report root "alone.el"))))
            (should (= (ert-stats-total stats) 1))
            (should (equal (alist-get 'selected_ids
                                      (qg-elisp-child--test-results stats))
                           ["qg-elisp-tests-alone-second"])))
          (qg-elisp-tests--write
           directory "missing.el"
           (concat "(require 'ert)\n"
                   "(ert-deftest qg-elisp-tests-missing-only () (should t))\n"
                   "(ert-run-tests-batch-and-exit \"^qg-elisp-tests-missing-\")\n"))
          (let* ((qg-elisp-child--only "qg-elisp-tests-missing-absent")
                 (failure (should-error
                           (qg-elisp-child--suite-report root "missing.el"))))
            (should (string-match-p "Suite selector did not select test"
                                    (error-message-string failure)))))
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

(ert-deftest qg-elisp-shape-visits-symbols-in-data ()
  (let* ((symbols-with-pos-enabled t)
         (form (read-positioning-symbols
                (concat "[(defun owner () '(key . callback)) callback \"callback\" "
                        "#s(fixture callback) #s(hash-table data (key callback))]")))
         (definitions (make-hash-table :test 'eq))
         sites)
    (puthash (aref form 0) "owner" definitions)
    (qg-elisp-generality--map-symbols
     form definitions
     (lambda (symbol enclosing)
       (when (eq symbol 'callback)
         (push enclosing sites))))
    (should (equal (nreverse sites) '(("owner") nil nil nil)))))

(declare-function qg-elisp-variant--rows "qg-elisp-variant" (owner-reader forms))

(defmacro qg-elisp-tests--variant-stubs (&rest body)
  "Run BODY with the variant vocabulary stubs bound."
  `(cl-letf (((symbol-function 'qg-variant-atom)
             (lambda (form) (and (stringp form) form)))
            ((symbol-function 'qg-variant-literal)
             (lambda (form) (and (stringp form) form)))
            ((symbol-function 'qg-variant-table)
             (lambda (form) (when (consp form) ["alpha" "beta"]))))
     ,@body))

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
      (qg-elisp-tests--variant-stubs
        (should (equal (qg-elisp-variant--rows #'ignore (nreverse forms))
                       [[4 "alpha" nil] [5 "alpha" nil] [9 "alpha" "equal"] [9 "alpha" "send"]
                        [10 "alpha" nil] [10 "beta" nil] [10 "tail" "send"] [11 "alpha" nil]
                        [11 "beta" nil] [11 "alpha" nil] [12 "payload" "send"] [12 "recovery" "send"]
                        [13 "scoped" "send"] [14 "alpha" nil] [14 "quasi" "send"] [16 "inline" "send"]
                        ["dispatch" ["kind" "variants"]]]))))))

(ert-deftest qg-elisp-variant-reads-fixed-positions-and-calls ()
  "Skip fixed-position labels and read the literals of call operands."
  (should (require 'qg-elisp-variant nil t))
  (with-temp-buffer
    (set-syntax-table emacs-lisp-mode-syntax-table)
    (insert "(message \"alpha %s\" computed-value)\n"
            "(message (list \"beta\" computed-value))\n"
            "(message `(\"gamma\" ,(send \"delta\")))\n"
            "(make-process :name \"worker\" :command (list \"prog\" \"alpha\"))\n"
            "(let ((tabulated-list-format (vector [\"Name\" 10 t] [\"Size\" 8 t]))\n"
            "      (tabulated-list-sort-key (cons \"epsilon\" nil)))\n"
            "  nil)\n"
            "(setq first-name \"zeta\" second-name \"eta\")\n"
            "(member kind '(\"alpha\" \"beta\"))\n")
    (goto-char (point-min))
    (let (forms)
      (while (progn (forward-comment (point-max)) (not (eobp)))
        (push (read (current-buffer)) forms))
      (qg-elisp-tests--variant-stubs
        (let ((qg-elisp-variant--fixed-positions
               '((arg0 require featurep provide executable-find
                       call-process process-file)
                 (arg1 declare-function)
                 (arg2 start-process start-file-process call-process-region)
                 (data message error user-error format warn)
                 (signal-data signal)
                 (keywords make-process make-network-process start-process)
                 (argv make-process)
                 (columns tabulated-list-format)
                 (sort-key tabulated-list-sort-key))))
          (should (equal (qg-elisp-variant--rows #'ignore (nreverse forms))
                         [[3 "delta" "send"] [4 "alpha" "list"]
                          [9 "alpha" nil] [9 "beta" nil]])))))))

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
  "Read the operator and replacement text from the mutants in EDITS."
  (mapcar (lambda (edit) (list (aref edit 4) (aref edit 5))) (cdr edits)))

(ert-deftest qg-elisp-mutation-spells-operators-with-original-spans ()
  (let ((edits (qg-elisp-tests--mutation-edits
                #'qg-elisp-mutation--definition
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
    (should (equal (cadr edits) [3 15 3 17 "n+1" "-1"]))))

(ert-deftest qg-elisp-mutation-marks-the-first-evaluated-form ()
  (pcase-dolist (`(,entry . ,source)
                 '(([1 16 1 24 "reach" "\"result\""] . "(defun plain () \"result\")")
                   ([1 17 1 18 "reach" ")"] . "(defun nothing ())")
                   ([3 2 3 6 "reach" "'ran"]
                    . "(defun command ()\n  \"Café.\" (declare (pure t)) (interactive)\n  'ran)")))
    (should (equal (car (qg-elisp-tests--mutation-edits #'qg-elisp-mutation--definition source))
                   entry))))

(ert-deftest qg-elisp-mutation-walks-executable-forms-and-returned-values ()
  (let ((edits (qg-elisp-tests--mutation-edits
                #'qg-elisp-mutation--definition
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
                #'qg-elisp-mutation--definition
                "(defun example ()\n"
                "  (let ((plain) spread) (a . b))\n"
                "  (not (eq 2 3))\n"
                "  ())\n")))
    (should (equal (qg-elisp-tests--mutation-replacements edits)
                   '(("eq" "(eq 2 3)") ("n+1" "3") ("n+1" "4"))))))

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
                    "(make-process :name \"worker\" :command (list \"cp\" dynamic-argument))\n"
                    "(let ((path \"input.txt\")) (insert-file-contents path))\n"
                    "(list (list :version \"response/4\"))\n"
                    "`((schema . \"response/5\"))\n"
                    "(make-process :name \"worker\" :command \"solo\")\n"
                    "(make-process :name \"worker\" :command (list \"list-tool\" \"argument\"))\n"
                    "(make-process :command '(\"unnamed\"))\n"))
          (with-temp-file manifest
            (insert (json-encode (vector source))))
          (let* ((command-line-args-left (list manifest))
                 (report (json-parse-string (with-output-to-string (qg-elisp-surface-owner--main))
                                            :null-object nil))
                 (rows [[1 "command" "cat" ["cat" "argument"]]
                        [2 "command" "tar" ["tar"]]
                        [3 "command" "git" ["git"]]
                        [5 "command" "make" ["make" "argument"]]
                        [6 "state path" "cache.json" nil]
                        [9 "state path" "report.json" nil]
                        [10 "data format" "response/2" nil]
                        [11 "data format" "response/3" nil]
                        [15 "command" "cp" nil]
                        [16 "state path" "input.txt" nil]
                        [17 "data format" "response/4" nil]
                        [18 "data format" "response/5" nil]
                        [20 "command" "list-tool" ["list-tool" "argument"]]]))
            (should (equal report (vector (vector source rows nil))))))
      (delete-file source)
      (delete-file manifest))))

(defconst qg-elisp-tests--launches
  '(("(dolist (row table) (call-process (cadr row)))" "claude" "codex")
    ("(mapc (lambda (row other) (call-process (nth 1 row))) table)" "claude" "codex")
    ("(let* ((row (assoc role table)) (argv (cdr row))) (call-process (car argv)))" "claude" "codex")
    ("(call-process (car (alist-get \"build\" table nil nil #'equal)))" "claude")
    ("(call-process (alist-get role table \"other\"))" nil)
    ("(let ((names '(:a \"one\" :b \"two\"))) (call-process (plist-get names role)))" "one" "two")
    ("(let ((names [\"one\" \"two\"])) (call-process (aref names 1)))" "two")
    ("(let ((names [\"one\" \"two\"])) (call-process (aref names index)))" "one" "two")
    ("(make-process :name \"w\" :command `(\"git\" ,role))" "git")
    ("(make-process :name \"w\" :command `(,@role \"git\"))" nil)
    ("(make-process :name \"w\" :command (cons \"tar\" role))" "tar")
    ("(make-process :name \"w\" :command nil)")
    ("(start-process \"w\" nil single)" "single")
    ("(process-file (car 5))" nil)
    ("(process-file :name)" nil)
    ("(process-file (car role))" nil)
    ("(call-process changed)" nil)
    ("(call-process pushed)" nil)
    ("(call-process added)" nil)
    ("(call-process twice)" nil)
    ("(defun f (single) (call-process single))" nil)
    ("(apply #'call-process \"agy\" nil nil nil role)" "agy")
    ("(apply #'call-process role)" nil)
    ("(apply #'make-process role)" nil)
    ("(apply #'make-process :command '(\"git\") role)" "git")
    ("(funcall 'process-file role)" nil)
    ("(funcall role \"git\")")
    ("(quote (setq 1 . 2))"))
  "Launch forms with the programs that the reader reports, nil for an unknown one.")

(ert-deftest qg-elisp-surface-owner-resolves-literal-data ()
  "Report every program that literal data may supply to a launch, or an unknown one."
  (require 'qg-elisp-surface-owner)
  (let ((source (make-temp-file "qg-surfaces-launch-"))
        (manifest (make-temp-file "qg-surfaces-launch-manifest-")))
    (unwind-protect
        (pcase-dolist (`(,form . ,programs) qg-elisp-tests--launches)
          (with-temp-file source
            (insert "(defconst table '((\"build\" . (\"claude\" \"-p\")) (\"review\" . (\"codex\" \"-x\"))))\n"
                    "(defvar single \"single\")\n(defvar twice \"a\")\n(defvar twice \"b\")\n"
                    "(defvar changed \"git\")\n(defvar pushed \"git\")\n(defvar added \"git\")\n"
                    "(defun change () (setq changed role) (push role pushed) (add-to-list 'added role))\n"
                    form "\n"))
          (with-temp-file manifest
            (insert (json-encode (vector source))))
          (let* ((command-line-args-left (list manifest))
                 (report (json-parse-string (with-output-to-string (qg-elisp-surface-owner--main))
                                            :null-object nil))
                 (rows (append (aref (aref report 0) 1) nil)))
            (ert-info (form :prefix "Form: ")
              (should-not (aref (aref report 0) 2))
              (should (equal (sort (mapcar (lambda (row) (aref row 2)) rows) #'string<) programs))
              (should (seq-every-p (lambda (row) (equal (aref row 1) "command")) rows)))))
      (delete-file source)
      (delete-file manifest))))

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

(ert-deftest qg-elisp-tests-child-timed-test ()
  "Return the test's result and record its own and its children's CPU seconds.
Record nil when the counter for children is unavailable."
  (let ((test (make-ert-test :name 'qg-elisp-tests-sample :body #'ignore)))
    (pcase-dolist (`(,children ,seconds) '(((((ctime . 3)) ((ctime . 5))) 2.25)
                                           ((nil nil) nil)))
      (let ((qg-elisp-child--cpu-times (make-hash-table :test 'eq))
            (times (list '(100 . 1000) '(350 . 1000))))
        (cl-letf (((symbol-function 'process-attributes) (lambda (_pid) (pop children)))
                  ((symbol-function 'current-cpu-time) (lambda () (pop times))))
          (should (equal (qg-elisp-child--timed-test (lambda (item) (list :ran item)) test)
                         (list :ran test)))
          (should (equal (gethash test qg-elisp-child--cpu-times :missing) seconds)))))))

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

(ert-deftest qg-elisp-tests-mutation-boolean ()
  "Flip literal booleans and leave an empty list and a quoted form alone."
  (with-temp-buffer
    (insert "t nil () (quote t)")
    (should (equal (qg-elisp-mutation--boolean '(t 1 2))
                   '([1 0 1 1 "nil" "nil"])))
    (should (equal (qg-elisp-mutation--boolean '(nil 3 6))
                   '([1 2 1 5 "t" "t"])))
    (should-not (qg-elisp-mutation--boolean '(nil 7 9)))
    (should-not (qg-elisp-mutation--boolean '((quote t) 10 19)))))

(ert-deftest qg-elisp-tests-surface-owner-lists ()
  "Return each list in a nested form in source order."
  (require 'qg-elisp-surface-owner)
  (should (equal (qg-elisp-surface-owner--lists '((a) b (c (d))))
                 '(((a) b (c (d))) (a) (c (d)) (d))))
  (should (equal (qg-elisp-surface-owner--lists '(a (b c) ((d))))
                 '((a (b c) ((d))) (b c) ((d)) (d))))
  (should-not (qg-elisp-surface-owner--lists 'atom)))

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

(ert-deftest qg-elisp-tests-variant-fixed-operand-p ()
  "Recognize operand positions and keyword-bounded fixed operands."
  (let ((qg-elisp-variant--fixed-positions
         '((arg0 provider) (arg1 target) (keywords process))))
    (should (qg-elisp-variant--fixed-operand-p 'provider 0 nil))
    (should-not (qg-elisp-variant--fixed-operand-p 'provider 1 nil))
    (should (qg-elisp-variant--fixed-operand-p 'process 0 :command))
    (should-not (qg-elisp-variant--fixed-operand-p 'process 0 'plain))))

(defmacro qg-elisp-tests--with-positioned (contents &rest body)
  "Run BODY with SOURCE bound to the positioned form read from CONTENTS."
  `(with-temp-buffer
     (set-syntax-table emacs-lisp-mode-syntax-table)
     (insert ,contents)
     (goto-char (point-min))
     (let ((form (read (current-buffer))))
       (goto-char (point-min))
       (let ((source (qg-elisp-list-positioned-form form)))
         ,@body))))

(ert-deftest qg-elisp-tests-variant-pattern ()
  "Read literal patterns for pattern styles and predicates."
  (should (require 'qg-elisp-variant nil t))
  (qg-elisp-tests--with-positioned
   "(or \"alpha\" \"beta\")"
   (qg-elisp-tests--variant-stubs
     (should (equal (qg-elisp-variant--pattern source 'pcase)
                    '([1 "alpha" nil] [1 "beta" nil])))))
  (qg-elisp-tests--with-positioned
   "(ready \"alpha\" (find))"
   (qg-elisp-tests--variant-stubs
     (should (equal (qg-elisp-variant--pattern source nil)
                    '([1 "alpha" nil]))))))

(ert-deftest qg-elisp-tests-variant-top ()
  "Filter declared table keys from top-level rows and keep other literals."
  (should (require 'qg-elisp-variant nil t))
  (qg-elisp-tests--with-positioned
   "(defconst table (quote ((\"alpha\" . 1) (\"x\" . 2) (\"beta\" . 3))))"
   (qg-elisp-tests--variant-stubs
     (should (equal (qg-elisp-variant--top source)
                    '([1 "x" nil])))))
  (qg-elisp-tests--with-positioned
   "(send \"alpha\")"
   (qg-elisp-tests--variant-stubs
     (should (equal (qg-elisp-variant--top source)
                    '([1 "alpha" "send"]))))))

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

(ert-deftest qg-elisp-tests-surface-owner-computed-head ()
  "Walk the body of a form whose head is a lambda expression."
  (require 'qg-elisp-surface-owner)
  (let ((source (make-temp-file "qg-surfaces-computed-"))
        (manifest (make-temp-file "qg-surfaces-computed-manifest-")))
    (unwind-protect
        (progn
          (with-temp-file source
            (insert "((lambda (value) (call-process value)) \"argument\")\n"))
          (with-temp-file manifest
            (insert (json-encode (vector source))))
          (let* ((command-line-args-left (list manifest))
                 (report (json-parse-string (with-output-to-string (qg-elisp-surface-owner--main))
                                            :null-object nil)))
            (should-not (aref (aref report 0) 2))
            (should (equal (mapcar (lambda (row) (list (aref row 1) (aref row 2)))
                                   (append (aref (aref report 0) 1) nil))
                           '(("command" nil))))))
      (delete-file source)
      (delete-file manifest))))

(ert-deftest qg-elisp-tests-embedded-programs ()
  "Report string literals that read as Emacs Lisp programs."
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
    (should (equal (qg-elisp-list--string-program 1) [1 1]))
    (let ((rows (qg-elisp-list--string-literals)))
      (should (equal (mapcar (lambda (row) (list (aref row 0) (aref row 1)))
                             (append rows nil))
                     '((1 1))))))
  (let ((source (make-temp-file "qg-embedded-")))
    (unwind-protect
        (progn
          (with-temp-file source
            (insert "\"(defun embedded () nil)\\n\"\n"
                    "\"(defclass Embedded () ())\"\n"
                    "\"prose\"\n"))
          (let* ((report (qg-elisp-tests--batch-report
                          (list source) #'qg-elisp-list--embedded-programs-main))
                 (rows (aref (aref report 0) 1)))
            (should (equal (mapcar (lambda (row) (list (aref row 0) (aref row 1)))
                                   (append rows nil))
                           '((1 1) (2 1))))))
      (delete-file source))))

(provide 'qg-elisp-tests)
(ert-run-tests-batch-and-exit t)
;;; qg-elisp-tests.el ends here
