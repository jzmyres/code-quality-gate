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

(declare-function qg-graph--base-problem "qg-graph" (&rest arguments))
(declare-function qg-graph--canonical-filename-p "qg-graph" (&rest arguments))
(declare-function qg-graph--expanded-base "qg-graph" (&rest arguments))
(declare-function qg-graph--expanded-form-p "qg-graph" (&rest arguments))
(declare-function qg-graph--expanded-literal-p "qg-graph" (&rest arguments))
(declare-function qg-graph--expanded-parts-result "qg-graph" (&rest arguments))
(declare-function qg-graph--imported-base "qg-graph" (&rest arguments))
(declare-function qg-graph--imported-bases "qg-graph" (&rest arguments))
(declare-function qg-graph--main "qg-graph" (&rest arguments))
(declare-function qg-graph--path-parts "qg-graph" (&rest arguments))
(declare-function qg-graph--protocol "qg-graph" (&rest arguments))
(declare-function qg-graph--provider-row "qg-graph" (&rest arguments))
(declare-function qg-graph--relative-path-p "qg-graph" (&rest arguments))
(declare-function qg-graph--tail "qg-graph" (&rest arguments))
(declare-function qg-graph--unique-provider "qg-graph" (&rest arguments))
(declare-function qg-graph--walk "qg-graph" (&rest arguments))
(declare-function qg-graph--walk-template "qg-graph" (&rest arguments))
(declare-function qg-graph--unresolved-evidence "qg-graph" (&rest arguments))
(declare-function qg-api--list "qg-api" (&rest arguments))
(declare-function qg-api--main "qg-api" (&rest arguments))
(declare-function qg-api--words "qg-api" (&rest arguments))
(declare-function qg-api--doc-position "qg-api" (&rest arguments))
(declare-function qg-api--clause "qg-api" (&rest arguments))
(declare-function qg-api--clause-body "qg-api" (&rest arguments))
(declare-function qg-api--command-arguments "qg-api" (&rest arguments))
(declare-function qg-api--cookie "qg-api" (&rest arguments))
(declare-function qg-api--definition-detail "qg-api" (&rest arguments))
(declare-function qg-api--given-launcher "qg-api" (&rest arguments))
(declare-function qg-api--launch-words "qg-api" (&rest arguments))
(declare-function qg-api--quoted-list-p "qg-api" (&rest arguments))
(declare-function qg-api--reference-p "qg-api" (&rest arguments))
(declare-function qg-definitions--stub "qg-definitions" (&rest arguments))
(declare-function qg-elisp-comments--file "qg-elisp-comments" (&rest arguments))
(declare-function qg-elisp-comments--input "qg-elisp-comments" (&rest arguments))
(declare-function qg-graph--base-provider-progns "qg-graph" (&rest arguments))
(declare-function qg-graph--call-name "qg-graph" (&rest arguments))
(declare-function qg-graph--call-record "qg-graph" (&rest arguments))
(declare-function qg-graph--callable-name-p "qg-graph" (&rest arguments))
(declare-function qg-graph--declaration "qg-graph" (&rest arguments))
(declare-function qg-graph--declaration-arity "qg-graph" (&rest arguments))
(declare-function qg-graph--definition-body-role "qg-graph" (&rest arguments))
(declare-function qg-graph--expanded-base-value "qg-graph" (&rest arguments))
(declare-function qg-graph--expanded-directory-p "qg-graph" (&rest arguments))
(declare-function qg-graph--expanded-load "qg-graph" (&rest arguments))
(declare-function qg-graph--expanded-load-form-p "qg-graph" (&rest arguments))
(declare-function qg-graph--expanded-parts "qg-graph" (&rest arguments))
(declare-function qg-graph--filename-kind-p "qg-graph" (&rest arguments))
(declare-function qg-graph--filename-problem "qg-graph" (&rest arguments))
(declare-function qg-graph--head-name "qg-graph" (&rest arguments))
(declare-function qg-graph--launch-row "qg-graph" (&rest arguments))
(declare-function qg-graph--load-arguments-p "qg-graph" (&rest arguments))
(declare-function qg-graph--load-bases "qg-graph" (&rest arguments))
(declare-function qg-graph--load-name-result "qg-graph" (&rest arguments))
(declare-function qg-graph--path-characters-p "qg-graph" (&rest arguments))
(declare-function qg-graph--path-step "qg-graph" (&rest arguments))
(declare-function qg-graph--provide-subfeatures-p "qg-graph" (&rest arguments))
(declare-function qg-graph--read-file "qg-graph" (&rest arguments))
(declare-function qg-graph--record-local-functions "qg-graph" (&rest arguments))
(declare-function qg-graph--record-walk "qg-graph" (&rest arguments))
(declare-function qg-graph--require "qg-graph" (&rest arguments))
(declare-function qg-graph--require-evidence "qg-graph" (&rest arguments))
(declare-function qg-graph--require-form-p "qg-graph" (&rest arguments))
(declare-function qg-graph--require-lookup "qg-graph" (&rest arguments))
(declare-function qg-graph--require-operand "qg-graph" (&rest arguments))
(declare-function qg-graph--require-problem "qg-graph" (&rest arguments))
(declare-function qg-graph--required-provider "qg-graph" (&rest arguments))
(declare-function qg-graph--role-p "qg-graph" (&rest arguments))
(declare-function qg-graph--template-unquote "qg-graph" (&rest arguments))
(declare-function qg-graph--template-unquote-p "qg-graph" (&rest arguments))
(declare-function qg-graph--visit-call "qg-graph" (&rest arguments))
(declare-function qg-graph--visit-case-clauses "qg-graph" (&rest arguments))
(declare-function qg-graph--visit-fallback "qg-graph" (&rest arguments))
(declare-function qg-graph--visit-handler "qg-graph" (&rest arguments))
(declare-function qg-graph--visit-handlers "qg-graph" (&rest arguments))
(declare-function qg-graph--visit-let-entry "qg-graph" (&rest arguments))
(declare-function qg-graph--visit-local-bodies "qg-graph" (&rest arguments))
(declare-function qg-graph--walk-source "qg-graph" (&rest arguments))
(declare-function qg-names--assignments "qg-names" (&rest arguments))
(declare-function qg-names--declaration-p "qg-names" (&rest arguments))
(declare-function qg-names--definition "qg-names" (&rest arguments))
(declare-function qg-names--definition-body "qg-names" (&rest arguments))
(declare-function qg-names--definition-rows "qg-names" (&rest arguments))
(declare-function qg-names--dispatch-form "qg-names" (&rest arguments))
(declare-function qg-names--form-handler "qg-names" (&rest arguments))
(declare-function qg-names--single-binding-p "qg-names" (&rest arguments))
(declare-function qg-names--unquote-list "qg-names" (&rest arguments))
(declare-function qg-names--unquote-pair "qg-names" (&rest arguments))
(declare-function qg-shape--call-record "qg-shape" (&rest arguments))
(declare-function qg-shape--call-target "qg-shape" (&rest arguments))
(declare-function qg-shape--children "qg-shape" (&rest arguments))
(declare-function qg-shape--handler "qg-shape" (&rest arguments))
(declare-function qg-shape--indirect-call-p "qg-shape" (&rest arguments))
(declare-function qg-shape--indirect-target "qg-shape" (&rest arguments))
(declare-function qg-shape--invocation-children "qg-shape" (&rest arguments))
(declare-function qg-shape--strings "qg-shape" (&rest arguments))
(declare-function qg-shape--walk-case-clause "qg-shape" (&rest arguments))
(declare-function qg-shape--walk-invocation "qg-shape" (&rest arguments))
(declare-function qg-shape--walk-list "qg-shape" (&rest arguments))
(declare-function qg-variant--branch-set "qg-variant" (&rest arguments))
(declare-function qg-variant--comparison "qg-variant" (&rest arguments))
(declare-function qg-variant--comparison-row "qg-variant" (&rest arguments))
(declare-function qg-variant--cond "qg-variant" (&rest arguments))
(declare-function qg-variant--operands "qg-variant" (&rest arguments))
(declare-function qg-variant--table-row "qg-variant" (&rest arguments))
(declare-function qg-variant--walk-all "qg-variant" (&rest arguments))
(declare-function qg-variant--walk-cond "qg-variant" (&rest arguments))
(declare-function qg-definitions--main "qg-definitions" (&rest arguments))
(declare-function qg-elisp-comments--character-p "qg-elisp-comments" (&rest arguments))
(declare-function qg-elisp-comments--first-code "qg-elisp-comments" (&rest arguments))
(declare-function qg-elisp-comments--main "qg-elisp-comments" (&rest arguments))
(declare-function qg-elisp-comments--shebang "qg-elisp-comments" (&rest arguments))
(declare-function qg-names--form "qg-names" (&rest arguments))
(declare-function qg-names--main "qg-names" (&rest arguments))
(declare-function qg-names--row "qg-names" (&rest arguments))
(declare-function qg-shape--constant-p "qg-shape" (&rest arguments))
(declare-function qg-shape--pattern "qg-shape" (&rest arguments))
(declare-function qg-shape--template "qg-shape" (&rest arguments))
(declare-function qg-shape--tokens "qg-shape" (&rest arguments))
(declare-function qg-variant--main "qg-variant" (&rest arguments))
(declare-function qg-variant-atom "qg-variant" (&rest arguments))
(declare-function qg-variant-literal "qg-variant" (&rest arguments))
(declare-function qg-variant-table "qg-variant" (&rest arguments))
(declare-function qg-variant-rows "qg-variant" (&rest arguments))
(defmacro qg-elisp-tests--current (&rest body)
  "Run BODY and turn a missing implementation error into an assertion failure."
  `(condition-case failure
       (progn ,@body)
     (error (should (equal failure 'missing-implementation)))))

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

(defun qg-elisp-tests--enter-fixture (enter name args body)
  "Run NAME with ARGS through ENTER and keep its Edebug hooks active in BODY.
The outer coverage run installs its own hooks when entering the fixture's
instrumented entry hook.  Restore the fixture's hooks for its body."
  (let ((before (symbol-function 'edebug-before))
        (after (symbol-function 'edebug-after)))
    (funcall enter
             name args (lambda ()
                         (cl-letf (((symbol-function 'edebug-before) before)
                                   ((symbol-function 'edebug-after) after))
                           (funcall body))))))

(ert-deftest qg-elisp-tests-child-hooks ()
  "Count each definition's visits while two sets of hooks run inside each other."
  (qg-elisp-tests--current
   (dolist (name '(qg-elisp-tests-outer qg-elisp-tests-inner))
     (put name 'edebug-freq-count (vector 0 0))
     (put name 'qg-elisp-child-entry (list nil)))
   (pcase-let ((`(,enter ,before ,after) (qg-elisp-child--hooks))
               (`(,other-enter ,other-before ,_) (qg-elisp-child--hooks)))
     (funcall enter 'qg-elisp-tests-outer nil
              (lambda ()
                (funcall enter 'qg-elisp-tests-inner nil (lambda () (funcall before 1)))
                (funcall other-enter 'qg-elisp-tests-inner nil
                         (lambda ()
                           (funcall other-before 1)
                           (should (eq (funcall after nil 0 'value) 'value))))))
     (should (equal (get 'qg-elisp-tests-outer 'edebug-freq-count) [1 0]))
     (should (equal (get 'qg-elisp-tests-inner 'edebug-freq-count) [0 2]))
     (should (car (get 'qg-elisp-tests-outer 'qg-elisp-child-entry))))))

(ert-deftest qg-elisp-tests-child-crossing ()
  "Keep a function, a variable and a feature of the driver's names on each side."
  (qg-elisp-tests--current
   (let* ((name (intern "qg-elisp-child--tests-shared"))
          (sides (lambda ()
                   (list (and (fboundp name) (funcall name))
                         (symbol-value name)
                         (and (featurep name) t)))))
     (unwind-protect
         (progn
           (fset name (lambda () 'driver))
           (set name 'driver)
           (push name features)
           (let ((cross (qg-elisp-child--crossing)))
             (should (equal (funcall cross sides) '(nil nil nil)))
             (should (equal (funcall cross sides) '(nil nil nil)))
             (should (equal (should-error (funcall cross (lambda ()
                                                           (fset name (lambda () 'measured))
                                                           (set name 'measured)
                                                           (error "Stop"))))
                            '(error "Stop")))
             (should (equal (funcall sides) '(driver driver t)))
             (should (equal (funcall cross sides) '(measured measured nil)))))
       (setq features (delq name features))
       (makunbound name)
       (fmakunbound name)))))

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
                 (definition (cl-find 'qg-elisp-tests-fixture names :key #'car))
                 (behavior (get 'qg-elisp-tests-fixture 'edebug-behavior))
                 (hooks (alist-get behavior edebug-behavior-alist)))
            (should definition)
            (should-not (eq behavior (intern-soft "qg-elisp-child")))
            (should (> (length (nth 2 definition)) 0))
            (let ((fixture (symbol-function (car definition)))
                  (edebug-behavior-alist
                   (cons `(,behavior ,(apply-partially #'qg-elisp-tests--enter-fixture
                                                       (car hooks))
                                     ,@(cdr hooks))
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

(ert-deftest qg-elisp-tests-child-memory-condition ()
  "Only the native memory signal marks a test as out of memory."
  (let* ((test (make-ert-test :name 'sample :body (lambda () t)))
         (failure (make-ert-test-failed :condition memory-signal-data
                                        :backtrace nil :infos nil))
         (row (qg-elisp-child--test-result test failure 0 1 2)))
    (should (alist-get 'memory_exhausted row))
    (should (stringp (alist-get 'condition row)))
    (setf (ert-test-result-with-condition-condition failure)
          (copy-sequence memory-signal-data))
    (should-not (alist-get 'memory_exhausted
                           (qg-elisp-child--condition-fields failure nil)))))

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
             (expand-file-name "result.json" directory)
             (list 0 1 (expand-file-name "ready.json" directory)) nil))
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
                      result nil "qg-elisp-tests-absent"))))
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
                     2))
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


(defun qg-elisp-tests--json-file (directory name document)
  "Write DOCUMENT as JSON to NAME in DIRECTORY and return its file path."
  (let ((path (expand-file-name name directory)))
    (with-temp-file path
      (insert (json-encode document)))
    path))

(defun qg-elisp-tests--batch-rows (report)
  "Return the first report row list from batch REPORT."
  (append (aref (aref report 0) 1) nil))

(defconst qg-elisp-tests--binding-source
  ";;; fixture.el --- Reader fixture  -*- lexical-binding: t; -*-
;;; Commentary:
;;; Binding forms.
;;; Code:
(require 'cl-lib)
(require 'seq)
(defconst sample-const 2 \"Const.\")
(defcustom sample-custom 3 \"Custom.\" :type 'integer)
(defvar sample-value 1 \"Value.\")
(defvar sample-var)
(defgroup sample-group nil \"Group.\")
(defface sample-face nil \"Face.\")
(defvar-keymap sample-map :doc \"Map.\")
(cl-defgeneric sample-generic (value))
(cl-defmethod sample-generic ((value integer)) \"Integer VALUE.\" value)
;;;###autoload
(defun sample-fn (a b &optional c &rest rest)
  \"Sample A B C REST.\"
  (declare (pure t))
  (let ((one a))
    (let* ((two b) (three (list one two)))
      (if-let ((item one))
          (when-let ((other two))
            (and-let* ((third three))
              (list item other third))))))
  (cl-flet ((local (x) (list x)))
    (cl-labels ((inner (y) (list y)))
      (local (inner a))))
  (setq one a two b)
  (dolist (item rest) item)
  (dotimes (count 2) count)
  (cl-do ((index 0 (1+ index))) ((>= index 2)) index)
  (condition-case failure (car rest) (error failure) (:success a))
  (cond ((eq a 'x) 1) (t 2))
  (pcase a ('x 1) ((pred symbolp) 2) (_ 3))
  (cl-case a (x 1) (t 2))
  (lambda (value &optional (default 1)) (list value default))
  `(template ,a ,@rest [one two])
  '(quoted (nested))
  (list 'sample-quoted 1 (quote other))
  (call-process \"prog\" nil nil nil \"arg\")
  (process-file \"prog\" nil nil nil \"arg\")
  (start-process \"name\" nil \"prog\" \"arg\")
  (make-process :name \"sample\" :command (list \"prog\" \"--flag\"))
  (make-process :name \"sample\" :command '(\"prog\"))
  (funcall 'sample-fn \"arg\")
  (apply #'sample-fn '(1))
  (unknown-head (list a)))
(defmacro sample-macro (name &rest body) `(list ,name ,@body))
(defclass sample-class (sample-base) ((slot :initarg :slot)))
(cl-defstruct sample-struct field)
(cl-defstruct (sample-struct2 (:include sample-base)) other)
(defalias 'sample-alias #'sample-fn)
(defsetf sample-place sample-setter)
(gv-define-setter sample-gv (value) `(setf (sample-gv) ,value))
(define-derived-mode sample-mode fundamental-mode \"Sample\")
(define-minor-mode sample-minor \"Minor.\")
(provide 'fixture)
;;; fixture.el ends here
"
  "Valid Emacs Lisp source covering the definition and binding readers.")

(ert-deftest qg-elisp-tests-names-reader ()
  "Read every naming form family and assert representative binding rows."
  (qg-elisp-tests--current
  (should (require 'qg-names nil t))
  (let* ((directory (qg-elisp-tests--temporary-directory))
         (source (qg-elisp-tests--write directory "sample.el" qg-elisp-tests--binding-source)))
    (unwind-protect
        (let* ((report (qg-elisp-tests--batch-report (list source) #'qg-names--main))
               (rows (qg-elisp-tests--batch-rows report))
               (names (mapcar (lambda (row) (aref row 1)) rows)))
          (should (member "sample-fn" names))
          (should (member "sample-class" names))
          (should (member "sample-alias" names))
          (should (member "sample-place" names))
          (should (member "one" names))
          (should (member "item" names))
          (should (member "failure" names))
          (should (member "local" names))
          (should (member "value" names))
          (should-not (qg-names--row 'sample-nil nil))
          (should (qg-names--form '(progn (defun sample-inner () nil)))))
      (qg-elisp-tests--delete directory)))))

(ert-deftest qg-elisp-tests-definitions-api-and-variant-readers ()
  "Read definition, interface and variant rows for the shared source."
  (qg-elisp-tests--current
  (should (require 'qg-definitions nil t))
  (should (require 'qg-api nil t))
  (should (require 'qg-variant nil t))
  (let* ((directory (qg-elisp-tests--temporary-directory))
         (source (qg-elisp-tests--write directory "sample.el" qg-elisp-tests--binding-source)))
    (unwind-protect
        (let* ((definitions (qg-elisp-tests--batch-rows
                             (qg-elisp-tests--batch-report (list source) #'qg-definitions--main)))
               (api (qg-elisp-tests--batch-rows
                     (qg-elisp-tests--batch-report (list source) #'qg-api--main)))
               (variant-fixed
                '((arg0 "provider") (arg1 "target") (keywords "process") (data "message")))
               (variant
                (progn
                  (setq qg-elisp-variant--fixed-positions variant-fixed)
                  (let ((report (qg-elisp-tests--batch-report (list source) #'qg-variant--main)))
                    (let ((rows (qg-elisp-tests--batch-rows report)))
                      (setq qg-elisp-variant--fixed-positions nil)
                      rows)))))
          (should (equal (mapcar (lambda (row) (aref row 0)) definitions)
                         '("sample-const" "sample-custom" "sample-value"
                           "sample-fn" "sample-macro")))
          (should (member "definition" (mapcar (lambda (row) (aref row 0)) api)))
          (should (member "launch" (mapcar (lambda (row) (aref row 0)) api)))
          (should (member "quoted" (mapcar (lambda (row) (aref row 0)) api)))
          (should (member "reference" (mapcar (lambda (row) (aref row 0)) api)))
          (should (member "sample-fn" (mapcar (lambda (row) (aref row 0)) variant)))
          (should (qg-api--words '("one" 2 "two")))
          (should (qg-api--list '(list 1 2)))
          (should (qg-api--list '(quote (1 2))))
          (should (qg-api--list 37))
          (should (equal (qg-api--doc-position 'define-minor-mode '(define-minor-mode sample)) 2))
          (should (equal (qg-api--doc-position 'defun '(defun sample () nil)) 3))
          (should (equal (qg-api--doc-position 'defcustom '(defcustom sample 1)) 3))
          (should (equal (qg-api--doc-position 'defvar '(defvar sample 1)) 3))
          (should-not (qg-api--doc-position 'defvar '(defvar sample)))
          (should-not (qg-api--doc-position 'unknown '(unknown sample)))
          (should (qg-variant-table '(quote ((alpha . 1) (beta . 2)))))
          (should-not (qg-variant-table 37)))
      (qg-elisp-tests--delete directory)))))

(defconst qg-elisp-tests--variant-source
  "(defun variant-sample (value)
  \"Read VALUE.\"
  (cond ((equal value \"alpha\") 1)
        ((eq value 'beta) 2)
        ((equal \"gamma\" value) 3)
        ((= value 4) 4))
  (if (equal value \"delta\") 1 2)
  (when (string= value \"epsilon\") 1)
  (pcase value
    ((or \"one\" \"two\") 1)
    ('three 2)
    ((pred symbolp) 3)
    (_ 4))
  (cl-case value
    ((a b) 1)
    (t 2))
  (pcase-exhaustive value
    (\"single\" 1)
    (_ 2)))
(defconst variant-table '((alpha . 1) (beta . 2)))
(defvar variant-bad-table '((1 . one) (2 . two)))
(defcustom variant-custom '((:key . 1) (\"name\" . 2)) \"Custom.\")
(defvar variant-dotted '(alpha . beta))
"
  "Emacs Lisp source covering variant dispatch forms and tables.")

(ert-deftest qg-elisp-tests-variant-shape-reader ()
  "Read vocabulary owners, uses and table literals from variant forms."
  (qg-elisp-tests--current
  (should (require 'qg-variant nil t))
  (let* ((directory (qg-elisp-tests--temporary-directory))
         (source (qg-elisp-tests--write directory "variant.el" qg-elisp-tests--variant-source))
         (qg-elisp-variant--fixed-positions nil))
    (unwind-protect
        (let* ((report (qg-elisp-tests--batch-report (list source) #'qg-variant--main))
               (rows (qg-elisp-tests--batch-rows report))
               (first (car rows))
               (owners (append (aref first 4) nil)))
          (should (equal (aref first 0) "variant-sample"))
          (should (equal (aref first 1) "function"))
          (should (member "variant-table" (mapcar (lambda (row) (aref row 0)) rows)))
          (should (member "variant-custom" (mapcar (lambda (row) (aref row 0)) rows)))
          (should owners))
      (qg-elisp-tests--delete directory)))))

(defconst qg-elisp-tests--shape-source
  "(defun shape-sample (x &optional y)
  \"Shape X Y.\"
  (declare (side-effect-free t))
  (let* ((a 1) (b (if x (funcall #'shape-target a) (apply 'shape-target b))))
    (setq a (shape-call b \"s\" 2 [1 2]))
    (setopt a (pcase x
                ('alpha (shape-call 1))
                ((pred numberp) (shape-call 2))
                ((guard x t) (shape-call 3))
                (`(,one . ,rest) (shape-call one rest))
                ((or 'a 'b) nil)
                (_ (shape-call a b))))
    (pcase x ((pred stringp) (shape-call a)) (_ nil))
    (cl-case x ((a b) (shape-call a)) (t nil))
    (cl-typecase x (integer (shape-call x)))
    (cond ((eq x 1) (shape-call a)) (t nil))
    `(template ,a ,@(list b))
    '(quoted (nested))
    #'shape-target
    (lambda (value) (shape-call value))
    (if x 'yes 'no)))
(defun shape-target (value)
  \"Forward VALUE.\"
  (shape-other value 'literal :kw))
(defvar shape-value (shape-call 1))
(defconst shape-const '(1 . 2))
(defcustom shape-custom 3 \"Custom.\" :type 'integer)
(defclass shape-class (shape-parent) (shape-slot))
(cl-defstruct (shape-struct (:include shape-parent) (:constructor shape-make)) slot)
(ert-deftest shape-test () (should (shape-call 1)))
(defun shape-empty () \"Empty.\" (declare (interactive-only t)))
"
  "Emacs Lisp source covering function shapes, tokens and pcase patterns.")

(defun qg-elisp-tests--shape-references (contents)
  "Return references recorded while reading patterns and templates from CONTENTS."
  (with-temp-buffer
    (insert contents)
    (goto-char (point-min))
    (let ((symbols-with-pos-enabled t)
          (qg-shape--references nil))
      (qg-shape--pattern (read-positioning-symbols (current-buffer)) nil)
      (qg-shape--template (read-positioning-symbols (current-buffer)) nil 1)
      qg-shape--references)))

(ert-deftest qg-elisp-tests-shape-reader ()
  "Read function shapes, forwarders, references and string literals."
  (qg-elisp-tests--current
  (should (require 'qg-shape nil t))
  (let* ((directory (qg-elisp-tests--temporary-directory))
         (source (qg-elisp-tests--write directory "shape.el" qg-elisp-tests--shape-source)))
    (unwind-protect
        (let* ((manifest (qg-elisp-tests--shape-manifest directory (list source)))
               (command-line-args-left (list manifest))
               (default-directory (file-name-as-directory directory))
               (report (json-parse-string (with-output-to-string (qg-shape-main))
                                          :null-object nil :array-type 'list))
               (first (car (nth 1 (car report))))
               (returns (append (nth 5 first) nil)))
          (should (equal (nth 0 first) "shape-sample"))
          (should (equal (nth 0 (cadr (nth 1 (car report)))) "shape-target"))
          (should returns)
          (should (qg-shape--tokens '(if x (list "a" 1 [2]) nil)))
          (should (qg-shape--constant-p '(quote x)))
          (should (qg-shape--constant-p :kw))
          (should-not (qg-shape--constant-p 'word))
          (should (qg-elisp-tests--shape-references
                   "(pred shape-target) (template ,b ,@c)"))
          (should (qg-elisp-tests--shape-references "[a] [a]")))
      (qg-elisp-tests--delete directory)))))

(defun qg-elisp-tests--shape-manifest (directory files)
  "Write a shape reader manifest for FILES in DIRECTORY and return its path."
  (let* ((entries (vconcat
                   (mapcar (lambda (file) (vector file (expand-file-name file directory))) files)))
         (rules (vconcat
                 (mapcar (lambda (rule)
                           (vector (symbol-name (car rule))
                                   (vconcat (mapcar #'symbol-name (cdr rule)))))
                         qg-elisp-tests--rules))))
    (qg-elisp-tests--json-file
     directory "shape-manifest.json" `((sources . ,entries) (rules . ,rules)))))

(ert-deftest qg-elisp-tests-comments-reader ()
  "Scan comments, character literals and reader failures in Emacs Lisp."
  (qg-elisp-tests--current
  (should (require 'qg-elisp-comments nil t))
  (let* ((directory (qg-elisp-tests--temporary-directory))
         (source (qg-elisp-tests--write
                  directory "sample.el"
                  ";;; sample.el --- Fixture  -*- lexical-binding: t; -*-
;;; Commentary:
;;; A section marker comment.
;;; Code:

;; a plain comment with ? and ;
(defun sample () \"Text ; inside a string, ? too\" ?a ?b)
"))
         (missing (expand-file-name "missing.el" directory)))
    (unwind-protect
        (let* ((report (qg-elisp-tests--batch-report (list source missing) #'qg-elisp-comments--main))
               (rows (aref (aref (aref report 0) 1) 0))
               (second-row (aref report 1)))
          (should (member ";; a plain comment with ? and ;"
                          (mapcar (lambda (row) (aref row 1)) (append rows nil))))
          (should (stringp (aref second-row 2)))
          (with-temp-buffer
            (insert "#!/usr/bin/env emacs\n")
            (delay-mode-hooks (emacs-lisp-mode))
            (goto-char (point-min))
            (let ((buffer-file-coding-system 'utf-8-unix))
              (should (equal (qg-elisp-comments--shebang) "#!/usr/bin/env emacs"))
              (should (equal (qg-elisp-comments--first-code) 3))))
          (should (qg-elisp-comments--character-p (point-min))))
      (qg-elisp-tests--delete directory)))))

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

(ert-deftest qg-elisp-tests-mutation-reader ()
  "Generate mutation spans for a selected definition in a manifest."
  (qg-elisp-tests--current
  (should (fboundp 'qg-elisp-mutation--main))
  (let* ((directory (qg-elisp-tests--temporary-directory))
         (source (qg-elisp-tests--write directory "shape.el" qg-elisp-tests--shape-source))
         (manifest (qg-elisp-tests--shape-manifest directory (list source)))
         (line (with-temp-buffer
                 (insert qg-elisp-tests--shape-source)
                 (goto-char (point-min))
                 (search-forward "(defun shape-target")
                 (line-number-at-pos))))
    (unwind-protect
        (let* ((command-line-args-left (list "shape-target" (number-to-string line) manifest))
               (rows (json-parse-string (with-output-to-string
                                          (qg-elisp-mutation--main))
                                        :null-object nil :array-type 'list)))
          (should (consp rows))
          (should (equal (nth 4 (car rows)) "reach")))
      (qg-elisp-tests--delete directory)))))



(defconst qg-elisp-tests--graph-source
  ";;; graph.el --- Graph fixture  -*- lexical-binding: t; -*-
;;; Commentary:
;;; Graph forms.
;;; Code:
(require 'cl-lib)
(require 'feature \"other.el\")
(require 'feature \"bad//path.el\")
(require 'feature (compute))
(require (compute) \"x.el\")
(defconst graph-root (file-name-directory (or load-file-name buffer-file-name)))
(defvar graph-sibling (expand-file-name \"../fixtures/\" graph-root))
(defvar graph-abs \"/absolute/path\")
(setq graph-root computed)
(load \"relative.el\")
(load \"relative.el\" nil nil t)
(load \"relative.el\" nil nil nil t)
(load-file \"loaded.el\")
(load (expand-file-name \"expanded.el\" graph-root) nil t)
(load (expand-file-name \"missing\" graph-sibling) nil nil nil t)
(load (expand-file-name \"abs\" \"/abs/path\"))
(load (expand-file-name \"bad\" \"../escape\"))
(load \"./bad.el\")
(load (expand-file-name bad graph-root))
(load \"escape/../../bad.el\" nil t)
(load-file \"file.el\" nil nil nil)
(load \"relative.el\" nil t t)
(provide 'graph-feature)
(progn (provide 'graph-nested))
(provide (compute))
(provide 'graph-feature '(sub one))
(provide 'graph-feature unsupported)
(defun graph-later ()
  \"Later.\"
  (require 'feature)
  (let ((graph-root \"x\")) (load (expand-file-name \"x.el\" graph-root)))
  (let* ((one (require 'feature)) (two 2))
    (cl-flet ((local (x) (load \"inside.el\")))
      (local one)))
  (cl-labels ((inner (y) (call-process \"prog\" nil nil nil y)))
    (inner 1))
  (condition-case err
      (error \"bad\")
    (error (load \"handler.el\")))
  (cond ((eq 1 1) (load \"cond.el\")))
  (pcase value ((pred symbolp) (load \"pcase.el\")))
  (funcall #'graph-later)
  (apply 'graph-later nil)
  (mapcar (lambda (item) (load \"lambda.el\")) '(1))
  (with-eval-after-load 'graph-feature
    (require 'feature)
    (load \"deferred.el\"))
  (eval-when-compile (require 'feature))
  `(template ,(require 'feature) ,@(list (load \"template.el\")))
  (defvar graph-var)
  (declare-function graph-later \"x\")
  (quote (load \"quoted.el\"))
  (function (lambda () (load \"fun.el\")))
  (call-process \"prog\" nil nil nil \"arg\")
  (make-process :name \"n\" :command (list \"prog\"))
  (unknown-call 1)
  (setq graph-bound 1)
  (progn (load \"nested-progn.el\")))
(provide 'graph-end)
"
  "Emacs Lisp source covering graph walker forms and declarations.")

(defun qg-elisp-tests--graph-report (directory files)
  "Run the graph reader for FILES in DIRECTORY and return its report JSON text."
  (let* ((manifest (qg-elisp-tests--json-file
                    directory "graph-manifest.json" `((sources . ,(vconcat files)))))
         (report (expand-file-name "graph-report.json" directory)))
    (let ((default-directory (file-name-as-directory directory))
          (command-line-args-left (list manifest report)))
      (qg-graph--main))
    (with-temp-buffer
      (insert-file-contents report)
      (buffer-string))))

(ert-deftest qg-elisp-tests-graph-reader ()
  "Walk graph declarations and collect kinds, launches and outside rows."
  (qg-elisp-tests--current
  (should (require 'qg-graph nil t))
  (let* ((directory (qg-elisp-tests--temporary-directory))
         (source (qg-elisp-tests--write directory "graph.el" qg-elisp-tests--graph-source))
         (missing (expand-file-name "missing.el" directory)))
    (unwind-protect
        (let* ((rows
                (with-temp-buffer
                  (insert qg-elisp-tests--graph-source)
                  (goto-char (point-min))
                  (let ((symbols-with-pos-enabled t)
                        (qg-graph--file-load-bases (make-hash-table :test 'eq))
                        forms)
                    (should (hash-table-p qg-graph--file-load-bases))
                    (while (progn (forward-comment (point-max)) (not (eobp)))
                      (push (read-positioning-symbols (current-buffer)) forms))
                    (qg-graph--walk (nreverse forms) "pkg/graph.el"))))
               (kinds (mapcar (lambda (row) (alist-get 'kind (qg-graph--protocol row))) rows)))
          (should (member "provider" kinds))
          (should (member "feature-lookup" kinds))
          (should (member "filename-lookup" kinds))
          (should (member "outside" kinds))
          (should (member "launch" kinds))
          (should (member "definition" kinds))
          (should (member "call" kinds))
          (should (member "binding" kinds))
          (should (qg-graph--canonical-filename-p "dir/file.el"))
          (should-not (qg-graph--canonical-filename-p "dir/../file.el"))
          (should (equal (qg-graph--path-parts "a/../b" '("pkg")) '("pkg" "b")))
          (should (eq (qg-graph--path-parts "../../escape" '("pkg")) 'escape))
          (should (equal (qg-graph--tail '(a b c d) 2) '(c d)))
          (should (equal (qg-graph--base-problem 'escape)
                         "expanded load base escapes the checkout"))
          (should (equal (qg-graph--base-problem 'absolute)
                         "expanded load base is not checkout-relative"))
          (should (equal (qg-graph--base-problem 'ambiguous)
                         "ambiguous expanded load base"))
          (should (equal (qg-graph--base-problem 'computed)
                         "computed expanded load base"))
          (should (qg-graph--relative-path-p "a/b.el"))
          (should-not (qg-graph--relative-path-p "/abs"))
          (should-not (qg-graph--relative-path-p "~/home"))
          (should-not (qg-graph--relative-path-p "a/$b"))
          (should (equal (qg-graph--provider-row '(provide 'sample '(sub))) 'sample))
          (should-not (qg-graph--provider-row '(provide 'sample 37)))
          (should (qg-graph--expanded-form-p
                   '(expand-file-name "file.el" (file-name-directory load-file-name))))
          (should (equal (qg-graph--protocol
                          '(reader-error 2 "reader" "broken" "detail"))
                         '((kind . "reader-error") (line . 2) (stage . "reader")
                           (message . "broken is outside the extractor"))))
          (should (equal (qg-graph--expanded-base
                          '(expand-file-name "child.el"
                                             (file-name-directory load-file-name))
                          '("pkg"))
                         '("pkg" "child.el")))
          (should (eq (qg-graph--expanded-base '(expand-file-name "/abs" root) nil)
                      'absolute))
          (should (eq (qg-graph--expanded-base '(expand-file-name computed root) nil)
                      'computed))
          (should (qg-graph--expanded-literal-p "dir/file.el"))
          (should-not (qg-graph--expanded-literal-p "dir/.."))
          (should (equal (qg-graph--expanded-parts-result "child.el" '("pkg"))
                         '("pkg" "child.el")))
          (should (equal (qg-graph--expanded-parts-result "../escape" nil)
                         "expanded load filename escapes the checkout"))
          (should (equal (qg-graph--expanded-parts-result "" nil)
                         "unusable expanded load filename"))
          (let ((visible (make-hash-table :test 'eq)))
            (qg-graph--imported-base 'base 'name visible)
            (qg-graph--imported-base 'other 'name visible)
            (should (eq (gethash 'name visible) 'ambiguous)))
          (let* ((definitions (make-hash-table :test 'equal))
                 (providers (make-hash-table :test 'eq))
                 (feature 'feature-provider)
                 (base (make-hash-table :test 'eq))
                 (consumer (make-hash-table :test 'equal)))
            (puthash 'root base base)
            (puthash 'root 'found base)
            (puthash feature (list "provider.el") providers)
            (puthash "provider.el" base definitions)
            (puthash "consumer.el" consumer definitions)
            (let ((visible (qg-graph--imported-bases
                            (list (list 'require (list 'quote feature)))
                            "consumer.el" definitions providers)))
              (should (eq (gethash 'root visible) 'found))))
          (should-not (qg-graph--unique-provider nil nil))
          (should-not (qg-graph--unique-provider '("a" "b") nil))
          (should (equal (qg-graph--unique-provider '("provider.el") nil)
                         "provider.el"))
          (should-not (qg-graph--unique-provider '("provider.el") '("provider.el")))
          (let* ((comma (intern ","))
                 (splice (intern ",@"))
                 (template (list 'a (vector (list comma 'b))
                                 (list splice '(list 'c))))
                 (calls nil))
            (qg-graph--walk-template
             template 1 (lambda (item role) (push (list item role) calls)) 'deferred)
            (should calls))
          (let ((calls nil))
            (qg-graph--walk-template
             (list (intern "`") (list (intern ",@") (list (intern ",@") 'value)))
             1 (lambda (item role) (push (list item role) calls)) 'deferred)
            (should calls))
          (let ((outside (qg-graph--unresolved-evidence
                          '(require feature "other.el") 'require '("pkg"))))
            (should outside))
          (should-not (qg-graph--unresolved-evidence '(require (compute)) 'require '("pkg")))
          (should (qg-graph--unresolved-evidence '(load "file.el") 'load '("pkg")))
          (let ((text (qg-elisp-tests--graph-report directory (list source missing))))
            (should (string-match-p "graph-feature" text))
            (should (string-match-p "reader-error" text))))
      (qg-elisp-tests--delete directory)))))

(ert-deftest qg-elisp-tests-helper-contracts ()
  "Exercise single-caller helpers through their reported contracts."
  (qg-elisp-tests--current
  (should (require 'qg-api nil t))
  (should (require 'qg-definitions nil t))
  (should (require 'qg-elisp-comments nil t))
  (should (require 'qg-graph nil t))
  (should (require 'qg-names nil t))
  (should (require 'qg-shape nil t))
  (should (require 'qg-variant nil t))
  (let* ((directory (qg-elisp-tests--temporary-directory))
         (source (qg-elisp-tests--write
                  directory "helper.el"
                  "(defun sample () \"Text.\")\n"))
         (missing (expand-file-name "missing.el" directory))
         (request (qg-elisp-tests--json-file
                   directory "request.json" '((tests . ()))))
         (results (make-hash-table :test 'equal))
         (definitions (make-hash-table :test 'equal))
         (providers (make-hash-table :test 'eq))
         (origins (make-hash-table :test 'equal))
         (tests (make-hash-table :test 'equal))
         (forms-table (make-hash-table :test 'equal))
         (definition-table (make-hash-table :test 'equal))
         (assertion-table (make-hash-table :test 'equal))
         (outcomes (make-hash-table :test 'equal))
         (failures (make-hash-table :test 'equal))
         (errors (make-hash-table :test 'equal))
         (collection (make-hash-table :test 'equal))
         (bases (make-hash-table :test 'eq)))
    (unwind-protect
        (with-temp-buffer
          (insert "(require 'feature)\n(provide 'feature)\n"
                  "(call-process \"prog\" nil nil nil \"arg\")\n"
                  "(defun sample (x) (load \"a.el\"))\n")
          (delay-mode-hooks (emacs-lisp-mode))
          (goto-char (point-min))
          (let (positioned)
            (while (progn (forward-comment (point-max)) (not (eobp)))
              (push (read-positioning-symbols (current-buffer)) positioned))
            (setq positioned (nreverse positioned))
            (let* ((symbols-with-pos-enabled t)
                   (require-form (nth 0 positioned))
                   (call-form (nth 2 positioned))
                   (defun-form (nth 3 positioned))
                   (call-head (car call-form))
                   (subjects (make-hash-table :test 'equal))
                   (state (list nil))
                   (comma (intern ",")))
              (puthash 'feature (list "provider.el") providers)
              (should-not (qg-api--clause nil))
              (should-not (qg-api--clause-body nil))
              (should (equal (qg-api--command-arguments 'sample nil nil) '(nil)))
              (should-not (qg-api--cookie (car defun-form)))
              (should (equal (qg-api--definition-detail (car defun-form) defun-form t)
                             ["defun" "load"]))
              (should-not (qg-api--given-launcher 'sample nil))
              (should (equal (qg-api--launch-words 'sample nil nil) '(nil)))
              (should-not (qg-api--quoted-list-p nil))
              (should (qg-api--reference-p (car defun-form)))
              (should (stringp (qg-definitions--stub 'sample)))
              (should (equal (qg-elisp-comments--file source) [[] 1 1 nil nil nil]))
              (should (equal (car (qg-elisp-comments--input source))
                             "(defun sample () \"Text.\")\n"))
              (should-not (qg-elisp-child--probe-collect nil origins tests))
              (should-not (qg-elisp-child--probe-definitions-report
                           tests forms-table definition-table assertion-table))
              (should (functionp (qg-elisp-child--probe-entry
                                  nil origins tests forms-table definition-table
                                  assertion-table outcomes failures)))
              (cl-letf (((symbol-function 'qg-elisp-child--run-tests)
                         (lambda (&rest _arguments) (error "Stop"))))
                (qg-elisp-child--probe-execute
                 directory "missing.el" nil origins tests forms-table
                 definition-table assertion-table outcomes failures
                 errors collection)
                (should (equal (gethash "<suite startup>" errors) "Stop")))
              (should (equal (qg-elisp-child--probe-nested-assertions
                              (list (list 'should 'sample)))
                             '((should sample))))
              (should-not (qg-elisp-child--probe-outcomes nil outcomes failures))
              (should (eq (qg-elisp-child--probe-request request) :null))
              (qg-graph--base-provider-progns
               (list '(progn (provide 'feature))) "sample.el" providers)
              (should (member "sample.el" (gethash 'feature providers)))
              (should-not (qg-graph--call-name nil))
              (should (equal (caar (qg-graph--call-record call-form call-head))
                             '(kind . "call")))
              (should (qg-graph--callable-name-p 'sample))
              (should (equal (alist-get 'kind
                                        (qg-graph--declaration require-form 'require 'top nil bases))
                             "feature-lookup"))
              (should (equal (qg-graph--declaration-arity 'require) 4))
              (should (eq (qg-graph--definition-body-role 'sample 'top) 'calls))
              (should (eq (qg-graph--expanded-base-value nil bases) 'computed))
              (should-not (qg-graph--expanded-directory-p nil))
              (should (equal (qg-graph--expanded-load nil bases)
                             "computed expanded load filename"))
              (should-not (qg-graph--expanded-load-form-p nil 'load))
              (should-not (qg-graph--expanded-parts nil bases))
              (should (qg-graph--filename-kind-p nil))
              (should-not (qg-graph--filename-problem nil))
              (should-not (qg-graph--head-name nil))
              (should (equal (alist-get 'kind (qg-graph--launch-row call-form call-head))
                             "launch"))
              (should (qg-graph--load-arguments-p nil nil))
              (should (hash-table-p (qg-graph--load-bases nil nil)))
              (should-not (qg-graph--load-name-result nil nil nil nil))
              (should (qg-graph--path-characters-p "a.el"))
              (should (equal (qg-graph--path-step "a" nil) '("a")))
              (should (qg-graph--provide-subfeatures-p nil))
              (qg-graph--read-file missing results definitions providers)
              (qg-graph--record-walk missing results definitions providers)
              (should (equal (alist-get 'kind (qg-graph--require require-form 1 "feature" 'top))
                             "feature-lookup"))
              (should (equal (qg-graph--require-evidence nil nil nil nil)
                             '((feature-key . [110 105 108]))))
              (should (qg-graph--require-form-p require-form))
              (should (equal (alist-get 'kind
                                        (qg-graph--require-lookup 1 "feature" 'feature nil))
                             "feature-lookup"))
              (should-not (qg-graph--require-operand nil nil nil nil))
              (should-not (qg-graph--require-problem nil nil))
              (should-not (qg-graph--required-provider require-form providers nil))
              (should-not (qg-graph--role-p nil nil))
              (should-not (qg-graph--template-unquote
                           (list comma 'sample) 1 #'ignore 'top))
              (should (qg-graph--template-unquote-p (list comma 'sample)))
              (should-not (qg-graph--visit-call nil))
              (should-not (qg-graph--visit-case-clauses nil 'calls))
              (should-not (qg-graph--visit-fallback nil 'top))
              (should (qg-graph--visit-handler 'require))
              (should-not (qg-graph--visit-handlers nil 'calls))
              (should-not (qg-graph--visit-let-entry nil nil nil))
              (should-not (qg-graph--record-local-functions nil))
              (should-not (qg-graph--visit-local-bodies nil))
              (should-not (qg-graph--walk-source missing nil definitions providers))
              (should-not (qg-names--assignments nil))
              (should (qg-names--declaration-p 'defvar nil))
              (should-not (qg-names--definition nil))
              (should-not (qg-names--definition-body nil nil))
              (should (equal (qg-names--definition-rows nil nil nil) '(nil)))
              (should-not (qg-names--dispatch-form nil nil))
              (should-not (qg-names--form-handler nil))
              (should-not (qg-names--single-binding-p nil nil))
              (should-not (qg-names--unquote-list nil 1))
              (should-not (qg-names--unquote-pair (list comma 'sample) 1))
              (should (equal (qg-shape--call-record call-head 'sample nil)
                             '(["sample" 3 [] t])))
              (should (eq (qg-shape--call-target 'sample nil) 'sample))
              (should-not (qg-shape--children nil nil))
              (should-not (qg-shape--handler nil))
              (should-not (qg-shape--indirect-call-p nil nil))
              (should-not (qg-shape--indirect-target nil nil))
              (should-not (qg-shape--invocation-children nil nil nil))
              (should (vectorp (qg-shape--strings)))
              (should-not (qg-shape--walk-case-clause nil nil nil))
              (should-not (qg-shape--walk-invocation nil nil nil))
              (should-not (qg-shape--walk-list nil nil nil))
              (should (vectorp (qg-variant--branch-set nil #'ignore)))
              (should-not (qg-variant--comparison nil))
              (should-not (qg-variant--comparison-row nil nil))
              (should-not (qg-variant--cond nil))
              (should-not (qg-variant--operands nil))
              (should-not (qg-variant--table-row nil))
              (should (vectorp (qg-variant--walk-all nil)))
              (should-not (qg-variant--walk-cond nil subjects state))
              (should (eq (alist-get 'deferred
                                     (qg-graph--require require-form 1 "feature" 'deferred))
                          t))
              (should (equal (qg-graph--expanded-load
                              '(expand-file-name "child.el" root) bases)
                             "computed expanded load base")))))
      (qg-elisp-tests--delete directory)))
(let* ((directory (qg-elisp-tests--temporary-directory))
         (suite "suite.el")
         (report-file "probe-report.json")
         (request-file "request.json")
         (selected-file "selected-request.json"))
    (qg-elisp-tests--write directory suite
                           "(ert-deftest qg-elisp-probe-first () \"Temp.\" (should t))\n")
    (qg-elisp-tests--write directory "suite2.el"
                           "(ert-deftest qg-elisp-probe-second () \"Temp.\" (should t))\n")
    (unwind-protect
        (cl-letf (((symbol-function 'qg-elisp-child--test-id)
                   (lambda (test) (symbol-name (ert-test-name test))))
                  ((symbol-function 'qg-elisp-child--run-tests)
                   (lambda (root suite-name callback)
                     (let ((load-file-name (expand-file-name suite-name root)))
                       (load (expand-file-name suite-name root) nil t))
                     (funcall callback
                              (if (equal suite-name "suite.el")
                                  '(member qg-elisp-probe-first)
                                '(member qg-elisp-probe-second)))))
                  ((symbol-function 'qg-elisp-child--write)
                   (lambda (file document)
                     (with-temp-file file
                       (insert (json-encode document))))))
          (let* ((request (qg-elisp-tests--json-file directory request-file '((tests . ()))))
                 (report (expand-file-name report-file directory)))
            (qg-elisp-child--probe-run directory suite report request)
            (should (string-match-p "qg-elisp-probe-first"
                                    (with-temp-buffer
                                      (insert-file-contents report)
                                      (buffer-string)))))
          (let* ((request (qg-elisp-tests--json-file
                           directory selected-file
                           '((tests . ((qg-elisp-probe-second . "suite2.el"))))))
                 (report (expand-file-name report-file directory)))
            (qg-elisp-child--probe-run directory "suite2.el" report request)
            (should (string-match-p "\"passed\""
                                    (with-temp-buffer
                                      (insert-file-contents report)
                                      (buffer-string))))))
      (qg-elisp-tests--delete directory))
    (should (equal (qg-elisp-child--probe-assertions '(should (list (should-not x) '(should y))))
                   '((should (list (should-not x) '(should y))))))
    (should (qg-elisp-child--probe-assertion-head-p 'should-error))
    (should (equal (qg-elisp-child--probe-failure '(ert-test-failed nil))
                   [["assertion" nil nil]]))
    (should (equal (qg-elisp-child--probe-failure '(void-function sample))
                   [["missing_definition" "sample" nil]]))
    (should (equal (qg-elisp-child--probe-failure '(error "x")) [["other" nil nil]]))
    (let* ((test (make-ert-test :name 'sample :body (lambda () t)))
           (passed (make-ert-test-passed))
           (failed (make-ert-test-failed
                    :condition '(ert-test-failed nil) :backtrace nil :infos nil))
           (skipped (make-ert-test-skipped
                     :condition nil :backtrace nil :infos nil)))
      (should (equal (qg-elisp-child--probe-result-outcome test passed) "passed"))
      (should (equal (qg-elisp-child--probe-result-outcome test failed) "failed"))
      (should (equal (qg-elisp-child--probe-result-outcome test skipped) "skipped"))
      (should-not (qg-elisp-child--probe-result-outcome test 37))
      (let ((definitions (make-hash-table :test 'equal))
            (assertions (make-hash-table :test 'equal)))
        (qg-elisp-child--probe-record-definition
         "sample" '(sample nil "Doc." (should t)) definitions assertions)
        (should (stringp (gethash "sample" definitions)))
        (should (stringp (gethash "sample" assertions))))
      (cl-letf (((symbol-function 'qg-elisp-child--test-id)
                 (lambda (_test) "sample")))
        (let ((outcomes (make-hash-table :test 'equal))
              (failures (make-hash-table :test 'equal)))
          (qg-elisp-child--probe-record-result test failed outcomes failures)
          (should (equal (gethash "sample" outcomes) "failed"))
          (should (gethash "sample" failures)))))
    (let ((errors (make-hash-table :test 'equal))
          (collection (make-hash-table :test 'equal)))
      (qg-elisp-child--probe-record-startup '(error "Boom") errors collection)
      (should (equal (gethash "<suite startup>" errors) "Boom"))
      (should (gethash "<suite startup>" collection)))
    (let ((origins (make-hash-table :test 'equal))
          (registered nil))
      (let ((load-file-name "/tmp/root/suite.el"))
        (qg-elisp-child--probe-record-origin
         'sample 'ignored origins (lambda (name test) (setq registered (cons name test))) "/tmp/root/"))
      (should (equal (gethash "sample" origins) "suite.el"))
      (should registered))
    (let ((forms (make-hash-table :test 'equal)))
      (qg-elisp-child--probe-record-form '(sample nil "Doc.") forms (lambda (&rest body) body))
      (should (gethash "sample" forms))))))

(provide 'qg-elisp-tests)
(ert-run-tests-batch-and-exit t)
;;; qg-elisp-tests.el ends here
