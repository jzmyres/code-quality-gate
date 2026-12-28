;;; qg-elisp-tests.el --- Shared ERT fixtures for the gate helpers  -*- lexical-binding: t; -*-

;;; Commentary:
;;; Code:

(require 'cl-lib)

(require 'ert)

(require 'json)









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

(declare-function qg-elisp-walk-rows "qg-elisp-walk" (function &rest arguments))
(declare-function qg-elisp-walk-gather "qg-elisp-walk" (groups function &rest arguments))
(declare-function qg-elisp-walk-keep "qg-elisp-walk" (&rest variables))
(declare-function qg-elisp-walk-later "qg-elisp-walk" (function &rest arguments))
(declare-function qg-elisp-walk-print "qg-elisp-walk" (form))
(defvar qg-elisp-walk--scope)

(defun qg-elisp-tests--outcome (function &rest arguments)
  "Return the value of FUNCTION called with ARGUMENTS, or its error message."
  (condition-case failure
      (apply function arguments)
    (error (error-message-string failure))))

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
(defun variant-table-read (key) (cdr (assq key variant-table)))
(defun variant-custom-read (key) (cdr (assq key variant-custom)))
"
  "Emacs Lisp source covering variant dispatch forms and tables.")

(defconst qg-elisp-tests--shape-source
  (concat "(defun shape-sample (x &optional y)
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
(ert-" "deftest shape-test () (should (shape-call 1)))
(defun shape-empty () \"Empty.\" (declare (interactive-only t)))
")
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

(provide 'qg-elisp-tests-support)
;;; qg-elisp-tests.el ends here
