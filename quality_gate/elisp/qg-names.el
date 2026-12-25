;;; qg-names.el --- Read the binding names of positioned Lisp forms  -*- lexical-binding: t; -*-
;;; Commentary:
;;; Code:

(require 'cl-lib)
(require 'seq)
(require 'qg-elisp-list)
(require 'qg-elisp-walk)

(defconst qg-names--definition-kinds
  `((function defun defmacro defsubst cl-defun cl-defmacro cl-defsubst
               cl-defmethod cl-defgeneric cl-deftype)
    (symbol defvar defvar-local defconst defcustom defvar-keymap defgroup
            defface defclass cl-defstruct define-symbol-macro cl-define-compiler-macro
            define-derived-mode define-minor-mode define-globalized-minor-mode)
    (quoted defalias defvaralias define-obsolete-function-alias
            define-obsolete-variable-alias define-error fset defsetf gv-define-setter
            gv-define-simple-setter))
  "Definition heads grouped by the namespace kind of their name.")

(defconst qg-names--quoted-name
  `(quote function setf)
  "Operand heads that wrap a defined symbol name in quoted position.")

(defconst qg-names--set-forms
  `(setq setq-default setopt)
  "Forms whose alternating operands assign variables.")

(defconst qg-names--binding-forms
  `(let let* if-let if-let* when-let when-let* and-let*)
  "Binding forms that introduce local variables.")

(defconst qg-names--flet-forms
  `(cl-flet cl-labels cl-macrolet)
  "Forms that introduce local function definitions.")

(defconst qg-names--do-forms
  `(dolist dotimes cl-dolist cl-dotimes dolist-with-progress-reporter)
  "Loop forms whose first operand binds one iteration variable.")

(defconst qg-names--cl-do-forms
  `(cl-do cl-do*)
  "Command-loop forms whose bindings list carries variable names.")

(defconst qg-names--case-forms
  `(pcase pcase-exhaustive cl-case cl-ecase cl-typecase)
  "Pattern matching forms whose clauses hold binding names.")

(defconst qg-names--clause-forms
  `(cond)
  "Forms whose clauses are forms without an operator head.")

(defconst qg-names--condition-forms
  `(condition-case condition-case-unless-debug)
  "Handler forms that bind one error variable before their body.")

(defconst qg-names--task-tag (make-symbol "qg-names-task")
  "Uninterned tag marking a child form task in a names entry list.")

(defun qg-names--task (form)
  "Return a child form task for FORM."
  (cons qg-names--task-tag form))

(defun qg-names--tasks (forms)
  "Return child form tasks for the elements of FORMS."
  (mapcar #'qg-names--task (qg-elisp-walk-elements forms)))

(defun qg-names--ignored-p (symbol name)
  "Return whether SYMBOL or NAME must not be reported as a binding."
  (or (memq symbol '(nil t)) (string-prefix-p "&" name) (keywordp symbol)))

(defun qg-names--row (symbol global)
  "Build a naming row for SYMBOL, marked global when GLOBAL is set."
  (when (and (symbolp symbol) (symbol-with-pos-p symbol))
    (let ((name (symbol-name symbol)))
      (unless (qg-names--ignored-p symbol name)
        (vector (line-number-at-pos (symbol-with-pos-pos symbol)) name
                (if global t :json-false))))))

(defun qg-names--arguments (arguments)
  "Collect naming entries from function ARGUMENTS."
  (let ((rest arguments) entries)
    (while (consp rest)
      (let* ((argument (pop rest))
             (name (if (consp argument) (car argument) argument)))
        (setq entries
              (append entries
                      (list (qg-names--row name nil))
                      (when (consp argument)
                        (list (qg-names--row
                               (car-safe (cdr-safe (cdr-safe argument))) nil)
                              (qg-names--task
                               (car-safe (cdr-safe argument)))))))))
    entries))

(defun qg-names--bindings (bindings index)
  "Collect naming entries from BINDINGS, skipping names when INDEX is set."
  (let ((rest bindings) entries)
    (while (consp rest)
      (let* ((binding (pop rest))
             (name (if (consp binding) (car binding) binding)))
        (when (and (consp binding) (not index))
          (setq entries (append entries (list (qg-names--row name nil)))))
        (when (consp binding)
          (setq entries (append entries
                                (qg-names--tasks (cdr-safe binding)))))))
    (if (and (null entries) index) nil entries)))

(defun qg-names--clauses (clauses)
  "Collect naming entries from pcase or case CLAUSES."
  (let ((rest clauses) entries)
    (while (consp rest)
      (setq entries (append entries (qg-names--tasks (cdr-safe (pop rest))))))
    entries))

(defun qg-names--assignments (operands)
  "Collect naming entries from the alternating assignment OPERANDS."
  (let ((rest operands) entries)
    (while (consp rest)
      (let ((name (pop rest)))
        (setq entries (append entries
                              (list (qg-names--row name nil))
                              (if (consp rest)
                                  (list (qg-names--task (pop rest)))
                                nil)))))
    entries))

(defun qg-names--definition (head)
  "Classify HEAD as a function, symbol or quoted definition."
  (car (cl-find-if (lambda (entry) (memq head (cdr entry))) qg-names--definition-kinds)))

(defun qg-names--definition-name (head operand kind)
  "Return the defined name for HEAD with OPERAND and KIND."
  (cond ((and (eq head 'cl-defstruct) (consp operand)) (car operand))
        ((memq (car-safe operand) qg-names--quoted-name)
         (car-safe (cdr-safe operand)))
        ((memq head '(defsetf gv-define-setter gv-define-simple-setter)) operand)
        ((not (eq kind 'quoted)) operand)))

(defun qg-names--declaration-p (head operands)
  "Return whether HEAD with OPERANDS only declares a variable name."
  (let ((entry (qg-elisp-list-definition head)))
    (and entry (null (qg-elisp-list-definition head (cons head operands))))))

(defun qg-names--definition-body (operands kind)
  "Collect naming entries from definition OPERANDS of KIND."
  (if (eq kind 'function)
      (let ((tail (cdr-safe operands)))
        (while (and (consp tail) (keywordp (car tail)))
          (setq tail (cdr tail)))
        (append (qg-names--arguments (car-safe tail))
                (qg-names--tasks (cdr-safe tail))))
    (qg-names--tasks (cdr-safe operands))))

(defun qg-names--definition-rows (head operands kind)
  "Collect naming entries for a definition HEAD with OPERANDS and KIND."
  (let ((operand (car-safe operands)))
    (append (list (unless (qg-names--declaration-p head operands)
                    (qg-names--row (qg-names--definition-name head operand kind) t)))
            (qg-names--definition-body operands kind))))

(defun qg-names--unquote-pair (form depth)
  "Collect names in unquote FORM at DEPTH."
  (let ((operand (car-safe (cdr-safe form))))
    (cond
     ((not (and (consp operand) (proper-list-p operand))) nil)
     ((= depth 1) (list (qg-names--task operand)))
     (t (qg-names--unquote-tasks operand (1- depth))))))

(defun qg-names--unquote-tasks (form depth)
  "Collect name entries from the template FORM at DEPTH."
  (let ((pending (list (cons form depth)))
        (seen (make-hash-table :test 'eq))
        entries)
    (while pending
      (let* ((task (pop pending))
             (current (car task))
             (at (cdr task)))
        (pcase (car-safe current)
          ('\` (push (cons (car-safe (cdr-safe current)) (1+ at)) pending))
          ((or '\, '\,@)
           (let ((operand (car-safe (cdr-safe current))))
             (if (= at 1)
                 (when (and (consp operand) (proper-list-p operand))
                   (setq entries (append entries (list (qg-names--task operand)))))
               (push (cons operand (1- at)) pending))))
          (_
           (cond
            ((consp current)
             (unless (gethash current seen)
               (puthash current t seen)
               (push (cons (cdr current) at) pending)
               (push (cons (car current) at) pending)))
            ((vectorp current)
             (unless (gethash current seen)
               (puthash current t seen)
               (dolist (item (reverse (append current nil)))
                 (push (cons item at) pending)))))))))
    entries))

(defun qg-names--unquote-list (form depth)
  "Collect naming entries from list or vector FORM at DEPTH."
  (qg-names--unquote-tasks form depth))

(defun qg-names--unquotes (form depth)
  "Collect naming entries from unquoted expressions in FORM at DEPTH."
  (qg-names--unquote-tasks form depth))

(defun qg-names--skip-form (_head _operands)
  "Collect no naming entries for a skipped form with HEAD and OPERANDS."
  nil)

(defun qg-names--quoted-form (_head operands)
  "Collect names from the quoted expression in OPERANDS."
  (qg-names--unquote-tasks (car-safe operands) 1))

(defun qg-names--forms-form (_head operands)
  "Collect names from each form in OPERANDS."
  (qg-names--tasks operands))

(defun qg-names--lambda-form (_head operands)
  "Collect names from the lambda arguments and body in OPERANDS."
  (append (qg-names--arguments (car-safe operands))
          (qg-names--tasks (cdr-safe operands))))

(defun qg-names--set-form (_head operands)
  "Collect names assigned by the alternating OPERANDS."
  (qg-names--assignments operands))

(defun qg-names--flet-row (definition)
  "Collect naming entries from the local function DEFINITION."
  (append
   (list (qg-names--row (car-safe definition) nil))
   (qg-names--arguments (car-safe (cdr-safe definition)))
   (qg-names--tasks (cdr-safe (cdr-safe definition)))))

(defun qg-names--flet-form (_head operands)
  "Collect names from local function definitions and body in OPERANDS."
  (let ((bindings (car-safe operands))
        (entries (qg-names--tasks (cdr-safe operands)))
        (rest nil))
    (setq rest bindings)
    (let (head-entries)
      (while (consp rest)
        (setq head-entries
              (append head-entries (qg-names--flet-row (pop rest)))))
      (append head-entries entries))))

(defun qg-names--single-binding-p (head bindings)
  "Return whether HEAD binds one symbol BINDINGS list rather than a list."
  (and (consp bindings) (symbolp (car bindings))
       (memq head '(if-let when-let))))

(defun qg-names--binding-form (head operands)
  "Collect names from the binding form HEAD with OPERANDS."
  (let ((bindings (car-safe operands)))
    (append (qg-names--bindings
             (if (qg-names--single-binding-p head bindings)
                 (list bindings)
               (qg-elisp-walk-elements bindings))
             nil)
            (qg-names--tasks (cdr-safe operands)))))

(defun qg-names--do-form (_head operands)
  "Collect names from the iteration bindings and body in OPERANDS."
  (append (qg-names--tasks (cdr-safe (car-safe operands)))
          (qg-names--tasks (cdr-safe operands))))

(defun qg-names--cl-do-form (_head operands)
  "Collect names from the command-loop bindings and body in OPERANDS."
  (append (qg-names--bindings (qg-elisp-walk-elements (car-safe operands)) t)
          (qg-names--tasks (cdr-safe operands))))

(defun qg-names--condition-form (_head operands)
  "Collect names from the error handler form with OPERANDS."
  (append
   (list (qg-names--row (car-safe operands) nil))
   (list (qg-names--task (car-safe (cdr-safe operands))))
   (qg-names--clauses (cdr-safe (cdr-safe operands)))))

(defun qg-names--cond-form (_head operands)
  "Collect names from the clauses in OPERANDS."
  (let ((rest operands) entries)
    (while (consp rest)
      (setq entries (append entries
                            (qg-names--tasks (pop rest)))))
    entries))

(defun qg-names--case-form (_head operands)
  "Collect names from the pattern and clauses in OPERANDS."
  (append (list (qg-names--task (car-safe operands)))
          (qg-names--clauses (cdr-safe operands))))

(defconst qg-names--form-handlers
  (list
   (cons 'qg-names--skip-form '(quote))
   (cons 'qg-names--quoted-form (list (intern "`")))
   (cons 'qg-names--forms-form '(function))
   (cons 'qg-names--lambda-form '(lambda))
   (cons 'qg-names--set-form qg-names--set-forms)
   (cons 'qg-names--flet-form qg-names--flet-forms)
   (cons 'qg-names--binding-form qg-names--binding-forms)
   (cons 'qg-names--do-form qg-names--do-forms)
   (cons 'qg-names--cl-do-form qg-names--cl-do-forms)
   (cons 'qg-names--condition-form qg-names--condition-forms)
   (cons 'qg-names--cond-form qg-names--clause-forms)
   (cons 'qg-names--case-form qg-names--case-forms))
  "Mapping from form head symbols to their naming handlers.")

(defun qg-names--form-handler (head)
  "Return the naming handler declared for form HEAD, or nil."
  (car (cl-find-if (lambda (entry) (memq head (cdr entry))) qg-names--form-handlers)))

(defun qg-names--dispatch-form (head operands)
  "Collect naming entries from a form with HEAD and OPERANDS."
  (let ((handler (qg-names--form-handler head)))
    (if handler
        (funcall handler head operands)
      (append (when (consp head) (list (qg-names--task head)))
              (qg-names--tasks operands)))))

(defun qg-names--expand (form)
  "Return the naming entries of one Lisp form FORM."
  (when (and (consp form) (proper-list-p form))
    (let* ((head (car form))
           (operands (cdr form))
           (kind (qg-names--definition head)))
      (if kind
          (qg-names--definition-rows head operands kind)
        (qg-names--dispatch-form head operands)))))

(defun qg-names--collect (entries)
  "Resolve naming entries into rows without using the Lisp stack."
  (let ((pending entries) rows)
    (while pending
      (let ((item (pop pending)))
        (if (and (consp item) (eq (car item) qg-names--task-tag))
            (dolist (entry (reverse (qg-names--expand (cdr item))))
              (push entry pending))
          (push item rows))))
    (nreverse rows)))

(defun qg-names--form (form)
  "Collect naming rows from one Lisp form FORM."
  (qg-names--collect (list (qg-names--task form))))

(defun qg-names--forms (forms)
  "Collect naming rows from each form in FORMS."
  (when (proper-list-p forms)
    (qg-names--collect (qg-names--tasks forms))))

(defun qg-names--main ()
  "Write one naming report for every file in the batch manifest."
  (qg-elisp-list-report (lambda (forms) (delq nil (qg-names--forms forms)))))

(provide 'qg-names)
;;; qg-names.el ends here
