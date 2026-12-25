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
  "Collect naming rows from function ARGUMENTS."
  (mapcan (lambda (argument)
            (let ((name (if (consp argument) (car argument) argument)))
              (append (list (qg-names--row name nil))
                      (when (consp argument)
                        (cons (qg-names--row (nth 2 argument) nil)
                              (qg-names--forms (list (cadr argument))))))))
          arguments))

(defun qg-names--bindings (bindings index)
  "Collect naming rows from BINDINGS, skipping initializers when INDEX is set."
  (mapcan (lambda (binding)
            (let ((name (if (consp binding) (car binding) binding)))
              (cons (unless index (qg-names--row name nil))
                    (when (consp binding) (qg-names--forms (cdr binding))))))
          bindings))

(defun qg-names--clauses (clauses)
  "Collect naming rows from pcase or case CLAUSES."
  (mapcan (lambda (clause) (qg-names--forms (cdr-safe clause))) clauses))

(defun qg-names--assignments (operands)
  "Collect naming rows from the alternating assignment OPERANDS."
  (let (rows)
    (while operands
      (push (qg-names--row (pop operands) nil) rows)
      (setq rows (nconc (qg-elisp-walk-later #'qg-names--form (pop operands)) rows)))
    rows))

(defun qg-names--definition (head)
  "Classify HEAD as a function, symbol or quoted definition."
  (car (cl-find-if (lambda (entry) (memq head (cdr entry))) qg-names--definition-kinds)))

(defun qg-names--definition-name (head operand kind)
  "Return the defined name for HEAD with OPERAND and KIND."
  (cond ((and (eq head 'cl-defstruct) (consp operand)) (car operand))
        ((memq (car-safe operand) qg-names--quoted-name) (cadr operand))
        ((memq head '(defsetf gv-define-setter gv-define-simple-setter)) operand)
        ((not (eq kind 'quoted)) operand)))

(defun qg-names--declaration-p (head operands)
  "Return whether HEAD with OPERANDS only declares a variable name."
  (let ((entry (qg-elisp-list-definition head)))
    (and entry (null (qg-elisp-list-definition head (cons head operands))))))

(defun qg-names--definition-body (operands kind)
  "Collect naming rows from definition OPERANDS of KIND."
  (if (eq kind 'function)
      (let ((tail (seq-drop-while #'keywordp (cdr operands))))
        (append (qg-elisp-walk-later #'qg-names--arguments (car tail))
                (qg-elisp-walk-later #'qg-names--forms (cdr tail))))
    (qg-names--forms (cdr operands))))

(defun qg-names--definition-rows (head operands kind)
  "Collect naming rows for a definition HEAD with OPERANDS and KIND."
  (let ((operand (car operands)))
    (cons (unless (qg-names--declaration-p head operands)
            (qg-names--row (qg-names--definition-name head operand kind) t))
          (qg-names--definition-body operands kind))))

(defun qg-names--unquote-pair (form depth)
  "Collect names in unquote FORM at DEPTH."
  (let ((operand (car (cdr form))))
    (if (= depth 1)
        (qg-elisp-walk-later #'qg-names--form operand)
      (qg-elisp-walk-later #'qg-names--unquotes operand (1- depth)))))

(defun qg-names--unquote-list (form depth)
  "Collect names inside list or vector FORM at DEPTH."
  (qg-elisp-list-unquote-elements form depth #'qg-names--unquotes))

(defun qg-names--unquotes (form depth)
  "Collect naming rows from unquoted expressions in FORM at DEPTH."
  (pcase (car-safe form)
    ('\` (qg-elisp-walk-later #'qg-names--unquotes (car (cdr form)) (1+ depth)))
    ((or '\, '\,@) (qg-names--unquote-pair form depth))
    (_ (qg-names--unquote-list form depth))))

(defun qg-names--skip-form (_head _operands)
  "Collect no naming rows for a skipped form with HEAD and OPERANDS."
  nil)

(defun qg-names--quoted-form (_head operands)
  "Collect names from the quoted expression in OPERANDS."
  (qg-names--unquotes (car operands) 1))

(defun qg-names--forms-form (_head operands)
  "Collect names from each form in OPERANDS."
  (qg-names--forms operands))

(defun qg-names--lambda-form (_head operands)
  "Collect names from the lambda arguments and body in OPERANDS."
  (nconc (qg-elisp-walk-later #'qg-names--arguments (car operands))
         (qg-names--forms (cdr operands))))

(defun qg-names--set-form (_head operands)
  "Collect names assigned by the alternating OPERANDS."
  (qg-names--assignments operands))

(defun qg-names--flet-row (definition)
  "Collect names from the local function DEFINITION."
  (cons (qg-names--row (car definition) nil)
        (qg-names--lambda-form (car definition) (cdr definition))))

(defun qg-names--flet-form (_head operands)
  "Collect names from local function definitions and body in OPERANDS."
  (nconc (mapcan (lambda (definition) (qg-elisp-walk-later #'qg-names--flet-row definition))
                 (car operands))
         (qg-names--forms (cdr operands))))

(defun qg-names--single-binding-p (head bindings)
  "Return whether HEAD binds one symbol BINDINGS list rather than a list."
  (and (consp bindings) (symbolp (car bindings))
       (memq head '(if-let when-let))))

(defun qg-names--binding-form (head operands)
  "Collect names from the binding form HEAD with OPERANDS."
  (let ((bindings (car operands)))
    (nconc (qg-names--bindings
            (if (qg-names--single-binding-p head bindings) (list bindings) bindings)
            nil)
           (qg-names--forms (cdr operands)))))

(defun qg-names--do-form (_head operands)
  "Collect names from the iteration bindings and body in OPERANDS."
  (nconc (qg-names--forms (cdar operands)) (qg-names--forms (cdr operands))))

(defun qg-names--cl-do-form (_head operands)
  "Collect names from the command-loop bindings and body in OPERANDS."
  (nconc (qg-names--bindings (car operands) t) (qg-names--forms (cdr operands))))

(defun qg-names--condition-form (_head operands)
  "Collect names from the error handler form with OPERANDS."
  (cons (qg-names--row (car operands) nil)
        (nconc (qg-elisp-walk-later #'qg-names--form (cadr operands)) (qg-names--clauses (cddr operands)))))

(defun qg-names--cond-form (_head operands)
  "Collect names from the clauses in OPERANDS."
  (mapcan #'qg-names--forms operands))

(defun qg-names--case-form (_head operands)
  "Collect names from the pattern and clauses in OPERANDS."
  (nconc (qg-elisp-walk-later #'qg-names--form (car operands)) (qg-names--clauses (cdr operands))))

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
  "Collect naming rows from a form with HEAD and OPERANDS."
  (let ((handler (qg-names--form-handler head)))
    (if handler
        (funcall handler head operands)
      (nconc (when (consp head) (qg-elisp-walk-later #'qg-names--form head))
             (qg-names--forms operands)))))

(defun qg-names--form (form)
  "Collect naming rows from one Lisp form FORM."
  (when (and (consp form) (proper-list-p form))
    (let* ((head (car form))
           (operands (cdr form))
           (kind (qg-names--definition head)))
      (if kind
          (qg-names--definition-rows head operands kind)
        (qg-names--dispatch-form head operands)))))

(defun qg-names--forms (forms)
  "Collect naming rows from each form in FORMS."
  (when (proper-list-p forms)
    (mapcan (lambda (form) (qg-elisp-walk-later #'qg-names--form form)) forms)))

(defun qg-names--main ()
  "Write one naming report for every file in the batch manifest."
  (qg-elisp-list-report (lambda (forms) (delq nil (qg-names--forms forms)))))

(provide 'qg-names)
;;; qg-names.el ends here
