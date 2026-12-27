;;; qg-shape.el --- Read function shapes and tokens from Lisp definitions  -*- lexical-binding: t; -*-
;;; Commentary:
;;; Code:

(require 'cl-lib)
(require 'json)
(require 'seq)
(require 'qg-elisp-complexity)
(require 'qg-elisp-index)
(require 'qg-elisp-list)
(require 'qg-elisp-walk)

(defvar qg-shape--functions nil
  "Function shape rows collected from the current source file.")
(defvar qg-shape--next-index 0
  "Index of the next function in the file report.")
(defvar qg-shape--calls nil
  "Call site rows collected from the current source file.")
(defvar qg-shape--values nil
  "Value definition rows collected from the current source file.")
(defvar qg-shape--references nil
  "Variable and symbol reference rows collected from the source file.")

(defconst qg-shape--definition-heads
  `(defun cl-defun defmacro)
  "Function definition forms whose shapes are recorded.")

(defconst qg-shape--value-heads
  `(defvar defconst defcustom)
  "Variable definition forms whose bindings are recorded.")

(defconst qg-shape--type-heads
  `(cl-defstruct defclass)
  "Type definition forms whose fields and parents are recorded.")

(defconst qg-shape--set-heads
  `(setq setq-default setopt)
  "Forms whose paired operand values are walked directly.")

(defconst qg-shape--case-heads
  `(pcase pcase-exhaustive cl-case cl-ecase cl-typecase)
  "Pattern matching forms whose clauses hold patterns and bodies.")

(defun qg-shape--each (function items &rest arguments)
  "Call FUNCTION later on each of ITEMS followed by ARGUMENTS."
  (mapcan (lambda (item) (apply #'qg-elisp-walk-later function item arguments)) items))

(defun qg-shape--constant-p (form)
  "Return whether FORM is a self-evaluating literal value."
  (or (numberp form) (stringp form) (vectorp form) (keywordp form)
      (memq form '(t nil)) (eq (car-safe form) 'quote)))

(defun qg-shape--list-tokens (form)
  "Return the normalized token vector for cons list FORM."
  (let* ((elements (qg-elisp-walk-elements form))
         (tail (nthcdr (length elements) form)))
    (append '("(") (qg-shape--each #'qg-shape--tokens elements)
            (when tail (cons "." (qg-shape--tokens tail))) (list ")"))))

(defun qg-shape--special-symbol-p (form)
  "Return whether FORM names a special form or a complexity decision head."
  (and (symbolp form) (or (special-form-p form) (qg-elisp-complexity-rule form))))

(defun qg-shape--tokens (form)
  "Return the normalized token sequence for FORM."
  (cond ((consp form) (qg-shape--list-tokens form))
        ((stringp form) (list "S"))
        ((numberp form) (list "N"))
        ((vectorp form) (append '("[") (qg-shape--each #'qg-shape--tokens (append form nil)) (list "]")))
        ((qg-shape--special-symbol-p form) (list (symbol-name form)))
        (t (list "ID"))))

(defun qg-shape--parameters (args)
  "Return the symbol parameters from argument list ARGS."
  (when (proper-list-p args)
    (let ((names (mapcar (lambda (arg) (or (car-safe arg) arg))
                         (seq-remove (lambda (arg)
                                       (and (symbolp arg) (string-prefix-p "&" (symbol-name arg))))
                                     args))))
      (when (cl-every #'symbolp names) names))))

(defun qg-shape--forward-names (values)
  "Return sorted symbol names from VALUES, or nil when any value is not a symbol."
  (when (cl-every #'symbolp values)
    (sort (mapcar #'symbol-name values) #'string<)))

(defun qg-shape--forward-head-p (head parameters)
  "Return whether HEAD can be a forwarding callee using PARAMETERS."
  (and (symbolp head) (not (special-form-p head)) (not (memq head parameters))))

(defun qg-shape--forwarding (call parameters)
  "Describe forwarding call CALL with PARAMETERS, or nil."
  (when (and parameters (consp call) (proper-list-p call))
    (let* ((head (car call))
           (args (cdr call))
           (named (seq-remove #'qg-shape--constant-p args)))
      (when (and (qg-shape--forward-head-p head parameters)
                 (equal (qg-shape--forward-names named)
                        (qg-shape--forward-names parameters)))
        (vector (symbol-name head) (vconcat (mapcar #'symbol-name named))
                (- (length args) (length named)))))))

(defun qg-shape-definition (form head enclosing)
  "Record the function definition FORM headed by HEAD near ENCLOSING."
  (let* ((report (qg-elisp-complexity-definition nil form (cdr (qg-elisp-index-list head))))
         (index qg-shape--next-index)
         (name (alist-get 'name report))
         (body (cdddr form))
         (statements (if (stringp (car body)) (cdr body) body)))
    (push (vector name (alist-get 'line report) (alist-get 'end_line report) (alist-get 'cc report)
                  (qg-elisp-walk-print form)
                  (vconcat (qg-elisp-walk-rows #'qg-shape--each #'qg-shape--tokens statements))
                  (when (= (length statements) 1)
                    (qg-shape--forwarding (car statements) (qg-shape--parameters (nth 2 form))))
                  (vconcat
                   (mapcar (lambda (statement)
                             (vconcat (qg-elisp-walk-rows #'qg-shape--tokens statement)))
                           (qg-elisp-walk-rows #'qg-shape--each
                                               #'qg-elisp-complexity-decision-forms statements))))
          qg-shape--functions)
    (cl-incf qg-shape--next-index)
    (qg-shape--each #'qg-shape--walk body (cons index enclosing))))

(defun qg-shape--indirect-target (head form)
  "Return the quoted callable symbol targeted by FORM headed by HEAD, or nil."
  (when (memq head '(funcall apply))
    (let ((operand (cadr form)))
      (when (and (memq (car-safe operand) '(quote function))
                 (symbolp (cadr operand)))
        (cadr operand)))))

(defun qg-shape--call-target (head form)
  "Return the callable symbol targeted by FORM headed by HEAD."
  (or (qg-shape--indirect-target head form) head))

(defun qg-shape--call-record (head target enclosing)
  "Record the call to TARGET from HEAD within ENCLOSING."
  (unless (eq target head)
    (qg-shape--record-reference head enclosing "function" t))
  (push (vector (symbol-name target) (line-number-at-pos (symbol-with-pos-pos head))
                (vconcat enclosing) t)
        qg-shape--calls))

(defun qg-shape--call (form head enclosing)
  "Record the call form FORM headed by HEAD within ENCLOSING."
  (when (symbol-with-pos-p head)
    (qg-shape--call-record head (qg-shape--call-target head form) enclosing)))

(defun qg-shape--children (form head)
  "Return the evaluated child forms of FORM headed by HEAD."
  (pcase head
    ('cond (apply #'append (cdr form)))
    (_ (if (qg-elisp-list-body-reader head)
           (qg-elisp-list-children form head)
         (if (consp head) form (cdr form))))))

(defun qg-shape--record-reference (symbol enclosing namespace &optional direct)
  "Record symbol SYMBOL as a NAMESPACE reference in ENCLOSING."
  (when (symbol-with-pos-p symbol)
    (push (vector (symbol-name symbol)
                  (line-number-at-pos (symbol-with-pos-pos symbol))
                  (vconcat enclosing) namespace (if direct t :json-false))
          qg-shape--references)))

(defun qg-shape--quoted (form enclosing &optional direct)
  "Record references inside quoted data FORM in ENCLOSING.
Include DIRECT references when set."
  (cond ((symbol-with-pos-p form)
         (qg-shape--record-reference form enclosing "both" direct)
         nil)
        ((consp form)
         (qg-shape--each #'qg-shape--quoted (list (car form) (cdr form)) enclosing))
        ((vectorp form)
         (qg-shape--each #'qg-shape--quoted (append form nil) enclosing))))

(defun qg-shape--unquote-form-p (form)
  "Return whether FORM is a comma or comma-at unquote expression."
  (and (consp form) (symbolp (car-safe form))
       (member (symbol-name (car-safe form)) '("," ",@"))))

(defun qg-shape--template-list (form enclosing depth)
  "Record references in template list FORM at DEPTH in ENCLOSING."
  (cond ((eq (car-safe form) '\`)
         (qg-elisp-walk-later #'qg-shape--template (cadr form) enclosing (1+ depth)))
        ((qg-shape--unquote-form-p form)
         (if (= depth 1)
             (qg-elisp-walk-later #'qg-shape--walk (cadr form) enclosing)
           (qg-elisp-walk-later #'qg-shape--template (cadr form) enclosing (1- depth))))
        (t (qg-shape--each #'qg-shape--template (list (car form) (cdr form)) enclosing depth))))

(defun qg-shape--template (form enclosing depth)
  "Record references in template FORM at DEPTH in ENCLOSING."
  (cond ((symbol-with-pos-p form)
         (qg-shape--record-reference form enclosing "both")
         nil)
        ((consp form) (qg-shape--template-list form enclosing depth))
        ((vectorp form)
         (qg-shape--each #'qg-shape--template (append form nil) enclosing depth))))

(defun qg-shape--function-operand (form enclosing &optional direct)
  "Record the function operand of FORM in ENCLOSING.
Include DIRECT references when set."
  (if (symbol-with-pos-p (cadr form))
      (progn (qg-shape--record-reference (cadr form) enclosing "function" direct)
             nil)
    (qg-elisp-walk-later #'qg-shape--walk (cadr form) enclosing)))

(defun qg-shape--record-value (name)
  "Record a value binding named NAME for the current source."
  (when (symbol-with-pos-p name)
    (push (vector (symbol-name name) (line-number-at-pos (symbol-with-pos-pos name)))
          qg-shape--values)))

(defun qg-shape--value-definition (form _head enclosing)
  "Record a variable definition FORM headed by HEAD within ENCLOSING."
  (when (cddr form)
    (qg-shape--record-value (cadr form))
    (qg-elisp-walk-later #'qg-shape--walk (caddr form) enclosing)))

(defun qg-shape--type-definition (form head enclosing)
  "Record a class or struct definition FORM headed by HEAD within ENCLOSING."
  (let* ((declaration (cadr form))
         (name (if (consp declaration) (car declaration) declaration)))
    (qg-shape--record-value name)
    (if (qg-elisp-list-definition head)
        (qg-shape--each #'qg-shape--walk (caddr form) enclosing)
      (let ((parent (cadr (assq :include (seq-filter #'consp (cdr-safe declaration))))))
        (qg-elisp-walk-later #'qg-shape--walk parent enclosing)))))

(defun qg-shape--indirect-call-p (head form)
  "Return whether HEAD with FORM invokes a quoted callable symbol."
  (and (memq head '(funcall apply))
       (let ((operand (cadr form)))
         (and (memq (car-safe operand) '(quote function))
              (symbol-with-pos-p (cadr operand))))))

(defun qg-shape--invocation-children (form head enclosing)
  "Visit evaluated arguments of FORM headed by HEAD in ENCLOSING."
  (if (qg-shape--indirect-call-p head form)
      (let ((operand (cadr form)))
        (nconc (if (eq (car operand) 'quote)
                   (qg-shape--quoted (cadr operand) enclosing t)
                 (qg-shape--function-operand operand enclosing t))
               (qg-shape--each #'qg-shape--walk (cddr form) enclosing)))
    (qg-shape--each #'qg-shape--walk (qg-shape--children form head) enclosing)))

(defun qg-shape--pattern-cons (form enclosing)
  "Record references inside pcase pattern cons FORM within ENCLOSING."
  (cond ((eq (car form) 'quote) (qg-shape--quoted (cadr form) enclosing))
        ((eq (car form) 'pred) (qg-shape--function-operand form enclosing))
        ((eq (car form) 'guard) (qg-elisp-walk-later #'qg-shape--walk (cadr form) enclosing))
        ((or (qg-shape--unquote-form-p form) (eq (car-safe form) (intern "`")))
         (qg-elisp-walk-later #'qg-shape--pattern (cadr form) enclosing))
        (t (qg-shape--each #'qg-shape--pattern (list (car form) (cdr form)) enclosing))))

(defun qg-shape--pattern (form enclosing)
  "Record references inside pcase pattern FORM within ENCLOSING."
  (cond ((consp form) (qg-shape--pattern-cons form enclosing))
        ((vectorp form)
         (qg-shape--each #'qg-shape--pattern (append form nil) enclosing))))

(defun qg-shape--walk-definition (form head enclosing)
  "Record definition FORM headed by HEAD within ENCLOSING."
  (qg-shape-definition form head enclosing))

(defun qg-shape--walk-test (form _head enclosing)
  "Walk ERT test definition FORM headed by HEAD within ENCLOSING."
  (qg-shape--each #'qg-shape--walk (cdddr form) enclosing))

(defun qg-shape--walk-quote (form _head enclosing)
  "Record quoted data FORM headed by HEAD within ENCLOSING."
  (qg-shape--quoted (cadr form) enclosing))

(defun qg-shape--walk-template (form _head enclosing)
  "Record template FORM headed by HEAD within ENCLOSING."
  (qg-shape--template (cadr form) enclosing 1))

(defun qg-shape--walk-function (form _head enclosing)
  "Record the function form FORM headed by HEAD within ENCLOSING."
  (qg-shape--function-operand form enclosing))

(defun qg-shape--walk-lambda (form head enclosing)
  "Record lambda FORM headed by HEAD within ENCLOSING."
  (qg-shape--call form head enclosing)
  (qg-shape--each #'qg-shape--walk (cddr form) enclosing))

(defun qg-shape--walk-set (form head enclosing)
  "Record assignment FORM headed by HEAD within ENCLOSING."
  (qg-shape--call form head enclosing)
  (qg-shape--each #'qg-shape--walk
                  (cl-loop for value in (cddr form) by #'cddr collect value) enclosing))

(defun qg-shape--walk-case-clause (head clause enclosing)
  "Walk clause CLAUSE of case form HEAD within ENCLOSING."
  (nconc (qg-elisp-walk-later (pcase head
                                ('cl-typecase #'qg-shape--walk)
                                ((or 'cl-case 'cl-ecase) #'qg-shape--quoted)
                                (_ #'qg-shape--pattern))
                              (car-safe clause) enclosing)
         (qg-shape--each #'qg-shape--walk (cdr-safe clause) enclosing)))

(defun qg-shape--walk-case (form head enclosing)
  "Record case form FORM headed by HEAD within ENCLOSING."
  (qg-shape--call form head enclosing)
  (nconc (qg-elisp-walk-later #'qg-shape--walk (cadr form) enclosing)
         (mapcan (lambda (clause) (qg-shape--walk-case-clause head clause enclosing))
                 (cddr form))))

(defun qg-shape--walk-invocation (form head enclosing)
  "Record invocation FORM headed by HEAD within ENCLOSING."
  (qg-shape--call form head enclosing)
  (qg-shape--invocation-children form head enclosing))

(defconst qg-shape--handlers
  (list
   (cons 'qg-shape--walk-definition qg-shape--definition-heads)
   (cons 'qg-shape--value-definition qg-shape--value-heads)
   (cons 'qg-shape--type-definition qg-shape--type-heads)
   (cons 'qg-shape--walk-test '(ert-deftest))
   (cons 'qg-shape--walk-quote '(quote))
   (cons 'qg-shape--walk-template (list (intern "`")))
   (cons 'qg-shape--walk-function '(function))
   (cons 'qg-shape--walk-lambda '(lambda))
   (cons 'qg-shape--walk-set qg-shape--set-heads)
   (cons 'qg-shape--walk-case qg-shape--case-heads))
  "Mapping from handled form heads to the handler recording their shapes.")

(defun qg-shape--handler (head)
  "Return the shape handler for form HEAD, or nil."
  (car (cl-find-if (lambda (entry) (memq head (cdr entry))) qg-shape--handlers)))

(defun qg-shape--walk-list (form head enclosing)
  "Walk list FORM headed by HEAD within ENCLOSING."
  (let ((handler (qg-shape--handler head)))
    (if handler
        (funcall handler form head enclosing)
      (qg-shape--walk-invocation form head enclosing))))

(defun qg-shape--walk (form enclosing)
  "Walk executable Lisp FORM and record its shapes within ENCLOSING."
  (cond ((symbol-with-pos-p form)
         (qg-shape--record-reference form enclosing "value")
         nil)
        ((and (consp form) (proper-list-p form))
         (qg-shape--walk-list form (car form) enclosing))
        ((vectorp form) (qg-shape--quoted form enclosing))))

(defun qg-shape--strings ()
  "Return string literal rows with position from the current buffer."
  (vconcat (mapcar (lambda (entry) (vector (car entry) (line-number-at-pos (cadr entry))))
                   (qg-elisp-index-strings))))

(defun qg-shape--file (entry)
  "Read one shape manifest ENTRY and return its report row."
  (condition-case failure
      (let* ((path (car entry))
             (source (cadr entry))
             (input (qg-elisp-list-read-file source)))
        (if (stringp (car input))
            (qg-elisp-list-at-source
             (car input)
             (lambda ()
               (let ((qg-shape--functions nil)
                     (qg-shape--next-index 0)
                     (qg-shape--calls nil)
                     (qg-shape--values nil)
                     (qg-shape--references nil))
                 (qg-elisp-walk-rows #'qg-shape--each #'qg-shape--walk (cadr input) nil)
                 (vector path (vconcat (nreverse qg-shape--functions))
                         (vconcat (nreverse qg-shape--calls))
                         (vconcat (nreverse qg-shape--values)) nil
                         (vconcat (nreverse qg-shape--references))
                         (qg-shape--strings)))))
          (vector path nil nil nil (qg-elisp-list-error path input) [] [])))
    (error (vector (car entry) nil nil nil (error-message-string failure) [] []))))

(defun qg-shape-main ()
  "Write one function shape report for the source files in the batch manifest."
  (let* ((manifest (qg-elisp-list-manifest))
         (rules (mapcar (lambda (rule) (cons (intern (car rule)) (mapcar #'intern (cadr rule))))
                        (gethash "rules" manifest))))
    (qg-elisp-complexity-set-rules rules)
    (princ (qg-elisp-mask-json-encode (vconcat (mapcar #'qg-shape--file (gethash "sources" manifest)))))))

(provide 'qg-shape)
;;; qg-shape.el ends here
