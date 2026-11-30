;;; qg-elisp-generality.el --- Read definitions and their uses  -*- lexical-binding: t; -*-
;;; Commentary:
;;; Code:

(require 'cl-lib)
(require 'json)
(declare-function qg-swallowed-children "qg-elisp-swallowed")
(declare-function qg-swallowed-list-body "qg-elisp-swallowed")
(defvar qg-swallowed-body-readers)

(defvar qg-generality-locals nil
  "Bindings visible to the reader in the current Lisp body.")

(defun qg-generality-symbol (item)
  "Return the bare symbol for ITEM when it is a symbol."
  (and (symbolp item) (bare-symbol item)))

(defun qg-generality-target (form)
  "Return the literal function or variable name in FORM."
  (when (memq (car-safe form) '(quote function))
    (qg-generality-symbol (cadr form))))

(defun qg-generality-self-evaluating-p (form)
  "Return non-nil when FORM denotes itself."
  (or (numberp form) (stringp form) (vectorp form)
      (memq form '(nil t)) (keywordp (qg-generality-symbol form))))

(defun qg-generality-literal (form)
  "Return a printable literal value for FORM, or nil for a computed value."
  (let ((print-symbols-bare t)
        (print-escape-newlines t))
    (cond
     ((eq (car-safe form) 'quote) (prin1-to-string (cadr form)))
     ((qg-generality-self-evaluating-p form) (prin1-to-string form)))))

(defun qg-generality-row (head kind &rest fields)
  "Locate a KIND of use at HEAD and append its FIELDS."
  (apply #'vector (line-number-at-pos (symbol-with-pos-pos head)) kind fields))

(defun qg-generality-parameter (arg mode)
  "Describe the name and lambda-list MODE of ARG."
  (let ((name (if (consp arg) (car arg) arg)))
    (cond
     ((and (eq mode '&key) (consp name))
      (vector (symbol-name (cadr name)) "&key" (symbol-name (car name))))
     ((qg-generality-symbol name) (vector (symbol-name name) (symbol-name mode))))))

(defun qg-generality-parameters (arguments)
  "Describe positional and keyword parameters in ARGUMENTS."
  (let ((mode 'required) rows)
    (dolist (arg (nreverse (qg-swallowed-list-body arguments)))
      (let ((symbol (qg-generality-symbol arg)))
        (if (and symbol (string-prefix-p "&" (symbol-name symbol)))
            (setq mode symbol)
          (push (qg-generality-parameter arg mode) rows)
          (when (memq mode '(&rest &body))
            (setq mode '&aux)))))
    (vconcat (nreverse rows))))

(defun qg-generality-table (form)
  "Classify a single-entry alist or plist literal in FORM."
  (when (eq (car-safe form) 'quote)
    (pcase (cadr form)
      (`(,(pred consp)) "alist")
      (`(,(pred symbolp) ,_) "plist"))))

(defun qg-generality-binding (head name value)
  "Record binding NAME and the candidate lookup table in VALUE at HEAD."
  (when (qg-generality-symbol name)
    (list (qg-generality-row head "binding" (symbol-name name) (qg-generality-table value)))))

(defun qg-generality-write (head name value)
  "Record assignment of VALUE to NAME at HEAD."
  (when (qg-generality-symbol name)
    (cons (qg-generality-row head "write" (symbol-name name) (qg-generality-literal value))
          (qg-generality-binding head name value))))

(defun qg-generality-write-pairs (head pairs)
  "Record assignment PAIRS written by HEAD."
  (let (rows)
    (while (consp pairs)
      (let ((name (pop pairs)) (value (pop pairs)))
        (setq rows (nconc (qg-generality-write head name value) rows))))
    rows))

(defun qg-generality-custom-writes (head settings)
  "Record custom SETTINGS applied by HEAD."
  (cl-loop for setting in settings
           for spec = (and (eq (car-safe setting) 'quote) (cadr setting))
           when (consp spec)
           append (qg-generality-write head (car spec) (cadr spec))))

(defun qg-generality-references (form)
  "Find literal function references nested in a computed FORM."
  (cond
   ((qg-generality-target form) (list (symbol-name (qg-generality-target form))))
   ((consp form)
    (nconc (qg-generality-references (car form)) (qg-generality-references (cdr form))))))

(defun qg-generality-computed (head target)
  "Record the computed TARGET of the call at HEAD."
  (let* ((binding (assq (qg-generality-symbol target) qg-generality-locals))
         (references (qg-generality-references (if binding (cadr binding) target))))
    (qg-generality-row head "computed" (vconcat references))))

(defun qg-generality-apply-arguments (operands)
  "Return OPERANDS with their final literal list spliced, or `:dynamic'."
  (let* ((tail (car (last operands)))
         (fixed (butlast operands)))
    (pcase (car-safe tail)
      ('quote
       (if (proper-list-p (cadr tail))
           (append fixed (mapcar (lambda (value) (list 'quote value)) (cadr tail)))
         :dynamic))
      ('list (append fixed (cdr tail)))
      (_ (if (null tail) fixed :dynamic)))))

(defun qg-generality-invoke (head form)
  "Describe a higher-order call in FORM at HEAD."
  (let* ((target (cadr form))
         (name (qg-generality-target target))
         (operands (cddr form))
         (arguments (if (eq head 'apply) (qg-generality-apply-arguments operands) operands)))
    (list (cond
           ((not name) (qg-generality-computed head target))
           ((eq arguments :dynamic) (qg-generality-row head "unpacked" (symbol-name name)))
           (t (qg-generality-call head name arguments))))))

(defun qg-generality-call (head name operands)
  "Describe a call to NAME with OPERANDS at HEAD."
  (qg-generality-row
   head "call" (symbol-name name)
   (vconcat (mapcar #'qg-generality-literal operands))
   (vconcat (mapcar (lambda (operand)
                      (let ((symbol (qg-generality-symbol operand)))
                        (and (keywordp symbol) (symbol-name symbol))))
                    operands))))

(defun qg-generality-lookup (head form index kind)
  "Record lookup of an INDEX operand in FORM at HEAD with table KIND."
  (let* ((operand (nth index form))
         (name (qg-generality-symbol operand))
         (binding (assq name qg-generality-locals)))
    (cond
     (binding (qg-generality-local-table binding kind))
     (name (list (qg-generality-row head "lookup" (symbol-name name) kind)))
     ((equal kind (qg-generality-table operand))
      (list (qg-generality-row head "literal_lookup" "<table literal>"))))))

(defun qg-generality-local-table (binding kind)
  "Record a local BINDING holding a one-entry table of KIND."
  (when (equal kind (qg-generality-table (cadr binding)))
    (let ((name (caddr binding)))
      (list (qg-generality-row name "literal_lookup" (symbol-name name))))))

(defconst qg-generality-lookups
  '((assq 2 "alist") (assoc 2 "alist") (assq-default 2 "alist")
    (alist-get 2 "alist") (rassq 2 "alist") (rassoc 2 "alist")
    (plist-get 1 "plist") (plist-member 1 "plist") (lax-plist-get 1 "plist"))
  "Lookup forms with their table operand and table kind.")

(defun qg-generality-function (head form)
  "Record the signature of function FORM at HEAD."
  (list (qg-generality-row head "function" (symbol-name (cadr form))
                          (qg-generality-parameters (nth 2 form)))))

(defun qg-generality-custom (head form)
  "Record the customization variable in FORM at HEAD."
  (list (qg-generality-row head "custom" (symbol-name (cadr form))
                          (qg-generality-literal (nth 2 form)))))

(defun qg-generality-variable (head form)
  "Record the variable initialized by FORM at HEAD."
  (qg-generality-binding head (cadr form) (nth 2 form)))

(defun qg-generality-assign (head form)
  "Record assignments in FORM at HEAD."
  (qg-generality-write-pairs head (cdr form)))

(defun qg-generality-set (head form)
  "Record a quoted variable assignment in FORM at HEAD."
  (qg-generality-write head (qg-generality-target (cadr form)) (nth 2 form)))

(defun qg-generality-settings (head form)
  "Record Custom settings in FORM at HEAD."
  (qg-generality-custom-writes head (cdr form)))

(defun qg-generality-class (head form)
  "Record the class and its declared bases in FORM at HEAD."
  (let ((name (symbol-name (cadr form))))
    (list (qg-generality-row head "abstraction" "class" name)
          (qg-generality-row head "subclass" name
                            (vconcat (mapcar #'symbol-name (nth 2 form)))))))

(defun qg-generality-generic (head form)
  "Record a generic function and inline methods in FORM at HEAD."
  (let ((name (symbol-name (cadr form))))
    (append (qg-generality-function head form)
            (list (qg-generality-row head "abstraction" "generic" name))
            (cl-loop for option in (nthcdr 3 form)
                     when (eq (car-safe option) :method)
                     collect (qg-generality-method-row head name (cdr option))))))

(defun qg-generality-method-row (head name tail)
  "Record a method for NAME with its qualifiers and specializers in TAIL at HEAD."
  (let ((print-symbols-bare t)
        qualifiers)
    (while (keywordp (qg-generality-symbol (car tail)))
      (push (pop tail) qualifiers))
    (qg-generality-row head "method" name
                       (prin1-to-string (cons qualifiers (mapcar #'cdr-safe (car tail)))))))

(defun qg-generality-method (head form)
  "Record the generic implementation in FORM at HEAD."
  (list (qg-generality-method-row head (symbol-name (cadr form)) (cddr form))))

(defconst qg-generality-readers
  '((defun . qg-generality-function) (cl-defun . qg-generality-function)
    (defmacro . qg-generality-function) (cl-defmacro . qg-generality-function)
    (defsubst . qg-generality-function) (cl-defsubst . qg-generality-function)
    (defcustom . qg-generality-custom)
    (defvar . qg-generality-variable) (defvar-local . qg-generality-variable)
    (defconst . qg-generality-variable)
    (setq . qg-generality-assign) (setq-default . qg-generality-assign)
    (setq-local . qg-generality-assign)
    (setopt . qg-generality-assign)
    (set . qg-generality-set) (set-default . qg-generality-set)
    (set-default-toplevel-value . qg-generality-set) (set-variable . qg-generality-set)
    (customize-set-variable . qg-generality-set) (customize-save-variable . qg-generality-set)
    (custom-set-variables . qg-generality-settings)
    (cl-defgeneric . qg-generality-generic) (cl-defmethod . qg-generality-method)
    (defclass . qg-generality-class)
    (funcall . qg-generality-invoke) (apply . qg-generality-invoke))
  "Reader functions for definitions, assignments and higher-order calls.")

(defun qg-generality-use (head form)
  "Record an ordinary call FORM and any table lookup at HEAD."
  (let ((lookup (assq head qg-generality-lookups)))
    (cons (qg-generality-call head (bare-symbol head) (cdr form))
          (when lookup
            (qg-generality-lookup head form (nth 1 lookup) (nth 2 lookup))))))

(defun qg-generality-events (form head)
  "Return definition and use events in FORM headed by HEAD."
  (unless (memq head '(quote function \`))
    (let ((reader (alist-get head qg-generality-readers)))
      (if reader
          (funcall reader head form)
        (qg-generality-use head form)))))

(defun qg-generality-method-body (form)
  "Return the body of method FORM after its qualifiers and arguments."
  (let ((body (cddr form)))
    (while (keywordp (qg-generality-symbol (car body)))
      (pop body))
    (cdr body)))

(defun qg-generality-cond-body (form)
  "Return evaluated expressions from the clauses of FORM."
  (apply #'append (mapcar #'qg-swallowed-list-body (cdr form))))

(defun qg-generality-pattern-body (form)
  "Return the expression and clause bodies in pattern dispatch FORM."
  (cons (cadr form) (apply #'append (mapcar #'cdr-safe (cddr form)))))

(defconst qg-generality-body-readers
  '((function . ignore) (defclass . ignore) (cl-defgeneric . ignore)
    (defvar . qg-generality-initializer) (defvar-local . qg-generality-initializer)
    (defconst . qg-generality-initializer) (defcustom . qg-generality-initializer)
    (cl-defmethod . qg-generality-method-body)
    (cl-defsubst . cdddr) (cl-defmacro . cdddr)
    (cond . qg-generality-cond-body)
    (pcase . qg-generality-pattern-body) (cl-case . qg-generality-pattern-body))
  "Readers for evaluated expressions in forms with special syntax.")

(defun qg-generality-initializer (form)
  "Return the variable initializer in FORM."
  (list (nth 2 form)))

(defun qg-generality-children (form head)
  "Return evaluated children of FORM headed by HEAD."
  (cond
   ((alist-get head qg-generality-body-readers)
    (copy-sequence (funcall (alist-get head qg-generality-body-readers) form)))
   ((or (eq head '\`) (alist-get head qg-swallowed-body-readers))
    (qg-swallowed-children form head))
   ((symbolp head) (qg-swallowed-list-body (cdr form)))
   (t (qg-swallowed-list-body form))))

(defun qg-generality-let-binding (binding)
  "Describe BINDING with its initializer and positioned name."
  (let* ((positioned (if (consp binding) (car binding) binding))
         (name (qg-generality-symbol positioned)))
    (when name (list name (car-safe (cdr-safe binding)) positioned))))

(defun qg-generality-let (form sequential)
  "Read local bindings and the body of FORM, with SEQUENTIAL initializers for let*."
  (let ((qg-generality-locals qg-generality-locals)
        (bindings (delq nil (mapcar #'qg-generality-let-binding (cadr form))))
        rows)
    (dolist (binding bindings)
      (let ((value (cadr binding)) (name (caddr binding)))
        (setq rows (nconc (qg-generality-forms value)
                          (list (qg-generality-row name "write" (symbol-name name)
                                                   (qg-generality-literal value)))
                          rows)))
      (when sequential (push binding qg-generality-locals)))
    (unless sequential
      (setq qg-generality-locals (append bindings qg-generality-locals)))
    (nconc (mapcan #'qg-generality-forms (cddr form)) rows)))

(defun qg-generality-forms (form)
  "Collect definition and use events from FORM without evaluating it."
  (let ((pending (list form)) rows)
    (while pending
      (let* ((current (pop pending))
             (head (car-safe current)))
        (when (consp current)
          (if (memq head '(let let*))
              (setq rows (nconc (qg-generality-let current (eq head 'let*)) rows))
            (when (and (symbol-with-pos-p head) (proper-list-p current))
              (setq rows (nconc (qg-generality-events current head) rows)))
            (setq pending (nconc (qg-generality-children current head) pending))))))
    rows))

(defun qg-generality-read (path)
  "Collect definition and use events from PATH with the positioned reader."
  (let ((read-circle nil)
        (symbols-with-pos-enabled t)
        rows)
    (load-with-code-conversion
     (expand-file-name path) path nil t
     (lambda (buffer filename)
       (with-current-buffer buffer
         (let ((load-read-function
                (lambda (stream)
                  (let ((load-read-function nil))
                    (setq rows (nconc (qg-generality-forms (read-positioning-symbols stream)) rows)))
                  nil)))
           (eval-buffer buffer nil filename)))))
    (vconcat (nreverse rows))))

(defun qg-generality-main ()
  "Write one reader report for every file in the batch manifest."
  (require 'qg-elisp-swallowed)
  (let* ((manifest (pop command-line-args-left))
         (paths (with-temp-buffer
                  (insert-file-contents manifest)
                  (json-parse-buffer :array-type 'list))))
    (princ (json-encode
            (vconcat (mapcar (lambda (path)
                               (condition-case failure
                                   (vector path (qg-generality-read path) nil)
                                 (error (vector path nil (error-message-string failure)))))
                             paths))))))

(when (bound-and-true-p edebug-all-defs)
  (require 'ert)
  (ert-deftest qg-generality-reader-coverage ()
    "Exercise the positioned reader with calls, settings and lookups."
    (let ((source (make-temp-file "qg-generality-source-"))
          (manifest (make-temp-file "qg-generality-manifest-")))
      (unwind-protect
          (progn
            (with-temp-file source
              (insert "(defun qg-example (x &optional y &rest more) (list x y more))\n"
                      "(cl-defun qg-key (&key ((:width size) 3)) size)\n"
                      "(cl-defun qg-rest (&rest args) args)\n"
                      "(qg-example 1 \"word\" [1] nil t :x computed)\n"
                      "(funcall #'qg-key :width 3)\n"
                      "(apply #'qg-example 1 '(2))\n"
                      "(apply #'qg-example '(1 . 2))\n"
                      "(apply #'qg-example (list 1 2))\n"
                      "(apply #'qg-example nil)\n"
                      "(apply #'qg-example args)\n"
                      "(funcall (if var #'qg-example 'qg-key))\n"
                      "(defcustom qg-config 3 \"Fixture.\")\n"
                      "(set-default 'qg-config 3)\n"
                      "(setq qg-config 4)\n"
                      "(custom-set-variables '(qg-config 5))\n"
                      "(defconst qg-table '((x . 1)))\n"
                      "(assq 'x qg-table)\n"
                      "(plist-get '(:x 1) :x)\n"
                      "(let ((table '((x . 1)))) (assq 'x table))\n"
                      "(let* ((fn #'qg-example)) (funcall fn) (assq 'x fn))\n"
                      "(cl-defgeneric qg-method (x) (:method ((x integer)) x))\n"
                      "(cl-defmethod qg-method :around ((x string)) x)\n"
                      "(defclass qg-base () ()) (defclass qg-leaf (qg-base) ())\n"
                      "(cond (flag (qg-example 3)))\n"
                      "(pcase flag ('ready (qg-example 3)))\n"
                      "`(list ,(qg-example 3))\n"
                      "((lambda () (qg-example 3)))\n"
                      "(setq qg-generality-fixture-evaluated t)\n"))
            (with-temp-file manifest
              (insert (json-encode (vector source (concat source "/missing")))))
            (let* ((command-line-args-left (list manifest))
                   (report (json-parse-string (with-output-to-string (qg-generality-main))))
                   (rows (aref (aref report 0) 1))
                   (events (mapcar (lambda (row) (aref row 1)) (append rows nil))))
              (dolist (kind '("function" "call" "unpacked" "computed" "custom" "write"
                              "binding" "lookup" "literal_lookup" "abstraction" "method" "subclass"))
                (should (member kind events)))
              (should (stringp (aref (aref report 1) 2)))
              (should-not (boundp 'qg-generality-fixture-evaluated))))
        (delete-file source)
        (delete-file manifest)))))

(provide 'qg-elisp-generality)
;;; qg-elisp-generality.el ends here
