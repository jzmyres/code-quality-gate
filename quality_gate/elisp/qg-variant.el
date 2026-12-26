;;; qg-variant.el --- Read vocabulary literals and dispatch shapes from Lisp forms  -*- lexical-binding: t; -*-
;;; Commentary:
;;; Code:

(require 'cl-lib)
(require 'seq)
(require 'qg-elisp-index)
(require 'qg-elisp-list)
(require 'qg-elisp-walk)

(defconst qg-variant--operators
  `(eq eql equal string= string-equal)
  "Comparison operators that test one dispatch subject against a literal.")

(defconst qg-variant--function-heads
  `(defun defmacro cl-defun cl-defmacro)
  "Definition forms whose bodies hold dispatch shapes.")

(defconst qg-variant--table-heads
  `(defvar defconst defcustom)
  "Definition forms whose values hold literal lookup tables.")

(defconst qg-variant--ignored-heads
  `(quote \` defun defmacro cl-defun cl-defmacro)
  "Forms whose interior vocabulary literals are data declarations.")

(defun qg-variant--quoted-p (form)
  "Return whether FORM is a quoted single operand."
  (and (eq (car-safe form) 'quote) (eq (proper-list-p form) 2)))

(defun qg-variant--named-p (form)
  "Return whether FORM is a non-keyword symbol naming a variant."
  (and (symbolp form) (not (or (memq form '(t nil)) (keywordp form)))))

(defun qg-variant-atom (form)
  "Return the literal string named by atom FORM, or nil."
  (cond ((stringp form) form)
        ((qg-variant--named-p form) (symbol-name form))))

(defun qg-variant-literal (form)
  "Return the literal string in FORM including quoted atoms."
  (cond ((stringp form) form)
        ((qg-variant--quoted-p form) (qg-variant-atom (cadr form)))))

(defun qg-variant--subject-p (form)
  "Return whether FORM can be a dispatch subject."
  (cond ((symbolp form) (qg-variant--named-p form))
        ((consp form) (not (memq (car form) qg-variant--ignored-heads)))))

(defun qg-variant--operands (form)
  "Return the operands when FORM compares two terms with an operator."
  (when (and (memq (car-safe form) qg-variant--operators)
             (eq (proper-list-p form) 3))
    (list (cadr form) (caddr form))))

(defun qg-variant--comparison-row (left right)
  "Return the subject and value pair when LEFT or RIGHT is a literal."
  (let* ((left-value (qg-variant-literal left))
         (value (or left-value (qg-variant-literal right)))
         (subject (if left-value right left)))
    (when (and value (qg-variant--subject-p subject))
      (cons (qg-elisp-walk-print subject) value))))

(defun qg-variant--comparison (form)
  "Return the comparison subject and literal from FORM."
  (let ((operands (qg-variant--operands form)))
    (when operands
      (qg-variant--comparison-row (car operands) (cadr operands)))))

(defun qg-variant--add-test (form subjects)
  "Record a literal comparison in FORM under SUBJECTS."
  (when-let ((pair (qg-variant--comparison form)))
    (push (cdr pair) (gethash (car pair) subjects))))

(defun qg-variant--subject-sets (subjects)
  "Build a vector from the literal entries collected in SUBJECTS."
  (let (sets)
    (maphash (lambda (_subject values) (push (vconcat values) sets)) subjects)
    sets))

(defun qg-variant--cond (clauses)
  "Collect subject literal groups from cond CLAUSES."
  (let ((subjects (make-hash-table :test 'equal)))
    (dolist (clause clauses)
      (qg-variant--add-test (car-safe clause) subjects))
    (qg-variant--subject-sets subjects)))

(defun qg-variant--pcase (pattern)
  "Collect literal alternatives from pcase PATTERN."
  (if (eq (car-safe pattern) 'or)
      (mapcan (lambda (part) (qg-elisp-walk-later #'qg-variant--pcase part)) (cdr pattern))
    (when-let ((value (qg-variant-literal pattern))) (list value))))

(defun qg-variant--cl-case (pattern)
  "Collect literal alternatives from `cl-case' PATTERN."
  (unless (memq pattern '(t otherwise))
    (delq nil (mapcar #'qg-variant-atom (if (listp pattern) pattern (list pattern))))))

(defun qg-variant--branch-set (clauses reader)
  "Collect literal CLAUSES using READER into a vector."
  (vconcat (mapcan (lambda (clause) (qg-elisp-walk-rows reader (car-safe clause))) clauses)))

(defun qg-variant--walk-body (parts subjects state)
  "Walk each form in PARTS collecting SUBJECTS and shapes in STATE."
  (mapcan (lambda (part) (qg-elisp-walk-later #'qg-variant--walk part subjects state))
          (qg-elisp-walk-elements parts)))

(defun qg-variant--walk-pcase (form subjects state)
  "Walk pcase or `cl-case' FORM collecting SUBJECTS and shapes in STATE."
  (when (qg-variant--subject-p (cadr form))
    (let ((reader (if (eq (car form) 'pcase) #'qg-variant--pcase #'qg-variant--cl-case)))
      (push (list (qg-variant--branch-set (cddr form) reader)) (car state))))
  (nconc (qg-elisp-walk-later #'qg-variant--walk (cadr form) subjects state)
         (mapcan (lambda (clause) (qg-variant--walk-body (cdr-safe clause) subjects state))
                 (cddr form))))

(defun qg-variant--walk-cond (form subjects state)
  "Walk cond FORM collecting SUBJECTS and clause shapes in STATE."
  (push (qg-variant--cond (cdr form)) (car state))
  (mapcan (lambda (clause) (qg-variant--walk-body clause subjects state))
          (cdr form)))

(defun qg-variant--walk (form subjects state)
  "Walk one Lisp FORM collecting SUBJECTS and shapes in STATE."
  (when (consp form)
    (let ((head (car form)))
      (cond ((memq head qg-variant--ignored-heads))
            ((eq head 'cond) (qg-variant--walk-cond form subjects state))
            ((memq head '(pcase cl-case))
             (qg-variant--walk-pcase form subjects state))
            ((memq head '(if when))
             (qg-variant--add-test (cadr form) subjects)
             (qg-variant--walk-body (cdr form) subjects state))
            (t (qg-variant--walk-body form subjects state))))))

(defun qg-variant--walk-all (body)
  "Walk Lisp BODY collecting subjects and dispatch shapes."
  (let ((subjects (make-hash-table :test 'equal))
        (state (list nil)))
    (qg-elisp-walk-rows #'qg-variant--walk-body body subjects state)
    (vconcat (append (qg-variant--subject-sets subjects) (apply #'append (car state))))))

(defun qg-variant--table-keys (rows)
  "Return the keys of table ROWS when they are symbols or strings."
  (when (proper-list-p rows)
    (let ((keys (mapcar (lambda (row) (if (consp row) (car row) row)) rows)))
      (when (seq-every-p (lambda (key) (or (stringp key) (symbolp key))) keys)
        keys))))

(defun qg-variant-table (value)
  "Return the literal keys declared by table expression VALUE."
  (when (qg-variant--quoted-p value)
    (let ((keys (qg-variant--table-keys (cadr value))))
      (when keys
        (vconcat (delq nil (mapcar #'qg-variant-atom keys)))))))

(defun qg-variant--row (form name kind sets)
  "Build a dispatch row for FORM named NAME with KIND.
SETS holds the vocabulary groups for the row."
  (pcase-let ((`(,start . ,end) (qg-elisp-index-list (car form))))
    (vector (symbol-name name) kind
            (line-number-at-pos start) (line-number-at-pos (1- end)) sets)))

(defun qg-variant--table-row (form)
  "Return the dispatch table row for table definition FORM, or nil."
  (when-let ((keys (qg-variant-table (caddr form))))
    (qg-variant--row form (cadr form) "table" (vector keys))))

(defun qg-variant--rows-form (form)
  "Return the dispatch rows for definition FORM."
  (when (and (proper-list-p form) (symbolp (cadr form)))
    (cond ((memq (car form) qg-variant--function-heads)
           (list (qg-variant--row form (cadr form) "function" (qg-variant--walk-all (cdddr form)))))
          ((memq (car form) qg-variant--table-heads)
           (list (qg-variant--table-row form))))))

(defun qg-variant--line (form)
  "Return the source line of FORM."
  (let ((head (if (consp form) (car form) form)))
    (if (symbol-with-pos-p head)
        (line-number-at-pos (symbol-with-pos-pos head))
      (line-number-at-pos))))

(defun qg-variant--function-symbol (value)
  "Return the function symbol named by VALUE, or nil."
  (let ((item (pcase value
                (`(function ,name) name)
                (`(quote ,name) name)
                (_ value))))
    (and (qg-variant--named-p item) (symbol-name item))))

(defun qg-variant--table-value (tail)
  "Return the single value in table row TAIL, or nil."
  (cond ((symbolp tail) tail)
        ((and (proper-list-p tail) (= (length tail) 1)) (car tail))))

(defun qg-variant--table-entry (row)
  "Return an entry row from table ROW, or nil."
  (when (consp row)
    (let* ((key (qg-variant--key-name (car row)))
           (value (qg-variant--table-value (cdr row)))
           (name (and value (qg-variant--function-symbol value))))
      (when (and key name)
        (vector key (vector name) (qg-variant--line row))))))

(defun qg-variant--table-entries (datum)
  "Return entry rows from table DATUM."
  (when (proper-list-p datum)
    (delq nil (mapcar #'qg-variant--table-entry datum))))

(defun qg-variant--key-name (key)
  "Return the literal text of table KEY, or nil."
  (cond ((stringp key) key)
        ((qg-variant--named-p key) (symbol-name key))))

(defun qg-variant--variant-definition-row (form)
  "Return a definition row for FORM, or nil."
  (when (and (memq (car-safe form) qg-variant--function-heads)
             (symbolp (cadr form)))
    (let ((span (qg-variant--row form (cadr form) "function" (vector))))
      (vector "variant-definition" (symbol-name (cadr form)) (aref span 2) (aref span 3)))))

(defun qg-variant--variant-table-row (form)
  "Return a function table row for FORM, or nil."
  (when (and (memq (car-safe form) qg-variant--table-heads)
             (symbolp (cadr form)))
    (let* ((span (qg-variant--row form (cadr form) "table" (vector)))
           (quoted (caddr form))
           (entries (and (eq (car-safe quoted) 'quote)
                         (qg-variant--table-entries (cadr quoted)))))
      (when entries
        (vector "variant-table" (symbol-name (cadr form))
                (aref span 2) (aref span 3) (vconcat entries))))))

(defun qg-variant--add-row (state row)
  "Prepend ROW to the row list held by STATE."
  (setcar state (cons row (car state))))

(defun qg-variant--emit-reference (state line name owner called)
  "Prepend a reference row for NAME at LINE under OWNER to STATE, marked CALLED."
  (qg-variant--add-row
   state
   (vector "variant-reference" line name
           (and owner (symbol-name owner))
           (if called t :json-false))))

(defun qg-variant--walk-sequence (form owner state)
  "Walk the list elements and dotted tail of FORM under OWNER into STATE."
  (let (items tail)
    (while (consp form)
      (push (car form) items)
      (setq form (cdr form)))
    (setq tail form)
    (dolist (item (nreverse items))
      (qg-variant--walk-reference item owner state))
    (when tail (qg-variant--walk-reference tail owner state))))

(defun qg-variant--walk-forms (forms owner state)
  "Walk each form in FORMS under OWNER into STATE."
  (dolist (part forms)
    (unless (stringp part)
      (qg-variant--walk-reference part owner state))))

(defun qg-variant--reference-skip (form owner state)
  "Record no references from quoted FORM under OWNER into STATE."
  (ignore form owner state)
  nil)

(defun qg-variant--reference-function (form owner state)
  "Record the function named by FORM under OWNER into STATE."
  (when-let ((name (qg-variant--function-symbol (cadr form))))
    (qg-variant--emit-reference state (qg-variant--line form) name owner nil)))

(defun qg-variant--reference-definition (form owner state)
  "Walk the body of definition FORM under OWNER into STATE."
  (ignore owner)
  (qg-variant--walk-forms (cdddr form) (cadr form) state))

(defun qg-variant--reference-body (form owner state)
  "Walk the evaluated body of FORM of OWNER into STATE."
  (qg-variant--walk-forms (qg-elisp-list-children form (car form)) owner state))

(defun qg-variant--reference-setq (form owner state)
  "Walk assignment FORM of OWNER into STATE."
  (let ((items (cdr form)))
    (while (consp items)
      (let ((name (pop items)))
        (when (symbolp name)
          (qg-variant--emit-reference
           state (qg-variant--line name) (symbol-name name) owner nil)))
      (when (consp items)
        (qg-variant--walk-reference (pop items) owner state)))))

(defconst qg-variant--reference-forms
  `((quote . qg-variant--reference-skip)
    (\` . qg-variant--reference-skip)
    (function . qg-variant--reference-function)
    (setq . qg-variant--reference-setq)
    (setq-default . qg-variant--reference-setq)
    (setq-local . qg-variant--reference-setq)
    ,@(mapcar (lambda (head) (cons head #'qg-variant--reference-definition))
              qg-variant--function-heads))
  "Handlers that walk references in special forms.")

(defun qg-variant--walk-cons (form owner state)
  "Walk reference FORM under OWNER into STATE."
  (let* ((head (car form))
         (handler (or (cdr (assq head qg-variant--reference-forms))
                      (and (qg-elisp-list-body-reader head)
                           #'qg-variant--reference-body))))
    (if handler
        (funcall handler form owner state)
      (when (qg-variant--named-p head)
        (qg-variant--emit-reference
         state (qg-variant--line form) (symbol-name head) owner t))
      (qg-variant--walk-sequence (cdr form) owner state))))

(defun qg-variant--walk-reference (form owner state)
  "Collect references from FORM under OWNER into STATE."
  (cond
   ((null form) nil)
   ((symbolp form)
    (when (qg-variant--named-p form)
      (qg-variant--emit-reference
       state (qg-variant--line form) (symbol-name form) owner nil)))
   ((consp form)
    (qg-variant--walk-cons form owner state))))

(defun qg-variant--lookup-form-p (form)
  "Return whether FORM is a table lookup operation."
  (and (consp form)
       (memq (car form) '(assq assoc alist-get gethash))
       (>= (length form) 3)))

(defun qg-variant--lookup-symbol (form tables)
  "Return the table argument of lookup FORM in TABLES, or nil."
  (when (and (qg-variant--lookup-form-p form)
             (memq (nth 2 form) tables))
    (nth 2 form)))

(defun qg-variant--lookup-table (form tables)
  "Look up the table symbol named by FORM in TABLES, or return nil."
  (cond
   ((not (consp form)) nil)
   ((memq (car form) '(quote \` function)) nil)
   (t (or (qg-variant--lookup-symbol form tables)
          (seq-some (lambda (part) (qg-variant--lookup-table part tables))
                    (qg-elisp-walk-elements form))))))

(defun qg-variant--binding-table (binding tables)
  "Return the table looked up by let BINDING in TABLES, or nil."
  (and (consp binding) (symbolp (car binding))
       (qg-variant--lookup-table (cadr binding) tables)))

(defun qg-variant--walk-lookup-children (items tables aliases state)
  "Walk lookup ITEMS with TABLES and ALIASES into STATE."
  (dolist (part items)
    (qg-variant--walk-lookups part tables aliases state)))

(defun qg-variant--lookup-skip (form tables aliases state)
  "Record no lookup rows from quoted FORM in TABLES with ALIASES into STATE."
  (ignore form tables aliases state)
  nil)

(defun qg-variant--lookup-binding (form tables aliases state)
  "Walk binding FORM for lookup rows with TABLES and ALIASES into STATE."
  (let ((inner (copy-hash-table aliases))
        (bindings (cadr form)))
    (when (listp bindings)
      (dolist (binding bindings)
        (when-let ((table (qg-variant--binding-table binding tables)))
          (puthash (car binding) table inner))))
    (qg-variant--walk-lookup-children
     (qg-elisp-list-children form (car form)) tables inner state)))

(defun qg-variant--call-table (form tables aliases)
  "Return the table called by FORM in TABLES and ALIASES, or nil."
  (or (and (symbolp form) (gethash form aliases))
      (qg-variant--lookup-table form tables)))

(defun qg-variant--lookup-call (form tables aliases state)
  "Record lookup call FORM with TABLES and ALIASES into STATE."
  (let ((target (qg-variant--call-table (cadr form) tables aliases)))
    (when target
      (qg-variant--add-row
       state (vector "variant-lookup" (qg-variant--line form) (symbol-name target)))))
  (qg-variant--walk-lookup-children (cddr form) tables aliases state))

(defun qg-variant--lookup-setq (form tables aliases state)
  "Walk assignment FORM for lookup rows with TABLES and ALIASES into STATE."
  (let ((items (cdr form)))
    (while (consp items)
      (let ((name (pop items)))
        (when (consp items)
          (let* ((value (pop items))
                 (table (qg-variant--lookup-table value tables)))
            (when (and (symbolp name) table)
              (puthash name table aliases))
            (qg-variant--walk-lookups value tables aliases state)))))))

(defconst qg-variant--lookup-forms
  `((quote . qg-variant--lookup-skip)
    (\` . qg-variant--lookup-skip)
    (function . qg-variant--lookup-skip)
    (funcall . qg-variant--lookup-call)
    (apply . qg-variant--lookup-call)
    (setq . qg-variant--lookup-setq)
    (setq-default . qg-variant--lookup-setq)
    (setq-local . qg-variant--lookup-setq))
  "Handlers that walk lookup calls in special forms.")

(defun qg-variant--lookup-body (form tables aliases state)
  "Walk evaluated body of FORM for lookup rows with TABLES and ALIASES into STATE."
  (qg-variant--walk-lookup-children
   (qg-elisp-list-children form (car form)) tables aliases state))

(defun qg-variant--lookup-handler (head)
  "Return the lookup handler for HEAD, or nil."
  (cond
   ((cdr (assq head qg-variant--lookup-forms)))
   ((qg-elisp-list-binding-order head) #'qg-variant--lookup-binding)
   ((qg-elisp-list-body-reader head) #'qg-variant--lookup-body)))

(defun qg-variant--walk-lookup-cons (form tables aliases state)
  "Walk lookup FORM with TABLES and ALIASES into STATE."
  (let* ((head (car form))
         (handler (qg-variant--lookup-handler head)))
    (if handler
        (funcall handler form tables aliases state)
      (qg-variant--walk-lookup-children
       (qg-elisp-walk-elements form) tables aliases state))))

(defun qg-variant--walk-lookups (form tables aliases state)
  "Collect table lookup call rows from FORM using TABLES and ALIASES into STATE."
  (cond
   ((atom form) nil)
   ((consp form)
    (qg-variant--walk-lookup-cons form tables aliases state))))

(defun qg-variant-rows (forms)
  "Return vocabulary owner and variant rows for Lisp FORMS."
  (let* ((owners (delq nil (mapcan (lambda (form) (qg-elisp-walk-rows #'qg-variant--rows-form form)) forms)))
         (definitions (delq nil (mapcar #'qg-variant--variant-definition-row forms)))
         (tables (delq nil (mapcar #'qg-variant--variant-table-row forms)))
         (names (mapcar (lambda (row) (intern (aref row 1))) tables))
         (state (list nil))
         (aliases (make-hash-table :test 'eq)))
    (dolist (form forms)
      (qg-variant--walk-reference form nil state))
    (dolist (form forms)
      (qg-variant--walk-lookups form names aliases state))
    (vconcat owners definitions tables (nreverse (car state)))))

(defun qg-variant--main ()
  "Write vocabulary literals and dispatch shapes for the batch manifest."
  (let ((max-lisp-eval-depth 100000))
    (qg-elisp-list-report (lambda (forms) (qg-variant-rows forms)))))


(provide 'qg-variant)
;;; qg-variant.el ends here
