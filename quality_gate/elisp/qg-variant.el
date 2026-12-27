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
           (entries (when (qg-variant--quoted-p quoted)
                      (delq nil (mapcar #'qg-variant--table-entry
                                        (qg-elisp-walk-elements (cadr quoted)))))))
      (when entries
        (vector "variant-table" (symbol-name (cadr form))
                (aref span 2) (aref span 3) (vconcat entries))))))

(defun qg-variant--reference (form name owner called)
  "Locate function NAME in FORM under OWNER and say whether it is CALLED."
  (when (qg-variant--named-p name)
    (list (vector "variant-reference" (qg-variant--line form) (symbol-name name)
                  (and owner (symbol-name owner)) (if called t :json-false)))))

(defun qg-variant--lookup (value aliases)
  "Return the table whose entry supplies VALUE under ALIASES."
  (let ((table
         (pcase value
           ((pred symbolp) (gethash value aliases))
           (`(,(or 'alist-get 'gethash) ,_ ,name . ,_) name)
           (`(,(or 'cdr 'cadr 'cdr-safe) (,(or 'assq 'assoc) ,_ ,name . ,_)) name))))
    (and (qg-variant--named-p table) table)))

(defun qg-variant--children (forms owner aliases)
  "Collect function references from FORMS under OWNER and ALIASES."
  (mapcan (lambda (form) (qg-elisp-walk-later #'qg-variant--events form owner aliases))
          (qg-elisp-walk-elements forms)))

(defun qg-variant--call (form owner aliases)
  "Read a call through a named function or table in FORM under OWNER and ALIASES."
  (let* ((target (cadr form))
         (table (qg-variant--lookup target aliases))
         (literal (memq (car-safe target) '(quote function))))
    (append
     (when table
       (list (vector "variant-lookup" (qg-variant--line form) (symbol-name table))))
     (if literal
         (qg-variant--reference form (cadr target) owner t)
       (qg-elisp-walk-later #'qg-variant--events target owner aliases))
     (qg-variant--children (cddr form) owner aliases))))

(defun qg-variant--bindings (form owner aliases)
  "Read local bindings in FORM under OWNER with scoped ALIASES."
  (let* ((inner (copy-hash-table aliases))
         (order (qg-elisp-list-binding-order (car form)))
         (scope (if (eq order 'sequential) inner aliases))
         rows)
    (dolist (binding (qg-elisp-walk-elements (cadr form)))
      (let ((name (or (car-safe binding) binding))
            (value (car-safe (cdr-safe binding))))
        (setq rows (nconc rows (qg-elisp-walk-rows #'qg-variant--events value owner scope)))
        (puthash name (qg-variant--lookup value scope) inner)))
    (nconc rows (qg-variant--children (cddr form) owner inner))))

(defun qg-variant--expression (form owner aliases)
  "Read an evaluated expression FORM under OWNER and ALIASES."
  (let ((head (car form)))
    (cond
     ((eq head 'function) (qg-variant--reference form (cadr form) owner nil))
     ((qg-elisp-list-binding-order head) (qg-variant--bindings form owner aliases))
     ((qg-elisp-list-body-reader head)
      (qg-variant--children (qg-elisp-list-children form head) owner aliases))
     (t (append (qg-variant--reference form head owner t)
                (qg-variant--children (cdr form) owner aliases))))))

(defun qg-variant--events (form owner aliases)
  "Read dispatch and function references in FORM under OWNER and ALIASES."
  (when (consp form)
    (let ((head (car form)))
      (cond
       ((memq head qg-variant--function-heads)
        (qg-variant--children (cdddr form) (cadr form) (make-hash-table :test 'eq)))
       ((memq head '(funcall apply)) (qg-variant--call form owner aliases))
       ((memq head '(setq setq-default setq-local))
        (let ((items (cdr form)) rows)
          (while (consp items)
            (let ((name (pop items)) (value (car-safe items)))
              (setq items (cdr-safe items)
                    rows (nconc rows (qg-elisp-walk-rows #'qg-variant--events value owner aliases)))
              (puthash name (qg-variant--lookup value aliases) aliases)))
          rows))
       (t (qg-variant--expression form owner aliases))))))

(defun qg-variant-rows (forms)
  "Return vocabulary owner and variant rows for Lisp FORMS."
  (let ((owners (mapcan (lambda (form) (qg-elisp-walk-rows #'qg-variant--rows-form form)) forms))
        (definitions (mapcar #'qg-variant--variant-definition-row forms))
        (tables (mapcar #'qg-variant--variant-table-row forms))
        (events (qg-elisp-walk-rows #'qg-variant--children forms nil (make-hash-table :test 'eq))))
    (vconcat (delq nil owners) (delq nil definitions) (delq nil tables) events)))

(defun qg-variant--main ()
  "Write vocabulary literals and dispatch shapes for the batch manifest."
  (qg-elisp-list-report #'qg-variant-rows))

(provide 'qg-variant)
;;; qg-variant.el ends here
