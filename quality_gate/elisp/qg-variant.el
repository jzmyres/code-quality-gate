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

(defun qg-variant-rows (forms)
  "Return vocabulary owner and use rows for Lisp FORMS."
  (vconcat (delq nil (mapcan (lambda (form) (qg-elisp-walk-rows #'qg-variant--rows-form form)) forms))))

(defun qg-variant--main ()
  "Write vocabulary literals and dispatch shapes for the batch manifest."
  (qg-elisp-list-report (lambda (forms) (qg-variant-rows forms))))


(provide 'qg-variant)
;;; qg-variant.el ends here
