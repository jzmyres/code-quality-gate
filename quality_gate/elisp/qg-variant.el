;;; qg-variant.el --- Read vocabulary literals and dispatch shapes from Lisp forms  -*- lexical-binding: t; -*-
;;; Commentary:
;;; Code:

(require 'cl-lib)
(require 'seq)
(require 'qg-elisp-list)
(require 'qg-elisp-mask)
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

(defun qg-variant--nth (form index)
  "Return element INDEX of FORM, or nil for a short or improper shape."
  (nth index (qg-elisp-walk-elements form)))

(defun qg-variant--tail (form count)
  "Return FORM without its first COUNT elements."
  (let ((rest form) (left count))
    (while (and (consp rest) (> left 0))
      (setq rest (cdr rest) left (1- left)))
    rest))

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
        ((qg-variant--quoted-p form) (qg-variant-atom (qg-variant--nth form 1)))))

(defun qg-variant--subject-p (form)
  "Return whether FORM can be a dispatch subject."
  (cond ((symbolp form) (qg-variant--named-p form))
        ((consp form) (not (memq (car-safe form) qg-variant--ignored-heads)))))

(defun qg-variant--operands (form)
  "Return the operands when FORM compares two terms with an operator."
  (when (and (memq (car-safe form) qg-variant--operators)
             (eq (proper-list-p form) 3))
    (list (qg-variant--nth form 1) (qg-variant--nth form 2))))

(defun qg-variant--comparison-row (left right)
  "Return the subject and value pair when LEFT or RIGHT is a literal."
  (let* ((left-value (qg-variant-literal left))
         (value (or left-value (qg-variant-literal right)))
         (subject (if left-value right left))
         (print-symbols-bare t)
         (print-circle t))
    (when (and value (qg-variant--subject-p subject))
      (cons (prin1-to-string subject) value))))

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
  (let ((subjects (make-hash-table :test 'equal))
        (rest clauses))
    (while (consp rest)
      (qg-variant--add-test (car-safe (pop rest)) subjects))
    (qg-variant--subject-sets subjects)))

(defun qg-variant--pcase (pattern)
  "Collect literal alternatives from pcase PATTERN."
  (let ((pending (list pattern))
        (seen (make-hash-table :test 'eq))
        values)
    (while pending
      (let ((current (pop pending)))
        (cond
         ((eq (car-safe current) 'or)
          (unless (gethash current seen)
            (puthash current t seen)
            (dolist (item (reverse (qg-elisp-walk-elements (cdr-safe current))))
              (push item pending))))
         (t
          (when-let ((value (qg-variant-literal current)))
            (push value values))))))
    (nreverse values)))

(defun qg-variant--cl-case (pattern)
  "Collect literal alternatives from `cl-case' PATTERN."
  (unless (memq pattern '(t otherwise))
    (let* ((items (if (consp pattern)
                      (append (qg-elisp-walk-elements pattern)
                              (let ((tail (qg-elisp-walk-tail pattern)))
                                (if tail (list tail) nil)))
                    (if pattern (list pattern) nil))))
      (delq nil (mapcar #'qg-variant-atom items)))))

(defun qg-variant--branch-set (clauses reader)
  "Collect literal CLAUSES using READER into a vector."
  (let ((rest clauses) values)
    (while (consp rest)
      (setq values (append values (funcall reader (car-safe (pop rest))))))
    (vconcat values)))

(defun qg-variant--walk-each (forms subjects state)
  "Walk FORMS collecting SUBJECTS and shapes in STATE."
  (let ((pending (qg-elisp-walk-elements forms))
        (seen (make-hash-table :test 'eq)))
    (while pending
      (let ((current (pop pending)))
        (when (and (consp current) (not (gethash current seen)))
          (puthash current t seen)
          (let* ((head (car current))
                 (children nil))
            (cond
             ((memq head qg-variant--ignored-heads))
             ((eq head 'cond)
              (push (qg-variant--cond (cdr-safe current)) (car state))
              (let ((clauses (cdr-safe current)))
                (while (consp clauses)
                  (setq children
                        (append children
                                (qg-elisp-walk-elements (pop clauses)))))))
             ((memq head '(pcase cl-case))
              (let ((subject (car-safe (cdr-safe current))))
                (when (qg-variant--subject-p subject)
                  (let ((reader (if (eq head 'pcase)
                                    #'qg-variant--pcase
                                  #'qg-variant--cl-case)))
                    (push (list (qg-variant--branch-set
                                 (cdr-safe (cdr-safe current)) reader))
                          (car state))))
                (when subject (setq children (list subject)))
                (let ((clauses (cdr-safe (cdr-safe current))))
                  (while (consp clauses)
                    (setq children
                          (append children
                                  (qg-elisp-walk-elements
                                   (cdr-safe (pop clauses)))))))))
             ((memq head '(if when))
              (qg-variant--add-test (car-safe (cdr-safe current)) subjects)
              (setq children (qg-elisp-walk-elements (cdr-safe current))))
             (t
              (setq children (qg-elisp-walk-elements current))))
            (dolist (child (reverse children))
              (when (consp child) (push child pending)))))))
    nil))

(defun qg-variant--walk-body (parts subjects state)
  "Walk each form in PARTS collecting SUBJECTS and shapes in STATE."
  (qg-variant--walk-each (qg-elisp-walk-elements parts) subjects state)
  nil)

(defun qg-variant--walk-pcase (form subjects state)
  "Walk pcase or `cl-case' FORM collecting SUBJECTS and shapes in STATE."
  (qg-variant--walk-each (list form) subjects state)
  nil)

(defun qg-variant--walk-cond (form subjects state)
  "Walk cond FORM collecting SUBJECTS and clause shapes in STATE."
  (when (consp form)
    (push (qg-variant--cond (cdr-safe form)) (car state))
    (let ((rest (cdr-safe form)))
      (while (consp rest)
        (qg-variant--walk-body (cdr-safe (pop rest)) subjects state))))
  nil)

(defun qg-variant--walk (form subjects state)
  "Walk one Lisp FORM collecting SUBJECTS and shapes in STATE."
  (qg-variant--walk-each (list form) subjects state)
  nil)

(defun qg-variant--walk-all (body)
  "Walk Lisp BODY collecting subjects and dispatch shapes."
  (let ((subjects (make-hash-table :test 'equal))
        (state (list nil)))
    (qg-variant--walk-body body subjects state)
    (vconcat (append (qg-variant--subject-sets subjects) (apply #'append (car state))))))

(defun qg-variant--table-keys (rows)
  "Return the keys of table ROWS when they are symbols or strings."
  (when (proper-list-p rows)
    (let ((rest rows) keys valid)
      (setq valid t)
      (while (consp rest)
        (let* ((row (pop rest))
               (key (if (consp row) (car row) row)))
          (unless (or (stringp key) (symbolp key))
            (setq valid nil))
          (push key keys)))
      (when valid (nreverse keys)))))

(defun qg-variant-table (value)
  "Return the literal keys declared by table expression VALUE."
  (when (qg-variant--quoted-p value)
    (let ((keys (qg-variant--table-keys (qg-variant--nth value 1))))
      (when keys
        (let ((literals (delq nil (mapcar #'qg-variant-atom keys))))
          (vconcat literals))))))

(defun qg-variant--line (form)
  "Return the first source line of FORM."
  (let ((span (qg-elisp-mask-form-span form)))
    (if span
        (line-number-at-pos (car span))
      (let ((head (car-safe form)))
        (line-number-at-pos
         (if (symbol-with-pos-p head) (symbol-with-pos-pos head) (point-min)))))))

(defun qg-variant--end-line (form)
  "Return the last source line of FORM."
  (let ((span (qg-elisp-mask-form-span form)))
    (cond
     (span (line-number-at-pos (1- (cdr span))))
     (t (qg-variant--line form)))))

(defun qg-variant--row (form name kind sets)
  "Build a dispatch row for FORM named NAME with KIND.
SETS holds the vocabulary groups for the row."
  (vector (symbol-name name) kind (qg-variant--line form)
          (qg-variant--end-line form) sets))

(defun qg-variant--table-row (form)
  "Return the dispatch table row for table definition FORM, or nil."
  (when-let ((keys (qg-variant-table (qg-variant--nth form 2))))
    (qg-variant--row form (qg-variant--nth form 1) "table" (vector keys))))

(defun qg-variant--rows-form (form)
  "Return the dispatch row for definition FORM, or nil."
  (when (and (proper-list-p form) (symbolp (qg-variant--nth form 1)))
    (cond ((memq (car form) qg-variant--function-heads)
           (qg-variant--row form (qg-variant--nth form 1) "function"
                            (qg-variant--walk-all (qg-variant--tail form 3))))
          ((memq (car form) qg-variant--table-heads)
           (qg-variant--table-row form)))))

(defun qg-variant-rows (forms)
  "Return vocabulary owner and use rows for Lisp FORMS."
  (let (rows)
    (qg-elisp-walk
     forms
     (lambda (form)
       (let ((row (qg-variant--rows-form form)))
         (when row (push row rows)))
       nil))
    (vconcat (nreverse rows))))

(defun qg-variant--main ()
  "Write vocabulary literals and dispatch shapes for the batch manifest."
  (qg-elisp-list-report
   (lambda (forms)
     (delay-mode-hooks (emacs-lisp-mode))
     (qg-variant-rows forms))))


(provide 'qg-variant)
;;; qg-variant.el ends here
