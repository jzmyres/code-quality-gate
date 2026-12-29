;;; qg-variant.el --- Read vocabulary literals and dispatch shapes from Lisp forms  -*- lexical-binding: t; -*-
;;; Commentary:
;;; Code:

(require 'cl-lib)
(require 'seq)
(require 'qg-elisp-complexity)
(require 'qg-elisp-generality)
(require 'qg-elisp-index)
(require 'qg-elisp-list)
(require 'qg-elisp-walk)

(defvar qg-variant-decisions nil
  "Mapping forms whose keys supply a decision in the current file.")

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
  (let* ((value (caddr form))
         (keys (qg-variant-table value)))
    (when (and keys (or (not (seq-every-p #'consp (cadr value)))
                        (gethash value qg-variant-decisions)))
      (qg-variant--row form (cadr form) "table" (vector keys)))))

(defun qg-variant--rows-form (form)
  "Return the dispatch rows for definition FORM."
  (when (and (proper-list-p form) (symbolp (cadr form)))
    (cond ((memq (car form) qg-variant--function-heads)
           (list (qg-variant--row form (cadr form) "function" (qg-variant--walk-all (cdddr form)))))
          ((memq (car form) qg-variant--table-heads)
           (list (qg-variant--table-row form))))))

(defconst qg-variant--part-readers
  (append qg-elisp-generality-lookups
          '((assoc-default 2 "alist") (assoc-string 2 "alist") (cl-assoc 2 "alist")
            (map-elt 1 "alist") (map-contains-key 1 "alist")
            (gethash 2) (nth 2) (nthcdr 2)
            (car 1) (cdr 1) (cadr 1) (cddr 1) (car-safe 1) (cdr-safe 1)))
  "Functions that read a part of the argument at a position.")

(defconst qg-variant--walks
  '((mapcar 2) (mapc 2) (mapcan 2) (mapconcat 2) (map-do 2) (map-apply 2)
    (map-keys 1) (map-pairs 1) (member 2 1) (memq 2 1) (cl-member 2 1)
    (seq-position 1 2) (seq-contains-p 1 2)
    (seq-map 2) (seq-each 2) (seq-do 2) (seq-filter 2) (seq-remove 2)
    (seq-find 2) (seq-some 2) (seq-every-p 2) (seq-mapcat 2)
    (seq-map-indexed 2) (seq-count 2))
  "Sequence walks with the collection position and optional search operand.")

(defconst qg-variant--form-readers
  (append
   (mapcar (lambda (head) (cons head #'qg-variant--definition)) qg-variant--function-heads)
   (mapcar (lambda (head) (cons head #'qg-variant--call)) qg-elisp-complexity-indirect-call-forms)
   (mapcar (lambda (head) (cons head #'qg-variant--assignments)) '(setq setq-local setq-default))
   (mapcar (lambda (head) (cons head #'qg-variant--bindings))
           '(if-let if-let* when-let when-let* and-let*))
   (list (cons 'function #'qg-variant--quoted-function)))
  "Readers of the forms that name a function, bind a name or call a value.")

(defun qg-variant--function-name (value)
  "Return the name of the function in the table data VALUE, or nil."
  (let ((item (cond ((atom value) value)
                    ((cdr value) (cdr (last value)))
                    (t (car value)))))
    (and (qg-variant--named-p item) (symbol-name item))))

(defun qg-variant--row-entries (row)
  "Return the field, key and name of each function in table ROW."
  (when-let ((key (qg-variant-atom (car-safe row))))
    (let ((tail (cdr row))
          (entries (list (vector nil key (qg-variant--function-name (cdr row))))))
      (while (consp tail)
        (let ((field (pop tail)))
          (when (keywordp field)
            (push (vector (symbol-name field) key (qg-variant--function-name (car-safe tail)))
                  entries))))
      (seq-filter (lambda (entry) (aref entry 2)) entries))))

(defun qg-variant--entries-row (form)
  "Return the functions in the rows of table definition FORM, or nil."
  (when (and (memq (car-safe form) qg-variant--table-heads) (qg-variant--quoted-p (caddr form)))
    (when-let ((entries (mapcan #'qg-variant--row-entries
                                (qg-elisp-walk-elements (cadr (caddr form)))))
               (span (qg-variant--row form (cadr form) "table" nil)))
      (vector (aref span 0) (aref span 2) (aref span 3) (vconcat entries)))))

(defun qg-variant-key-position (head)
  "Return the key position in an alist lookup headed by HEAD."
  (let ((reader (assq head qg-variant--part-readers)))
    (when (equal (nth 2 reader) "alist")
      (if (= (cadr reader) 2) 1 2))))

(defun qg-variant--lookup-reader (form &optional walks)
  "Read the part selected by FORM, or only decisions when WALKS are supplied."
  (let* ((head (car-safe form))
         (key (qg-variant-key-position head))
         (walk (assq head walks))
         (search (or key (nth 2 walk))))
    (when (or (not search) (qg-variant--subject-p (nth search form)))
      (if (and walks (not key)) walk (assq head qg-variant--part-readers)))))

(defun qg-variant--lookup (value aliases)
  "Return the table and the field whose entry supplies VALUE under ALIASES."
  (if-let ((reader (qg-variant--lookup-reader value)))
      (let* ((source (nth (nth 1 reader) value))
             (entry (if (consp source)
                        (qg-variant--lookup source aliases)
                      (gethash source aliases (list source))))
             (field (and (equal (nth 2 reader) "plist") (nth 2 value))))
        (if (keywordp field) (cons (car entry) field) entry))
    (and (symbolp value) (gethash value aliases))))

(defun qg-variant--reference (target owner aliases called)
  "Locate TARGET, a function CALLED or not, under OWNER and ALIASES."
  (cond ((consp target) (qg-elisp-walk-later #'qg-variant--events target owner aliases))
        ((symbol-with-pos-p target)
         (list (vector (line-number-at-pos (symbol-with-pos-pos target)) (symbol-name target)
                       (if owner (symbol-name owner) "") (if called t :json-false))))))

(defun qg-variant--quoted-function (form owner aliases)
  "Read the function quoted in FORM under OWNER and ALIASES."
  (qg-variant--reference (cadr form) owner aliases nil))

(defun qg-variant--definition (form _owner aliases)
  "Read the body of FORM with its parameters shadowing ALIASES."
  (let ((inner (copy-hash-table aliases)))
    (dolist (parameter (qg-elisp-walk-elements (nth 2 form)))
      (when (symbolp parameter) (remhash (symbol-name parameter) inner)))
    (qg-variant--children (cdddr form) (cadr form) inner)))

(defun qg-variant--children (forms owner aliases)
  "Collect function references from FORMS under OWNER and ALIASES."
  (mapcan (lambda (form) (qg-elisp-walk-later #'qg-variant--events form owner aliases))
          (qg-elisp-walk-elements forms)))

(defun qg-variant--call (form owner aliases)
  "Read the indirect call FORM under OWNER and ALIASES."
  (let* ((target (cadr form))
         (entry (qg-variant--lookup target aliases)))
    (append
     (when (qg-variant--named-p (car entry))
       (list (vector (symbol-name (car entry)) (and (cdr entry) (symbol-name (cdr entry))))))
     (if (memq (car-safe target) '(quote function))
         (qg-variant--reference (cadr target) owner aliases t)
       (qg-variant--children (list target) owner aliases))
     (qg-variant--children (cddr form) owner aliases))))

(defun qg-variant--assign (bindings owner scope target)
  "Read BINDINGS under OWNER and SCOPE, and record each name in TARGET."
  (let (rows)
    (pcase-dolist (`(,name ,value) bindings)
      (setq rows (nconc rows (qg-elisp-walk-rows #'qg-variant--events value owner scope)))
      (when (symbolp name)
        (puthash (symbol-name name) (qg-variant--mapping value scope) target))
      (puthash name (qg-variant--lookup value scope) target))
    rows))

(defun qg-variant--assignments (form owner aliases)
  "Read the assignments in FORM under OWNER and record them in ALIASES."
  (qg-variant--assign (seq-partition (qg-elisp-walk-elements (cdr form)) 2) owner aliases aliases))

(defun qg-variant--bindings (form owner aliases)
  "Read local bindings in FORM under OWNER with scoped ALIASES."
  (let* ((inner (copy-hash-table aliases))
         (parallel (eq (qg-elisp-list-binding-order (car form)) 'parallel))
         (bindings (mapcar (lambda (binding)
                             (if (consp binding) (list (car binding) (car-safe (cdr binding)))
                               (list binding nil)))
                           (qg-elisp-walk-elements (cadr form)))))
    (nconc (qg-variant--assign bindings owner (if parallel aliases inner) inner)
           (qg-variant--children (cddr form) owner inner))))

(defun qg-variant--mapping (value aliases)
  "Resolve VALUE to its defining form through ALIASES."
  (if (symbolp value) (gethash (symbol-name value) aliases) value))

(defun qg-variant--decision-targets (form)
  "Return the tables whose keys are searched or traversed by FORM."
  (pcase (car form)
    ((or 'dolist 'pcase-dolist 'cl-dolist 'seq-doseq) (list (cadadr form)))
    ('cl-loop
     (cl-loop for (clause value) on (cdr form)
              when (memq clause '(in on)) collect value))
    (_ (when-let* ((reader (qg-variant--lookup-reader form qg-variant--walks)))
         (list (nth (cadr reader) form))))))

(defun qg-variant--decision (form aliases)
  "Record the mappings selected by FORM under ALIASES or report gaps."
  (let (gaps)
    (dolist (target (qg-variant--decision-targets form))
      (let ((value (qg-variant--mapping target aliases)))
        (if (memq (car-safe value) '(quote \` list))
            (puthash value t qg-variant-decisions)
          (push (vector "unmeasured" (line-number-at-pos (symbol-with-pos-pos (car form)))
                        (if value "lookup in another function is not measured"
                          "lookup in another function or file is not measured"))
                gaps))))
    (nreverse gaps)))

(defun qg-variant--events (form owner aliases)
  "Read the lookups and function references in FORM under OWNER and ALIASES."
  (when (consp form)
    (let* ((head (car form))
           (reader (alist-get head qg-variant--form-readers)))
      (cond
       (reader (funcall reader form owner aliases))
       ((qg-elisp-list-binding-order head) (qg-variant--bindings form owner aliases))
       ((qg-elisp-list-body-reader head)
        (qg-variant--children (qg-elisp-list-children form head) owner aliases))
       (t (append (qg-variant--decision form aliases)
                  (qg-variant--reference head owner aliases t)
                  (qg-variant--children (cdr form) owner aliases)))))))

(defun qg-variant-rows (forms)
  "Return vocabulary owner and variant rows for Lisp FORMS."
  (let ((aliases (make-hash-table :test 'equal)))
    (dolist (form forms)
      (when (and (memq (car-safe form) qg-variant--table-heads) (symbolp (cadr form)))
        (puthash (symbol-name (cadr form)) (nth 2 form) aliases)))
    (let* ((events (qg-elisp-walk-rows #'qg-variant--children forms nil aliases))
           (owners (mapcan (lambda (form) (qg-elisp-walk-rows #'qg-variant--rows-form form)) forms))
           (tables (mapcar #'qg-variant--entries-row forms)))
      (vconcat (delq nil owners) (delq nil tables) events))))

(defun qg-variant--main ()
  "Write vocabulary literals and dispatch shapes for the batch manifest."
  (qg-elisp-list-report (lambda (forms) (qg-variant-rows forms))))


(provide 'qg-variant)
;;; qg-variant.el ends here
