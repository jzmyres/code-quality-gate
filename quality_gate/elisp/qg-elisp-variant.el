;;; qg-elisp-variant.el --- Locate external vocabulary literals  -*- lexical-binding: t; -*-
;;; Commentary:
;;; Code:

(require 'cl-lib)
(require 'seq)
(require 'qg-elisp-list)
(require 'qg-elisp-swallowed)

(declare-function qg-variant-atom "ext:qg-variant-reader" (form))
(declare-function qg-variant-literal "ext:qg-variant-reader" (form))
(declare-function qg-variant-table "ext:qg-variant-reader" (form))

(defvar qg-elisp-variant--reads nil
  "Symbols read in the named function body being scanned, or nil outside it.")

(defun qg-elisp-variant--row (source literal &optional callee)
  "Locate LITERAL at SOURCE and record its CALLEE when present."
  (when literal (list (vector (line-number-at-pos (cdr source)) literal callee))))

(defun qg-elisp-variant--alist-rows (source)
  "Read the literal keys of the alist in SOURCE."
  (seq-mapcat
   (lambda (entry)
     (when-let* ((key (car (qg-elisp-list-positioned-parts entry))))
       (qg-elisp-variant--row key (qg-variant-atom (car key)))))
   (qg-elisp-list-positioned-parts source)))

(defun qg-elisp-variant--unquotes (source depth)
  "Read executable unquotes in the template at SOURCE and DEPTH."
  (pcase (car-safe (car source))
    ('\` (qg-elisp-variant--unquotes (nth 1 (qg-elisp-list-positioned-parts source)) (1+ depth)))
    ((or '\, '\,@)
     (let ((expression (nth 1 (qg-elisp-list-positioned-parts source))))
       (if (= depth 1)
           (qg-elisp-variant--uses expression)
         (qg-elisp-variant--unquotes expression (1- depth)))))
    (_ (seq-mapcat (lambda (part) (qg-elisp-variant--unquotes part depth))
                   (qg-elisp-list-positioned-parts source)))))

(defun qg-elisp-variant--pattern (source style)
  "Read literal patterns at SOURCE according to STYLE."
  (let ((form (car source)))
    (if (memq style '(pcase pcase-exhaustive))
        (if (memq (car-safe form) '(or and not))
            (seq-mapcat (lambda (part) (qg-elisp-variant--pattern part style))
                        (cdr (qg-elisp-list-positioned-parts source)))
          (qg-elisp-variant--row source (qg-variant-literal form)))
      (unless (memq form '(t otherwise))
        (seq-mapcat (lambda (part) (qg-elisp-variant--row part (qg-variant-atom (car part))))
                    (if (consp form) (qg-elisp-list-positioned-parts source) (list source)))))))

(defun qg-elisp-variant--initializers (source context)
  "Read initializers in the binding list at SOURCE in CONTEXT."
  (seq-mapcat
   (lambda (parameter)
     (when-let* ((initializer (nth 1 (qg-elisp-list-positioned-parts parameter))))
       (qg-elisp-variant--uses initializer context)))
   (qg-elisp-list-positioned-parts source)))

(defun qg-elisp-variant--sequence (parts)
  "Read the vocabulary literals used within the body PARTS."
  (seq-mapcat #'qg-elisp-variant--uses parts))

(defun qg-elisp-variant--body (parts)
  "Read a function's body PARTS after its optional docstring."
  (qg-elisp-variant--sequence (if (stringp (caar parts)) (cdr parts) parts)))

(defun qg-elisp-variant--clauses (parts style)
  "Read clauses in PARTS with pattern STYLE, or predicates when STYLE is nil."
  (seq-mapcat
   (lambda (clause)
     (let ((fields (qg-elisp-list-positioned-parts clause)))
       (append (if style
                   (qg-elisp-variant--pattern (car fields) style)
                 (qg-elisp-variant--uses (car fields)))
               (qg-elisp-variant--sequence (cdr fields)))))
   parts))

(defun qg-elisp-variant--function (parts &optional name)
  "Read defaults and the body in PARTS, with reference tracking for NAME."
  (let* ((qg-elisp-variant--reads nil)
         (defaults (qg-elisp-variant--initializers (car parts) 'argument))
         (qg-elisp-variant--reads (when name (make-hash-table :test #'eq)))
         (body (qg-elisp-variant--body (cdr parts))))
    (append defaults body
            (when name
              (list (vector (symbol-name name)
                            (vconcat (sort (mapcar #'symbol-name (hash-table-keys qg-elisp-variant--reads))
                                           #'string<))))))))

(defun qg-elisp-variant--arguments (head arguments)
  "Read evaluated ARGUMENTS with the syntax of HEAD."
  (let ((reader (qg-elisp-swallowed-body-reader head)))
    (cond
     ((eq reader #'cddr)
      (qg-elisp-variant--function arguments))
     ((qg-elisp-swallowed-binding-order head)
      (append (qg-elisp-variant--initializers (car arguments) nil)
              (qg-elisp-variant--sequence (cdr arguments))))
     ((eq head 'condition-case)
      (append (qg-elisp-variant--uses (cadr arguments))
              (seq-mapcat (lambda (part)
                            (qg-elisp-variant--sequence (cdr (qg-elisp-list-positioned-parts part))))
                          (cddr arguments))))
     (t
      (let ((context (qg-elisp-variant--call-context head reader)))
        (seq-mapcat (lambda (argument) (qg-elisp-variant--uses argument context)) arguments))))))

(defun qg-elisp-variant--call-context (head reader)
  "Identify an argument to HEAD when READER and HEAD do not describe a body."
  (when (and (symbolp head) (not (or reader (special-form-p head) (memq head '(when unless)))))
    (or head 'argument)))

(defun qg-elisp-variant--eval (head arguments)
  "Read executable expressions and patterns in ARGUMENTS for HEAD."
  (cond
   ((memq head '(pcase pcase-exhaustive case cl-case cl-ecase))
    (append (qg-elisp-variant--uses (car arguments))
            (qg-elisp-variant--clauses (cdr arguments) head)))
   ((eq head 'cond)
    (qg-elisp-variant--clauses arguments nil))
   (t (qg-elisp-variant--arguments head arguments))))

(defun qg-elisp-variant--forms (source)
  "Read the evaluated expressions and patterns in SOURCE."
  (let* ((head (car-safe (car source)))
         (parts (qg-elisp-list-positioned-parts source))
         (arguments (cdr parts))
         (definition (alist-get head qg-elisp-swallowed-definition-forms)))
    (cond
     ((consp head)
      (append (qg-elisp-variant--uses (car parts))
              (qg-elisp-variant--eval nil arguments)))
     ((eq (car definition) 'variable)
      (qg-elisp-variant--uses (cadr arguments) (when (eq head 'defcustom) 'argument)))
     ((eq (car definition) 'function)
      (when (eq (cadr definition) 'qg-elisp-generality-function)
        (qg-elisp-variant--function (cdr arguments) (car-safe (car arguments)))))
     (t (qg-elisp-variant--eval head arguments)))))

(defun qg-elisp-variant--direct-use (source context)
  "Read a direct literal at SOURCE when CONTEXT permits it."
  (when context
    (qg-elisp-variant--row source (qg-variant-literal (car source))
                          (unless (eq context 'argument) (symbol-name context)))))

(defun qg-elisp-variant--compound-uses (source)
  "Read vocabulary literals in the list expression at SOURCE."
  (pcase (caar source)
    ('quote (qg-elisp-variant--alist-rows (nth 1 (qg-elisp-list-positioned-parts source))))
    ('\` (let ((template (nth 1 (qg-elisp-list-positioned-parts source))))
           (append (qg-elisp-variant--alist-rows template)
                   (qg-elisp-variant--unquotes template 1))))
    (_ (qg-elisp-variant--forms source))))

(defun qg-elisp-variant--record-read (form)
  "Record a variable read in FORM while scanning a function body."
  (when (and qg-elisp-variant--reads (symbolp form) form)
    (puthash form t qg-elisp-variant--reads))
  nil)

(defun qg-elisp-variant--uses (source &optional context)
  "Read literals at SOURCE, including direct literals in CONTEXT."
  (or (qg-elisp-variant--direct-use source context)
      (if (consp (car source))
          (qg-elisp-variant--compound-uses source)
        (qg-elisp-variant--record-read (car source)))))

(defun qg-elisp-variant--top (source)
  "Read vocabulary literals written outside their tables in top-level SOURCE."
  (let* ((form (car source))
         (head (car-safe form))
         (keys (when (memq head '(defconst defvar defcustom))
                 (qg-variant-table (nth 2 form))))
         (rows (qg-elisp-variant--uses source)))
    (when keys
      (setq keys (delete-dups (seq-filter (lambda (key) (and (> (length key) 1)
                                                           (string-match-p "[[:alpha:]]" key))) keys))))
    (if (> (length keys) 1)
        (seq-remove (lambda (row) (member (aref row 1) keys)) rows)
      rows)))

(defun qg-elisp-variant-rows (owner-reader forms)
  "Append positioned literal occurrences in FORMS to the rows from OWNER-READER."
  (let ((owners (funcall owner-reader forms))
        uses)
    (save-excursion
      (goto-char (point-min))
      (dolist (form forms)
        (setq uses (nconc uses (qg-elisp-variant--top (qg-elisp-list-positioned-form form))))))
    (vconcat owners uses)))

(advice-add 'qg-variant-rows :around #'qg-elisp-variant-rows)

(provide 'qg-elisp-variant)
;;; qg-elisp-variant.el ends here
