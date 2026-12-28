;;; qg-elisp-variant.el --- Locate external vocabulary literals  -*- lexical-binding: t; -*-
;;; Commentary:
;;; Code:

(require 'cl-lib)
(require 'seq)
(require 'qg-elisp-list)
(require 'qg-elisp-walk)

(declare-function qg-variant-atom "ext:qg-variant-reader" (form))
(declare-function qg-variant-literal "ext:qg-variant-reader" (form))
(declare-function qg-variant-table "ext:qg-variant-reader" (form))

(declare-function qg-variant-alist-lookup-p "ext:qg-variant-reader" (head))
(defvar qg-variant-decisions)

(defvar qg-elisp-variant--reads nil
  "Symbols read in the named function body being scanned, or nil outside it.")

(qg-elisp-walk-keep 'qg-elisp-variant--reads)

(defvar qg-elisp-variant--fixed-positions nil
  "Role and symbol lists supplied by the variant-dispatch check.")

(defun qg-elisp-variant--fixed-p (name role)
  "Return non-nil when NAME has a fixed position for ROLE."
  (memq name (cdr (assq role qg-elisp-variant--fixed-positions))))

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
  (let ((parts (qg-elisp-list-positioned-parts source)))
    (pcase (car-safe (car source))
      ('\` (qg-elisp-walk-later #'qg-elisp-variant--unquotes (nth 1 parts) (1+ depth)))
      ((or '\, '\,@)
       (if (= depth 1)
           (qg-elisp-walk-later #'qg-elisp-variant--uses (nth 1 parts))
         (qg-elisp-walk-later #'qg-elisp-variant--unquotes (nth 1 parts) (1- depth))))
      (_ (seq-mapcat (lambda (part) (qg-elisp-walk-later #'qg-elisp-variant--unquotes part depth))
                     (remq source parts))))))

(defun qg-elisp-variant--pattern (source style)
  "Read literal patterns at SOURCE according to STYLE."
  (let ((form (car source)))
    (if (memq style '(pcase pcase-exhaustive))
        (if (memq (car-safe form) '(or and not))
            (seq-mapcat (lambda (part) (qg-elisp-walk-later #'qg-elisp-variant--pattern part style))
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
       (qg-elisp-variant--initializer (caar parameter) initializer context)))
   (qg-elisp-list-positioned-parts source)))

(defun qg-elisp-variant--sequence (parts)
  "Read the vocabulary literals used within the body PARTS."
  (seq-mapcat (lambda (part) (qg-elisp-walk-later #'qg-elisp-variant--uses part)) parts))

(defun qg-elisp-variant--clauses (parts style)
  "Read clauses in PARTS with pattern STYLE, or predicates when STYLE is nil."
  (seq-mapcat
   (lambda (clause)
     (let ((fields (qg-elisp-list-positioned-parts clause)))
       (append (if style
                   (qg-elisp-variant--pattern (car fields) style)
                 (qg-elisp-walk-later #'qg-elisp-variant--uses (car fields)))
               (qg-elisp-variant--sequence (cdr fields)))))
   parts))

(defun qg-elisp-variant--read-names (name)
  "Report the symbols read in the body of the function NAME."
  (list (vector (symbol-name name)
                (vconcat (sort (mapcar #'symbol-name (hash-table-keys qg-elisp-variant--reads))
                               #'string<)))))

(defun qg-elisp-variant--function (parts &optional name)
  "Read defaults and the body in PARTS, with reference tracking for NAME."
  (let* ((qg-elisp-variant--reads nil)
         (defaults (qg-elisp-variant--initializers (car parts) 'argument))
         (qg-elisp-variant--reads (when name (make-hash-table :test #'eq)))
         (body (cdr parts)))
    (append defaults
            (qg-elisp-variant--sequence (if (stringp (caar body)) (cdr body) body))
            (when name (qg-elisp-walk-later #'qg-elisp-variant--read-names name)))))

(defun qg-elisp-variant--fixed-use (source)
  "Read computed SOURCE while skipping its fixed literal."
  (unless (eq (car-safe (car source)) 'quote)
    (if (eq (car-safe (car source)) '\`)
        (qg-elisp-walk-later #'qg-elisp-variant--unquotes
                             (cadr (qg-elisp-list-positioned-parts source)) 1)
      (qg-elisp-walk-later #'qg-elisp-variant--uses source))))

(defun qg-elisp-variant--message-use (source)
  "Read computed message parts in SOURCE, skipping literal items."
  (if (memq (car-safe (car source)) '(list cons vector))
      (seq-mapcat (lambda (part) (qg-elisp-walk-later #'qg-elisp-variant--message-use part))
                  (cdr (qg-elisp-list-positioned-parts source)))
    (qg-elisp-variant--fixed-use source)))

(defun qg-elisp-variant--label-value (source)
  "Read SOURCE with its leading label or program omitted."
  (pcase (car-safe (car source))
    ((or 'list 'cons)
     (let ((fields (cdr (qg-elisp-list-positioned-parts source))))
       (append (qg-elisp-variant--fixed-use (car fields))
               (seq-mapcat (lambda (field)
                             (qg-elisp-walk-later #'qg-elisp-variant--uses field (caar source)))
                           (cdr fields)))))
    (_ (qg-elisp-variant--fixed-use source))))

(defun qg-elisp-variant--initializer (name source context)
  "Read SOURCE for NAME, using CONTEXT for ordinary initializers."
  (cond
   ((qg-elisp-variant--fixed-p name 'sort-key) (qg-elisp-variant--label-value source))
   ((qg-elisp-variant--fixed-p name 'columns)
    (if (memq (car-safe (car source)) '(vector list))
        (seq-mapcat #'qg-elisp-variant--label-value
                    (cdr (qg-elisp-list-positioned-parts source)))
      (qg-elisp-variant--fixed-use source)))
   (t (qg-elisp-walk-later #'qg-elisp-variant--uses source context))))

(defun qg-elisp-variant--message-operand-p (head index)
  "Return non-nil for message data at INDEX of HEAD."
  (or (qg-elisp-variant--fixed-p head 'data)
      (and (= index 1) (qg-elisp-variant--fixed-p head 'signal-data))))

(defun qg-elisp-variant--fixed-operand-p (head index previous)
  "Return non-nil when INDEX or PREVIOUS fixes the operand for HEAD."
  (or (and (= index 0) (qg-variant-alist-lookup-p head))
      (qg-elisp-variant--fixed-p head (nth index '(arg0 arg1 arg2)))
      (and (keywordp previous) (qg-elisp-variant--fixed-p head 'keywords))))

(defun qg-elisp-variant--call-value (head argument index previous context)
  "Read ARGUMENT at INDEX of HEAD after PREVIOUS with ordinary CONTEXT."
  (cond
   ((and (eq previous :command) (qg-elisp-variant--fixed-p head 'argv))
    (qg-elisp-variant--label-value argument))
   ((qg-elisp-variant--fixed-operand-p head index previous)
    (qg-elisp-variant--fixed-use argument))
   (t (qg-elisp-walk-later #'qg-elisp-variant--uses argument context))))

(defun qg-elisp-variant--member-operand-p (head argument index)
  "Return non-nil for HEAD's quoted membership list at ARGUMENT and INDEX."
  (and (eq head 'member) (= index 1) (eq (car-safe (car argument)) 'quote)))

(defun qg-elisp-variant--direct-call (head arguments context &optional leading)
  "Read ARGUMENTS for HEAD in CONTEXT and append them to LEADING rows."
  (if (memq head '(setq setq-local setq-default))
      (let ((pairs arguments) rows)
        (while pairs
          (let ((name (pop pairs)))
            (setq rows (nconc rows
                              (qg-elisp-walk-later #'qg-elisp-variant--uses name context)
                              (qg-elisp-variant--initializer
                               (car name) (pop pairs) context)))))
        rows)
    (nconc
     leading
     (let ((index 0)
           previous
           rows)
       (dolist (argument arguments)
         (setq
          rows
          (nconc
           rows
           (cond
            ((qg-elisp-variant--member-operand-p head argument index)
             (let ((items (cadr (qg-elisp-list-positioned-parts argument))))
               (append
                (qg-elisp-walk-later #'qg-elisp-variant--uses argument context)
                (seq-mapcat
                 (lambda (item)
                   (qg-elisp-variant--row item (qg-variant-atom (car item))))
                 (qg-elisp-list-positioned-parts items)))))
            ((qg-elisp-variant--message-operand-p head index)
             (qg-elisp-variant--message-use argument))
            (t
             (qg-elisp-variant--call-value head argument index previous context))))
          index (1+ index)
          previous (car argument)))
       rows))))

(defun qg-elisp-variant--indirect-target (head arguments)
  "Resolve the named target in ARGUMENTS of an indirect call to HEAD."
  (when (memq head '(apply funcall))
    (let ((target (caar arguments)))
      (when (memq (car-safe target) '(function quote))
        (let ((name (cadr target)))
          (when (symbolp name) name))))))

(defun qg-elisp-variant--arguments (head arguments)
  "Read evaluated ARGUMENTS with the syntax of HEAD."
  (let ((reader (qg-elisp-list-body-reader head)))
    (cond
     ((eq reader #'cddr)
      (qg-elisp-variant--function arguments))
     ((qg-elisp-list-binding-order head)
      (append (qg-elisp-variant--initializers (car arguments) nil)
              (qg-elisp-variant--sequence (cdr arguments))))
     ((eq reader #'qg-elisp-list-case-body)
      (append (qg-elisp-walk-later #'qg-elisp-variant--uses (cadr arguments))
              (seq-mapcat (lambda (part)
                            (qg-elisp-variant--sequence (cdr (qg-elisp-list-positioned-parts part))))
                          (cddr arguments))))
     (t
      (let ((context (qg-elisp-variant--call-context head reader)))
        (let ((target (qg-elisp-variant--indirect-target head arguments)))
          (if target
              (qg-elisp-variant--direct-call
               target (cdr arguments) context
               (qg-elisp-walk-later #'qg-elisp-variant--uses (car arguments) context))
            (qg-elisp-variant--direct-call head arguments context))))))))

(defun qg-elisp-variant--call-context (head reader)
  "Identify an argument to HEAD when READER and HEAD do not describe a body."
  (when (and (symbolp head) (not (or reader (special-form-p head) (memq head '(when unless)))))
    (or head 'argument)))

(defun qg-elisp-variant--eval (head arguments)
  "Read executable expressions and patterns in ARGUMENTS for HEAD."
  (cond
   ((memq head '(pcase pcase-exhaustive case cl-case cl-ecase))
    (append (qg-elisp-walk-later #'qg-elisp-variant--uses (car arguments))
            (qg-elisp-variant--clauses (cdr arguments) head)))
   ((eq head 'cond)
    (qg-elisp-variant--clauses arguments nil))
   (t (qg-elisp-variant--arguments head arguments))))

(defun qg-elisp-variant--forms (source)
  "Read the evaluated expressions and patterns in SOURCE."
  (let* ((head (car-safe (car source)))
         (parts (qg-elisp-list-positioned-parts source))
         (arguments (cdr parts))
         (definition (qg-elisp-list-definition head)))
    (cond
     ((consp head)
      (append (qg-elisp-walk-later #'qg-elisp-variant--uses (car parts))
              (qg-elisp-variant--eval nil arguments)))
     ((eq (car definition) 'variable)
      (qg-elisp-variant--initializer (caar arguments) (cadr arguments) (when (eq (cadr definition) 'qg-elisp-generality-custom) 'argument)))
     ((eq (car definition) 'function)
      (when (eq (cadr definition) 'qg-elisp-generality-function)
        (qg-elisp-variant--function (cdr arguments) (car-safe (car arguments)))))
     (t (qg-elisp-variant--eval head arguments)))))

(defun qg-elisp-variant--pair-uses (pair decided)
  "Read the value of PAIR and its key when DECIDED."
  (let* ((parts (qg-elisp-list-positioned-parts pair))
         (key (nth 1 parts)))
    (append (if decided
                (qg-elisp-variant--row key (qg-variant-literal (car key)))
              (qg-elisp-variant--fixed-use key))
            (qg-elisp-walk-later #'qg-elisp-variant--uses (nth 2 parts) 'cons))))

(defun qg-elisp-variant--compound-uses (source)
  "Read literals in SOURCE, counting keys only for selected mappings."
  (let* ((form (car source))
         (decided (and qg-variant-decisions (gethash form qg-variant-decisions))))
    (pcase (car form)
      ((or 'quote '\`)
       (let ((datum (nth 1 (qg-elisp-list-positioned-parts source))))
         (append (when decided (qg-elisp-variant--alist-rows datum))
                 (when (eq (car form) '\`)
                   (qg-elisp-walk-later #'qg-elisp-variant--unquotes datum 1)))))
      ((and 'list (guard (equal (delete-dups (mapcar #'car-safe (cdr form))) '(cons))))
       (seq-mapcat (lambda (pair) (qg-elisp-variant--pair-uses pair decided))
                   (cdr (qg-elisp-list-positioned-parts source))))
      (_ (qg-elisp-variant--forms source)))))

(defun qg-elisp-variant--record-read (form)
  "Record a variable read in FORM while scanning a function body."
  (when (and qg-elisp-variant--reads (symbolp form) form)
    (puthash form t qg-elisp-variant--reads))
  nil)

(defun qg-elisp-variant--uses (source &optional context)
  "Read literals at SOURCE, including direct literals in CONTEXT."
  (or (when context
        (qg-elisp-variant--row source (qg-variant-literal (car source))
                              (unless (eq context 'argument) (symbol-name context))))
      (if (consp (car source))
          (qg-elisp-variant--compound-uses source)
        (qg-elisp-variant--record-read (car source)))))

(defun qg-elisp-variant--top (source)
  "Read vocabulary literals written outside their tables in top-level SOURCE."
  (let* ((form (car source))
         (head (car-safe form))
         (keys (when (memq head '(defconst defvar defcustom))
                 (qg-variant-table (nth 2 form))))
         (rows (qg-elisp-walk-rows #'qg-elisp-variant--uses source)))
    (when keys
      (setq keys (delete-dups (seq-filter (lambda (key) (and (> (length key) 1)
                                                           (string-match-p "[[:alpha:]]" key))) keys))))
    (if (> (length keys) 1)
        (seq-remove (lambda (row) (member (aref row 1) keys)) rows)
      rows)))

(defun qg-elisp-variant--rows (owner-reader forms)
  "Append positioned literal occurrences in FORMS to the rows from OWNER-READER."
  (let* ((qg-variant-decisions (make-hash-table :test 'eq))
         (owners (funcall owner-reader forms))
         uses)
    (save-excursion
      (goto-char (point-min))
      (dolist (form forms)
        (setq uses (nconc uses (qg-elisp-walk-rows #'qg-elisp-variant--top
                                        (qg-elisp-list-positioned-form form))))))
    (vconcat owners uses)))

(advice-add 'qg-variant-rows :around #'qg-elisp-variant--rows)

(provide 'qg-elisp-variant)
;;; qg-elisp-variant.el ends here
