;;; qg-elisp-variant.el --- Locate external vocabulary literals  -*- lexical-binding: t; -*-
;;; Commentary:
;;; Code:

(require 'cl-lib)
(require 'seq)
(require 'qg-elisp-swallowed)

(declare-function qg-variant-atom "ext:qg-variant-reader" (form))
(declare-function qg-variant-literal "ext:qg-variant-reader" (form))
(declare-function qg-variant-table "ext:qg-variant-reader" (form))

(defun qg-elisp-variant--child (form)
  "Return FORM with its starting position and advance over its text."
  (forward-comment (point-max))
  (prog1 (cons form (point))
    (read (current-buffer))))

(defun qg-elisp-variant--list-parts (form)
  "Read the elements of FORM from the text after its opening parenthesis."
  (let (parts)
    (while form
      (forward-comment (point-max))
      (if (looking-at-p "\\.[[:space:];(]")
          (progn
            (forward-char)
            (push (qg-elisp-variant--child form) parts)
            (setq form nil))
        (push (qg-elisp-variant--child (pop form)) parts)))
    (nreverse parts)))

(defun qg-elisp-variant--parts (source)
  "Return the list elements and positions of SOURCE."
  (when (consp (car source))
    (save-excursion
      (goto-char (cdr source))
      (cond
       ((save-match-data
          (when (looking-at "#?'\\|\`\\|,@?")
            (goto-char (match-end 0))
            (list source (qg-elisp-variant--child (cadr (car source)))))))
       ((eq (char-after) ?\()
        (forward-char)
        (qg-elisp-variant--list-parts (car source)))))))

(defun qg-elisp-variant--row (source literal)
  "Locate LITERAL at SOURCE."
  (when literal (list (vector (line-number-at-pos (cdr source)) literal))))

(defun qg-elisp-variant--alist-rows (source)
  "Read the literal keys of the alist in SOURCE."
  (seq-mapcat
   (lambda (entry)
     (when-let* ((key (car (qg-elisp-variant--parts entry))))
       (qg-elisp-variant--row key (qg-variant-atom (car key)))))
   (qg-elisp-variant--parts source)))

(defun qg-elisp-variant--unquotes (source depth)
  "Read executable unquotes in the template at SOURCE and DEPTH."
  (pcase (car-safe (car source))
    ('\` (qg-elisp-variant--unquotes (nth 1 (qg-elisp-variant--parts source)) (1+ depth)))
    ((or '\, '\,@)
     (let ((expression (nth 1 (qg-elisp-variant--parts source))))
       (if (= depth 1)
           (qg-elisp-variant--uses expression)
         (qg-elisp-variant--unquotes expression (1- depth)))))
    (_ (seq-mapcat (lambda (part) (qg-elisp-variant--unquotes part depth))
                   (qg-elisp-variant--parts source)))))

(defun qg-elisp-variant--pattern (source style)
  "Read literal patterns at SOURCE according to STYLE."
  (let ((form (car source)))
    (if (memq style '(pcase pcase-exhaustive))
        (if (memq (car-safe form) '(or and not))
            (seq-mapcat (lambda (part) (qg-elisp-variant--pattern part style))
                        (cdr (qg-elisp-variant--parts source)))
          (qg-elisp-variant--row source (qg-variant-literal form)))
      (unless (memq form '(t otherwise))
        (seq-mapcat (lambda (part) (qg-elisp-variant--row part (qg-variant-atom (car part))))
                    (if (consp form) (qg-elisp-variant--parts source) (list source)))))))

(defun qg-elisp-variant--initializers (source context)
  "Read initializers in the binding list at SOURCE in CONTEXT."
  (seq-mapcat
   (lambda (parameter)
     (when-let* ((initializer (nth 1 (qg-elisp-variant--parts parameter))))
       (qg-elisp-variant--uses initializer context)))
   (qg-elisp-variant--parts source)))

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
     (let ((fields (qg-elisp-variant--parts clause)))
       (append (if style
                   (qg-elisp-variant--pattern (car fields) style)
                 (qg-elisp-variant--uses (car fields)))
               (qg-elisp-variant--sequence (cdr fields)))))
   parts))

(defun qg-elisp-variant--function (parts)
  "Read defaults and the executable body following the parameter list in PARTS."
  (append (qg-elisp-variant--initializers (car parts) 'argument)
          (qg-elisp-variant--body (cdr parts))))

(defun qg-elisp-variant--arguments (head arguments)
  "Read evaluated ARGUMENTS with the syntax of HEAD."
  (let ((reader (qg-elisp-swallowed-body-reader head)))
    (cond
     ((eq reader #'cddr)
      (qg-elisp-variant--function arguments))
     ((memq head '(let let*))
      (append (qg-elisp-variant--initializers (car arguments) nil)
              (qg-elisp-variant--sequence (cdr arguments))))
     ((eq head 'condition-case)
      (append (qg-elisp-variant--uses (cadr arguments))
              (seq-mapcat (lambda (part)
                            (qg-elisp-variant--sequence (cdr (qg-elisp-variant--parts part))))
                          (cddr arguments))))
     (t
      (let ((context (unless (qg-elisp-variant--body-head-p head reader) 'argument)))
        (seq-mapcat (lambda (argument) (qg-elisp-variant--uses argument context)) arguments))))))

(defun qg-elisp-variant--body-head-p (head reader)
  "Return whether HEAD with READER takes an executable body."
  (or reader (special-form-p head) (memq head '(when unless))))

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
         (parts (qg-elisp-variant--parts source))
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
        (qg-elisp-variant--function (cdr arguments))))
     (t (qg-elisp-variant--eval head arguments)))))

(defun qg-elisp-variant--uses (source &optional context)
  "Read literals at SOURCE, including direct literals in CONTEXT."
  (let ((form (car source)))
    (cond
     ((and context (qg-variant-literal form))
      (qg-elisp-variant--row source (qg-variant-literal form)))
     ((eq (car-safe form) 'quote)
      (qg-elisp-variant--alist-rows (nth 1 (qg-elisp-variant--parts source))))
     ((eq (car-safe form) '\`)
      (let ((template (nth 1 (qg-elisp-variant--parts source))))
        (append (qg-elisp-variant--alist-rows template)
                (qg-elisp-variant--unquotes template 1))))
     ((consp form) (qg-elisp-variant--forms source)))))

(defun qg-elisp-variant--top (source)
  "Read vocabulary literals written outside their tables in top-level SOURCE."
  (let* ((form (car source))
         (head (car-safe form))
         (keys (when (memq head '(defconst defvar defcustom))
                 (qg-variant-table (nth 2 form))))
         (rows (qg-elisp-variant--uses source)))
    (when keys
      (setq keys (delete-dups (seq-filter (lambda (key) (string-match-p "[[:alpha:]]" key)) keys))))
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
        (setq uses (nconc uses (qg-elisp-variant--top (qg-elisp-variant--child form))))))
    (vconcat owners uses)))

(advice-add 'qg-variant-rows :around #'qg-elisp-variant-rows)

(provide 'qg-elisp-variant)
;;; qg-elisp-variant.el ends here
