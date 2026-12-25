;;; qg-api.el --- Read Lisp definitions, references and launches  -*- lexical-binding: t; -*-
;;; Commentary:
;;; Code:

(require 'cl-lib)
(require 'qg-elisp-list)
(require 'qg-elisp-walk)
(require 'qg-launchers)

(defvar qg-api--rows nil
  "Rows collected while walking one source file.")

(defconst qg-api--function-heads
  `(defun defmacro defsubst cl-defun cl-defmacro cl-defgeneric cl-defmethod)
  "Definition forms that introduce callable functions.")

(defconst qg-api--position-two
  `(defface define-minor-mode define-global-minor-mode define-globalized-minor-mode
    define-derived-mode defvar-keymap)
  "Definition forms whose docstring follows two operands.")

(defun qg-api--nth (form index)
  "Return element INDEX of FORM, or nil for a short or improper shape."
  (nth index (qg-elisp-walk-elements form)))

(defun qg-api--tail (form count)
  "Return FORM without its first COUNT elements."
  (let ((rest form) (left count))
    (while (and (consp rest) (> left 0))
      (setq rest (cdr rest) left (1- left)))
    rest))

(defun qg-api--row (kind position name doc detail)
  "Record one interface row for KIND at POSITION with NAME, DOC and DETAIL."
  (let ((at (if (symbol-with-pos-p position)
                (symbol-with-pos-pos position)
              (point-min))))
    (push (vector kind (line-number-at-pos at) name doc detail)
          qg-api--rows)))

(defun qg-api--cookie (head)
  "Return the autoload cookie comment above HEAD when present."
  (when (symbol-with-pos-p head)
    (save-excursion
      (goto-char (symbol-with-pos-pos head))
      (and (zerop (forward-line -1))
           (looking-at "\\(;;;###[a-z-]+\\)[ \t]*$")
           (match-string-no-properties 1)))))

(defun qg-api--clause-body (body)
  "Skip the docstring and declare forms at the start of BODY."
  (let ((rest (qg-elisp-walk-elements body)))
    (when (stringp (car-safe rest))
      (setq rest (cdr-safe rest)))
    (while (eq (car-safe (car-safe rest)) 'declare)
      (setq rest (cdr-safe rest)))
    rest))

(defun qg-api--clause (body)
  "Return the first declaration symbol in the body of BODY."
  (let ((head (car-safe (car-safe (qg-api--clause-body body)))))
    (and head (symbolp head) (symbol-name head))))

(defun qg-api--doc-position (head form)
  "Return the docstring operand index for definition HEAD in FORM, or nil."
  (cond ((memq head qg-api--position-two) 2)
        ((memq head qg-api--function-heads) 3)
        ((memq head '(defconst defcustom defgroup)) 3)
        ((nth 4 (qg-elisp-list-definition head))
         (and (qg-elisp-list-definition head form) 3))))

(defun qg-api--definition-detail (head form function)
  "Return the definition detail vector for HEAD, FORM and FUNCTION flag."
  (vconcat
   (delq nil (list (if (symbolp head) (symbol-name head) "")
                   (qg-api--cookie head)
                   (and function (qg-api--clause (qg-api--tail form 3)))))))

(defun qg-api--definition (form)
  "Record the interface of a definition form FORM."
  (let* ((head (car-safe form))
         (name (car-safe (cdr-safe form)))
         (function (memq head qg-api--function-heads))
         (position (qg-api--doc-position head form)))
    (when (and position (symbol-with-pos-p name))
      (let ((doc (qg-api--nth form position)))
        (qg-api--row "definition" name (symbol-name name) (and (stringp doc) doc)
                     (qg-api--definition-detail head form function))))))

(defun qg-api--quoted (form)
  "Record quoted symbol operands found in FORM."
  (let ((head (car-safe form))
        (index 0))
    (dolist (operand (qg-elisp-walk-elements (cdr-safe form)))
      (let ((quoted (car-safe (cdr-safe operand))))
        (when (and (eq (car-safe operand) 'quote) (symbol-with-pos-p quoted))
          (qg-api--row "quoted" head (symbol-name quoted) nil
                       (vector (if (symbolp head) (symbol-name head) "") index))))
      (setq index (1+ index)))))

(defun qg-api--words (words)
  "Keep string entries from the argument list WORDS."
  (vconcat (mapcar (lambda (word) (and (stringp word) word))
                   (qg-elisp-walk-elements words))))

(defun qg-api--quoted-list-p (form)
  "Return whether FORM quotes a proper list expression."
  (and (eq (car-safe form) 'quote)
       (let ((value (car-safe (cdr-safe form))))
         (and (consp value) (proper-list-p value)))))

(defun qg-api--list (form)
  "Return the evaluated elements of a quoted list expression FORM."
  (cond ((eq (car-safe form) 'list)
         (qg-elisp-walk-elements (cdr-safe form)))
        ((qg-api--quoted-list-p form)
         (qg-elisp-walk-elements (car-safe (cdr-safe form))))
        (t (list nil))))

(defun qg-api--command-arguments (head operands positions)
  "Return the program and arguments of HEAD with OPERANDS and POSITIONS."
  (cond (positions
         (cons (qg-api--nth operands (car positions))
               (qg-api--tail operands (cadr positions))))
        ((eq head 'make-process)
         (qg-api--list (plist-get (qg-elisp-walk-elements operands) :command)))
        (t (list nil))))

(defun qg-api--command (head operands)
  "Return the program and arguments of HEAD with OPERANDS."
  (qg-api--command-arguments head operands (cdr (qg-launchers-row head))))

(defun qg-api--given-launcher (head operands)
  "Return the quoted function operand launched by HEAD with OPERANDS."
  (when (memq head '(funcall apply))
    (let* ((argument (car-safe operands))
           (candidate (car-safe argument)))
      (when (memq candidate '(quote function))
        (car-safe (cdr-safe argument))))))

(defun qg-api--launch-words (head operands given)
  "Return launch words for HEAD and OPERANDS with quoted function GIVEN."
  (cond ((eq head 'apply) (list nil))
        (given (qg-api--command given (qg-elisp-walk-elements (cdr-safe operands))))
        (t (qg-api--command head operands))))

(defun qg-api--launch (form)
  "Record any outer process launch expressed by FORM."
  (let* ((head (car-safe form))
         (operands (cdr-safe form))
         (given (qg-api--given-launcher head operands))
         (launcher (or given head)))
    (when (qg-launchers-row launcher)
      (qg-api--row "launch" head "" nil
                   (qg-api--words (qg-api--launch-words head operands given))))))

(defun qg-api--reference-p (form)
  "Return whether FORM is a positioned symbol that denotes a reference."
  (and (symbol-with-pos-p form)
       (not (string-match-p "\\`[:&]" (symbol-name form)))
       (not (memq form '(nil t)))))

(defun qg-api--walk (form &optional quoted)
  "Record definitions and references while visiting FORM and QUOTED data."
  (let ((pending (list (cons form quoted)))
        (seen (make-hash-table :test 'eq)))
    (while pending
      (let* ((item (pop pending))
             (current (car item))
             (inside (cdr item)))
        (cond
         ((consp current)
          (unless (gethash current seen)
            (puthash current t seen)
            (when (and (proper-list-p current) (not inside))
              (qg-api--definition current)
              (when (symbol-with-pos-p (car-safe current))
                (qg-api--quoted current)
                (qg-api--launch current)))
            (let ((nested (or inside
                              (memq (car-safe current) '(quote function)))))
              (push (cons (cdr-safe current) nested) pending)
              (push (cons (car-safe current) nested) pending))))
         ((vectorp current)
          (unless (gethash current seen)
            (puthash current t seen)
            (dolist (element (reverse (append current nil)))
              (push (cons element nil) pending))))
         ((qg-api--reference-p current)
          (qg-api--row "reference" current (symbol-name current) nil [])))))))

(defun qg-api--main ()
  "Write one interface report for every file in the batch manifest."
  (qg-elisp-list-report
   (lambda (forms)
     (let (qg-api--rows)
       (dolist (form forms)
         (qg-api--walk form))
       qg-api--rows))))

(provide 'qg-api)
;;; qg-api.el ends here
