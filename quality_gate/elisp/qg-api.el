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

(defun qg-api--row (kind position name doc detail)
  "Record one interface row for KIND at POSITION with NAME, DOC and DETAIL."
  (push (vector kind (line-number-at-pos (symbol-with-pos-pos position)) name doc detail)
        qg-api--rows))

(defun qg-api--cookie (head)
  "Return the autoload cookie comment above HEAD when present."
  (save-excursion
    (goto-char (symbol-with-pos-pos head))
    (and (zerop (forward-line -1))
         (looking-at "\\(;;;###[a-z-]+\\)[ \t]*$")
         (match-string-no-properties 1))))

(defun qg-api--clause-body (body)
  "Skip the docstring and declare forms at the start of BODY."
  (let ((rest (if (stringp (car body)) (cdr body) body)))
    (while (eq (car-safe (car rest)) 'declare)
      (setq rest (cdr rest)))
    rest))

(defun qg-api--clause (body)
  "Return the first declaration symbol in the body of BODY."
  (let ((head (car-safe (car (qg-api--clause-body body)))))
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
   (delq nil (list (symbol-name head) (qg-api--cookie head)
                   (and function (qg-api--clause (nthcdr 3 form)))))))

(defun qg-api--definition (form)
  "Record the interface of a definition form FORM."
  (let* ((head (car form))
         (name (cadr form))
         (function (memq head qg-api--function-heads))
         (position (qg-api--doc-position head form)))
    (when (and position (symbol-with-pos-p name))
      (let ((doc (nth position form)))
        (qg-api--row "definition" name (symbol-name name) (and (stringp doc) doc)
                     (qg-api--definition-detail head form function))))))

(defun qg-api--quoted (form)
  "Record quoted symbol operands found in FORM."
  (let ((head (car form))
        (index 0))
    (dolist (operand (cdr form))
      (when (and (eq (car-safe operand) 'quote) (symbol-with-pos-p (cadr operand)))
        (qg-api--row "quoted" head (symbol-name (cadr operand)) nil
                     (vector (symbol-name head) index)))
      (setq index (1+ index)))))

(defun qg-api--words (words)
  "Keep string entries from the argument list WORDS."
  (vconcat (mapcar (lambda (word) (and (stringp word) word)) words)))

(defun qg-api--quoted-list-p (form)
  "Return whether FORM quotes a proper list expression."
  (and (eq (car-safe form) 'quote) (proper-list-p (cadr form))))

(defun qg-api--list (form)
  "Return the evaluated elements of a quoted list expression FORM."
  (cond ((eq (car-safe form) 'list) (cdr form))
        ((qg-api--quoted-list-p form) (cadr form))
        (t (list nil))))

(defun qg-api--command-arguments (head operands positions)
  "Return the program and arguments of HEAD with OPERANDS and POSITIONS."
  (cond (positions (cons (nth (car positions) operands) (nthcdr (cadr positions) operands)))
        ((eq head 'make-process) (qg-api--list (plist-get operands :command)))
        (t (list nil))))

(defun qg-api--command (head operands)
  "Return the program and arguments of HEAD with OPERANDS."
  (qg-api--command-arguments head operands (cdr (qg-launchers-row head))))

(defun qg-api--given-launcher (head operands)
  "Return the quoted function operand launched by HEAD with OPERANDS."
  (when (memq head '(funcall apply))
    (let ((candidate (car-safe (car operands))))
      (when (memq candidate '(quote function))
        (cadr (car operands))))))

(defun qg-api--launch-words (head operands given)
  "Return launch words for HEAD and OPERANDS with quoted function GIVEN."
  (cond ((eq head 'apply) (list nil))
        (given (qg-api--command given (cdr operands)))
        (t (qg-api--command head operands))))

(defun qg-api--launch (form)
  "Record any outer process launch expressed by FORM."
  (let* ((head (car form))
         (operands (cdr form))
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

(defun qg-api--record (form)
  "Record the definition, quoted operands and launch in the list FORM."
  (qg-api--definition form)
  (when (symbol-with-pos-p (car form))
    (qg-api--quoted form)
    (qg-api--launch form))
  nil)

(defun qg-api--walk-list (form quoted)
  "Record definitions in FORM and walk its elements, respecting QUOTED."
  (let ((nested (or quoted (memq (car form) '(quote function)))))
    (nconc (when (and (proper-list-p form) (not quoted))
             (qg-elisp-walk-later #'qg-api--record form))
           (qg-elisp-walk-later #'qg-api--walk (car form) nested)
           (qg-elisp-walk-later #'qg-api--walk (cdr form) nested))))

(defun qg-api--walk (form &optional quoted)
  "Record definitions and references while visiting FORM and QUOTED data."
  (cond ((consp form) (qg-api--walk-list form quoted))
        ((vectorp form)
         (mapcan (lambda (item) (qg-elisp-walk-later #'qg-api--walk item)) (append form nil)))
        ((qg-api--reference-p form)
         (qg-api--row "reference" form (symbol-name form) nil [])
         nil)))

(defun qg-api--main ()
  "Write one interface report for every file in the batch manifest."
  (qg-elisp-list-report
   (lambda (forms)
     (let (qg-api--rows)
       (mapc (lambda (form) (qg-elisp-walk-rows #'qg-api--walk form)) forms)
       qg-api--rows))))

(provide 'qg-api)
;;; qg-api.el ends here
