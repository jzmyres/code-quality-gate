;;; qg-definitions.el --- Read the definitions of positioned Lisp forms  -*- lexical-binding: t; -*-
;;; Commentary:
;;; Code:

(require 'cl-lib)
(require 'qg-elisp-list)
(require 'qg-vocabulary)

(defconst qg-definitions--heads
  `(defun cl-defun defmacro defvar defconst defcustom)
  "Definition forms that carry one reported definition row.")

(defconst qg-definitions--stub-heads
  `(defun cl-defun defmacro)
  "Definition forms that need a callable placeholder stub.")

(defun qg-definitions--stub (name)
  "Build a placeholder definition for the named function NAME."
  (let ((print-length nil) (print-level nil))
    (prin1-to-string
     `(unless (fboundp (quote ,name))
        (,(bare-symbol qg-vocabulary-definition-head) ,name (&rest _)
         (error "not implemented"))))))

(defun qg-definitions--row (form head)
  "Build the definition row for FORM with definition HEAD, or nil."
  (when (and (cdr form) (symbolp (cadr form))
             (qg-elisp-list-definition head form))
    (let ((name (bare-symbol (cadr form))))
      (list (vector (symbol-name name)
                    (when (memq head qg-definitions--stub-heads)
                      (qg-definitions--stub name)))))))

(defun qg-definitions--forms (form)
  "Collect definition rows inside the Lisp form FORM."
  (when (and (consp form) (proper-list-p form))
    (let ((head (car form)))
      (if (memq head qg-definitions--heads)
          (qg-definitions--row form head)
        (unless (memq head '(quote function \`))
          (mapcan #'qg-definitions--forms (cdr form)))))))

(defun qg-definitions--main ()
  "Write one definition report for every file in the batch manifest."
  (qg-elisp-list-report (lambda (forms) (mapcan #'qg-definitions--forms forms))))

(provide 'qg-definitions)
;;; qg-definitions.el ends here
