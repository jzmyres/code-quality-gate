;;; qg-elisp-list.el --- Read Lisp list expressions  -*- lexical-binding: t; -*-
;;; Commentary:
;;; Code:

(defun qg-elisp-list-read (form quoted evaluated fallback)
  "Read FORM with QUOTED, EVALUATED or FALLBACK.
Pass the quoted datum or the evaluated list constructor's operands to
the respective reader.  Pass other forms to FALLBACK as written."
  (pcase (car-safe form)
    ('quote (funcall quoted (cadr form)))
    ('list (funcall evaluated (cdr form)))
    (_ (funcall fallback form))))

(provide 'qg-elisp-list)
;;; qg-elisp-list.el ends here
