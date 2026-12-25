;;; qg-elisp-mask.el --- Mask transparent top-level progn forms  -*- lexical-binding: t; -*-
;;; Commentary:
;;; Code:

(require 'subr-x)

(defun qg-elisp-mask-transparent-progn-p (form)
  "Return whether FORM is a proper list headed by the symbol progn."
  (and (proper-list-p form)
       (let ((head (car-safe form)))
         (and (or (symbolp head) (symbol-with-pos-p head))
              (eq (bare-symbol head) 'progn)))))

(defun qg-elisp-mask--text (start end)
  "Blank START through END in the current buffer, preserving line breaks."
  (let ((text (buffer-substring-no-properties start end)))
    (goto-char start)
    (delete-region start end)
    (goto-char start)
    (insert (replace-regexp-in-string "[^\n]" " " text))))

(defun qg-elisp-mask-progns (forms)
  "Mask the delimiters of transparent top-level progn FORMS in the current buffer."
  (dolist (form forms)
    (when (qg-elisp-mask-transparent-progn-p form)
      (let* ((head (car form))
             (start (symbol-with-pos-pos head))
             (open (save-excursion (goto-char start) (backward-up-list) (point)))
             (head-end (scan-sexps start 1))
             (end (scan-sexps open 1)))
        (qg-elisp-mask--text open (1+ open))
        (qg-elisp-mask--text start head-end)
        (qg-elisp-mask--text (1- end) end)
        (qg-elisp-mask-progns (cdr form))))))

(provide 'qg-elisp-mask)
;;; qg-elisp-mask.el ends here
