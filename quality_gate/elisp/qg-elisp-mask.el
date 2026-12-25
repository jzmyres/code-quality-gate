;;; qg-elisp-mask.el --- Mask transparent top-level progn forms  -*- lexical-binding: t; -*-
;;; Commentary:
;;; Code:

(defun qg-elisp-mask-text (start end)
  "Blank START through END while preserving positions and line breaks."
  (let ((text (buffer-substring-no-properties start end)))
    (goto-char start)
    (delete-region start end)
    (insert (replace-regexp-in-string "[^\n]" " " text))))

(defun qg-elisp-mask-read ()
  "Return positioned top-level forms and blank their grouping delimiters."
  (goto-char (point-min))
  (let ((read-circle nil)
        forms)
    (let ((load-read-function
           (lambda (stream)
             (let ((load-read-function nil)
                   (symbols-with-pos-enabled t))
               (push (read-positioning-symbols stream) forms))
             nil)))
      (eval-buffer (current-buffer)))
    (setq forms (nreverse forms))
    (with-syntax-table emacs-lisp-mode-syntax-table
      (let ((symbols-with-pos-enabled t)
            (parse-sexp-ignore-comments t)
            flat)
        (while forms
          (let ((form (pop forms)))
            (if (and (eq (car-safe form) 'progn) (proper-list-p form))
                (let* ((start (symbol-with-pos-pos (car form)))
                       (open (save-excursion (goto-char start) (backward-up-list) (point)))
                       (end (scan-sexps open 1)))
                  (qg-elisp-mask-text open (1+ open))
                  (qg-elisp-mask-text start (scan-sexps start 1))
                  (qg-elisp-mask-text (1- end) end)
                  (setq forms (append (cdr form) forms)))
              (push form flat))))
        (nreverse flat)))))

(provide 'qg-elisp-mask)
;;; qg-elisp-mask.el ends here
