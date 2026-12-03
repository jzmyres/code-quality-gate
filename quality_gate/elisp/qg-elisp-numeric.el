;;; qg-elisp-numeric.el --- Read positioned numeric literals  -*- lexical-binding: t; -*-

;;; Commentary:

;;; Code:

(require 'lisp-mode)

(declare-function qg-elisp-swallowed-read-manifest "qg-elisp-swallowed" (reader))

(defun qg-elisp-numeric--constant (form)
  "Return the source position of FORM's numeric constant value."
  (when (and (eq (char-after) ?\()
             (memq (car-safe form) '(defconst defcustom)))
    (save-excursion
      (forward-char)
      (read (current-buffer))
      (read (current-buffer))
      (forward-comment (point-max))
      (pcase (car-safe (cddr form))
        ((pred numberp) (point))
        (`(- ,(pred numberp))
         (forward-char)
         (read (current-buffer))
         (forward-comment (point-max))
         (point))))))

(defun qg-elisp-numeric--skip-delimiter ()
  "Advance past a container or quote delimiter at point."
  (cond
   ((looking-at "#s(\\|#(\\|#?'\\|`\\|,@?")
    (goto-char (match-end 0)))
   ((or (memq (char-after) '(?\( ?\) ?\[ ?\]))
        (looking-at-p "\\.[[:space:];()]"))
    (forward-char)
    t)))

(defun qg-elisp-numeric--next (constant)
  "Read one item at point and report its number unless at CONSTANT."
  (unless (qg-elisp-numeric--skip-delimiter)
    (let* ((start (point))
           (value (read (current-buffer))))
      (when (and (numberp value) (not (eq (char-after start) ??))
                 (not (eq start constant)))
        (vector (line-number-at-pos start)
                (buffer-substring-no-properties start (point))
                (number-to-string value))))))

(defun qg-elisp-numeric--form (form)
  "Read the positioned numbers in the top-level FORM at point."
  (let ((constant (qg-elisp-numeric--constant form))
        (end (save-excursion (read (current-buffer)) (point)))
        rows)
    (while (< (point) end)
      (forward-comment (point-max))
      (when-let* ((row (qg-elisp-numeric--next constant)))
        (push row rows)))
    (nreverse rows)))

(defun qg-elisp-numeric--rows (forms)
  "Locate the numbers in the source of FORMS."
  (save-excursion
    (goto-char (point-min))
    (with-syntax-table emacs-lisp-mode-syntax-table
      (vconcat (mapcan (lambda (form)
                        (forward-comment (point-max))
                        (qg-elisp-numeric--form form))
                      forms)))))

(defun qg-elisp-numeric-main ()
  "Write the positioned numeric literals for each file in the batch manifest."
  (require 'qg-elisp-swallowed)
  (qg-elisp-swallowed-read-manifest #'qg-elisp-numeric--rows))

(provide 'qg-elisp-numeric)
;;; qg-elisp-numeric.el ends here
