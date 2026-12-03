;;; qg-elisp-numeric.el --- Read positioned numeric literals  -*- lexical-binding: t; -*-

;;; Commentary:

;;; Code:

(require 'lisp-mode)

(declare-function qg-elisp-swallowed-children "qg-elisp-swallowed" (form head))
(declare-function qg-elisp-swallowed-read-manifest "qg-elisp-swallowed" (reader))

(defun qg-elisp-numeric--argument-position (head preceding)
  "Locate the argument after PRECEDING arguments of the positioned HEAD."
  (save-excursion
    (goto-char (symbol-with-pos-pos head))
    (read (current-buffer))
    (dotimes (_ preceding) (read (current-buffer)))
    (forward-comment (point-max))
    (point)))

(defun qg-elisp-numeric--index-position (form head)
  "Locate the literal index argument of the accessor call FORM headed by HEAD."
  (let ((arguments (cdr-safe form)))
    (cond
     ((and (memq head '(nth nthcdr)) (numberp (car-safe arguments)))
      (qg-elisp-numeric--argument-position head 0))
     ((and (memq head '(aref elt)) (numberp (car-safe (cdr-safe arguments))))
      (qg-elisp-numeric--argument-position head 1)))))

(defun qg-elisp-numeric--exemptions (form)
  "Locate the constant value and fixed accessor indices in the top-level FORM."
  (let ((exempt (make-hash-table :test #'eql))
        (head (car-safe form))
        (pending (list form)))
    (when (and (memq head '(defconst defcustom)) (consp (cdr-safe (cdr-safe form))))
      (puthash (qg-elisp-numeric--argument-position head 1) t exempt))
    (while pending
      (let* ((current (pop pending))
             (head (car-safe current)))
        (when-let* ((position (qg-elisp-numeric--index-position current head)))
          (puthash position t exempt))
        (setq pending (nconc (qg-elisp-swallowed-children current head) pending))))
    exempt))

(defun qg-elisp-numeric--skip-delimiter ()
  "Advance past a container or quote delimiter at point."
  (cond
   ((looking-at "#s(\\|#(\\|#?'\\|`\\|,@?")
    (goto-char (match-end 0)))
   ((or (memq (char-after) '(?\( ?\) ?\[ ?\]))
        (looking-at-p "\\.[[:space:];()]"))
    (forward-char)
    t)))

(defun qg-elisp-numeric--next (exempt)
  "Read one item at point, skipping forms at positions in EXEMPT."
  (cond
   ((gethash (point) exempt) (read (current-buffer)) nil)
   ((qg-elisp-numeric--skip-delimiter) nil)
   (t
    (let* ((start (point))
           (value (read (current-buffer))))
      (when (and (numberp value) (not (eq (char-after start) ??)))
        (vector (line-number-at-pos start)
                (buffer-substring-no-properties start (point))
                (number-to-string value)))))))

(defun qg-elisp-numeric--form (form)
  "Read the positioned numbers in the top-level FORM at point."
  (let ((exempt (qg-elisp-numeric--exemptions form))
        (end (save-excursion (read (current-buffer)) (point)))
        rows)
    (while (< (point) end)
      (forward-comment (point-max))
      (when-let* ((row (qg-elisp-numeric--next exempt)))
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
