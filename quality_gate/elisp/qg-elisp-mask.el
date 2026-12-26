;;; qg-elisp-mask.el --- Locate forms with the Lisp reader and mask transparent progns  -*- lexical-binding: t; -*-
;;; Commentary:
;;; Code:

(require 'json)
(require 'seq)

(defconst qg-elisp-mask--dot (make-symbol "dot")
  "Stand-in for the dot before the tail of a dotted list.")

(defun qg-elisp-mask-text (start end)
  "Blank START through END while preserving positions and line breaks."
  (let ((text (buffer-substring-no-properties start end)))
    (goto-char start)
    (delete-region start end)
    (insert (replace-regexp-in-string "[^\n]" " " text))))

(defun qg-elisp-mask-json-encode (object)
  "Return OBJECT as JSON, with U+FFFD for each character outside Unicode."
  (replace-regexp-in-string "[\xd800-\xdfff\x110000-\x3fff7f]" "\ufffd" (json-encode object) t t))

(defun qg-elisp-mask-entries (start end &optional nested)
  "Return (FORM START . END) for each form that Emacs can read from START to END.
NESTED means that the text is the inside of a form that Emacs has read, where
only the dot of a dotted list is not a form."
  (let ((reader (if symbols-with-pos-enabled #'read-positioning-symbols #'read))
        entries)
    (eval-region start end nil
                 (lambda (stream)
                   (if (looking-at "#!")
                       (forward-line)
                     (let ((from (point))
                           (form (if nested
                                     (condition-case nil
                                         (funcall reader stream)
                                       (invalid-read-syntax qg-elisp-mask--dot))
                                   (funcall reader stream))))
                       (push (cons form (cons from (point))) entries)))
                   nil))
    (nreverse entries)))

(defun qg-elisp-mask-next ()
  "Return the form after point as (FORM START . END) and advance past it."
  (let ((start (point)))
    (when (condition-case nil
              (progn (read (current-buffer)) t)
            (end-of-file (goto-char start) nil))
      (car (qg-elisp-mask-entries start (point))))))

(defun qg-elisp-mask-members (start)
  "Return (FORM START . END) for each part directly inside the form at START."
  (save-excursion
    (goto-char start)
    (let ((end (progn (read (current-buffer)) (point))))
      (goto-char start)
      (when (looking-at "\\(#?'\\|`\\|,@?\\)\\|#?s?[[(]")
        (qg-elisp-mask-entries (match-end 0) (if (match-end 1) end (1- end)) t)))))

(defun qg-elisp-mask-dot-p (entry)
  "Return whether ENTRY is the dot before the tail of a dotted list."
  (eq (car entry) qg-elisp-mask--dot))

(defun qg-elisp-mask-label (form)
  "Return the original reader label of a positioned reference FORM."
  (when (symbol-with-pos-p form)
    (get-text-property (symbol-with-pos-pos form) 'qg-elisp-mask-label)))

(defun qg-elisp-mask--labels ()
  "Validate the buffer and make each part independently readable.
Keep label positions and reference identities as text properties."
  (qg-elisp-mask-entries (point-min) (point-max))
  (let ((read-circle nil))
    (eval-region
     (point-min) (point-max) nil
     (lambda (stream)
       (condition-case nil
           (ignore (read stream))
         (invalid-read-syntax
          (when (looking-back "#\\([0-9]+\\)\\([=#]\\)" (line-beginning-position))
            (let ((digits (match-string 1)))
              (replace-match
               (if (equal (match-string 2) "=")
                   (make-string (+ 2 (length digits)) ?\s)
                 (propertize (concat "\\#" (make-string (length digits) ?\s))
                             'qg-elisp-mask-label (concat "#" digits)))
               t t)))))
       nil))))

(defun qg-elisp-mask-read (&optional plain)
  "Return positioned top-level forms and blank their grouping delimiters.
PLAIN returns plain symbols instead of positioned ones."
  (qg-elisp-mask--labels)
  (let* ((symbols-with-pos-enabled (not plain))
         (pending (qg-elisp-mask-entries (point-min) (point-max)))
         flat)
    (while pending
      (pcase-let* ((`(,form ,start . ,end) (pop pending))
                   (members (when (eq (car-safe form) 'progn) (qg-elisp-mask-members start))))
        (if (or (null members) (seq-some #'qg-elisp-mask-dot-p members))
            (push form flat)
          (qg-elisp-mask-text start (1+ start))
          (qg-elisp-mask-text (cadar members) (cddar members))
          (qg-elisp-mask-text (1- end) end)
          (setq pending (append (cdr members) pending)))))
    (nreverse flat)))

(provide 'qg-elisp-mask)
;;; qg-elisp-mask.el ends here
