;;; qg-elisp-index.el --- Find the lists and strings of a source buffer  -*- lexical-binding: t; -*-
;;; Commentary:
;;; Code:

(require 'qg-elisp-mask)
(require 'qg-elisp-walk)
(require 'seq)

(defun qg-elisp-index--nested (entry)
  "Return ENTRY and each form inside it in source order."
  (cons entry
        (unless (or (symbolp (car entry)) (numberp (car entry)))
          (mapcan (lambda (member) (qg-elisp-walk-later #'qg-elisp-index--nested member))
                  (qg-elisp-mask-members (cadr entry))))))

(defun qg-elisp-index--all ()
  "Return (FORM START . END) for each form of the current buffer at any depth."
  (mapcan (lambda (entry) (qg-elisp-walk-rows #'qg-elisp-index--nested entry))
          (qg-elisp-mask-entries (point-min) (point-max))))

(defun qg-elisp-index-strings ()
  "Return (TEXT START . END) for each string literal of the current buffer."
  (seq-filter (lambda (entry) (eq (char-after (cadr entry)) ?\"))
              (qg-elisp-index--all)))

(defvar-local qg-elisp-index--lists nil
  "Table from the position of each list head to the bounds of its list.")

(defun qg-elisp-index-list (head)
  "Return (START . END) for the list that the positioned symbol HEAD begins."
  (unless qg-elisp-index--lists
    (setq qg-elisp-index--lists (make-hash-table))
    (let (outer)
      (dolist (entry (qg-elisp-index--all))
        (when (eq (char-after (car outer)) ?\()
          (puthash (cadr entry) outer qg-elisp-index--lists))
        (setq outer (cdr entry)))))
  (gethash (symbol-with-pos-pos head) qg-elisp-index--lists))

(provide 'qg-elisp-index)
;;; qg-elisp-index.el ends here
