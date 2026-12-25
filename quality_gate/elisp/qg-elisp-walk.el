;;; qg-elisp-walk.el --- Walk Lisp forms without spending the Lisp stack  -*- lexical-binding: t; -*-
;;; Commentary:
;;; Code:

(defun qg-elisp-walk (items expand &optional key)
  "Call EXPAND on ITEMS depth-first without using the Lisp stack.
EXPAND returns the child items of each item.  KEY, when non-nil,
returns the identity of an item so a container expands at most once."
  (let ((pending items)
        (expanded (make-hash-table :test 'eq)))
    (while pending
      (let* ((item (pop pending))
             (identity (if key (funcall key item) item)))
        (unless (and (or (consp identity) (vectorp identity))
                     (gethash identity expanded))
          (when (or (consp identity) (vectorp identity))
            (puthash identity t expanded))
          (dolist (child (reverse (funcall expand item)))
            (push child pending)))))))

(defun qg-elisp-walk-elements (value)
  "Return the cons-list prefix of VALUE as a proper list, stopping at cycles."
  (let ((rest value)
        (seen (make-hash-table :test 'eq))
        items)
    (while (and (consp rest) (not (gethash rest seen)))
      (puthash rest t seen)
      (push (pop rest) items))
    (nreverse items)))

(defun qg-elisp-walk-tail (value)
  "Return the final non-cons tail of VALUE, or nil for a proper or circular list."
  (let ((rest value)
        (seen (make-hash-table :test 'eq)))
    (while (and (consp rest) (not (gethash rest seen)))
      (puthash rest t seen)
      (setq rest (cdr rest)))
    (and (not (consp rest)) rest)))

(provide 'qg-elisp-walk)
;;; qg-elisp-walk.el ends here
