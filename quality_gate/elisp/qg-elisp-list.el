;;; qg-elisp-list.el --- Read Lisp list expressions  -*- lexical-binding: t; -*-
;;; Commentary:
;;; Code:

(require 'cl-lib)
(require 'subr-x)

(defun qg-elisp-list-quoted-p (head)
  "Return whether HEAD introduces quoted data."
  (eq head 'quote))

(defun qg-elisp-list-read (form quoted evaluated fallback)
  "Read FORM with QUOTED, EVALUATED or FALLBACK.
Pass the quoted datum or the evaluated list constructor's operands to
the respective reader.  Pass other forms to FALLBACK as written."
  (let ((head (car-safe form)))
    (cond ((qg-elisp-list-quoted-p head)
           (funcall quoted (cadr form)))
          ((eq head 'list) (funcall evaluated (cdr form)))
          (t (funcall fallback form)))))

(defun qg-elisp-list--container-elements (form)
  "Return the elements of a vector, record or hash table FORM."
  (cond
   ((vectorp form) (append form nil))
   ((recordp form) (cl-loop for index below (length form) collect (aref form index)))
   ((hash-table-p form) (append (hash-table-keys form) (hash-table-values form)))))

(defun qg-elisp-list--source-symbol-p (form unpositioned)
  "Identify a source symbol in FORM, allowing bare symbols if UNPOSITIONED."
  (or (symbol-with-pos-p form) (and unpositioned form (symbolp form))))

(defun qg-elisp-list-map-symbols (form definitions visit &optional enclosing unpositioned)
  "Visit source symbols in FORM, including symbols in data.
DEFINITIONS maps definition forms to names.  Call VISIT with each symbol
and its ENCLOSING definition names.  UNPOSITIONED allows for containers
whose read syntax strips symbol positions."
  (let* ((name (gethash form definitions))
         (enclosing (if name (cons name enclosing) enclosing)))
    (while (consp form)
      (qg-elisp-list-map-symbols (pop form) definitions visit enclosing unpositioned))
    (if (qg-elisp-list--source-symbol-p form unpositioned)
        (funcall visit form enclosing)
      (let ((unpositioned (if (vectorp form) unpositioned t)))
        (dolist (element (qg-elisp-list--container-elements form))
          (qg-elisp-list-map-symbols element definitions visit enclosing unpositioned))))))

(defun qg-elisp-list-positioned-form (form)
  "Return FORM with its starting position and advance over its text."
  (forward-comment (point-max))
  (prog1 (cons form (point))
    (read (current-buffer))))

(defun qg-elisp-list--parts (form)
  "Read the elements of FORM from the text after its opening parenthesis."
  (let (parts)
    (while form
      (forward-comment (point-max))
      (if (looking-at-p "\\.[[:space:];(]")
          (progn
            (forward-char)
            (push (qg-elisp-list-positioned-form form) parts)
            (setq form nil))
        (push (qg-elisp-list-positioned-form (pop form)) parts)))
    (nreverse parts)))

(defun qg-elisp-list-positioned-parts (source)
  "Return the list elements and positions of SOURCE."
  (when (consp (car source))
    (save-excursion
      (goto-char (cdr source))
      (cond
       ((save-match-data
          (when (looking-at "#?'\\|\`\\|,@?")
            (goto-char (match-end 0))
            (list source (qg-elisp-list-positioned-form (cadr (car source)))))))
       ((eq (char-after) ?\()
        (forward-char)
        (qg-elisp-list--parts (car source)))))))

(provide 'qg-elisp-list)
;;; qg-elisp-list.el ends here
