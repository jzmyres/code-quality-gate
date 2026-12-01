;;; qg-elisp-shape.el --- Read normalized definition shapes  -*- lexical-binding: t; -*-

;;; Commentary:

;;; Code:

(require 'seq)

(declare-function qg-elisp-swallowed-children "qg-elisp-swallowed" (form head))
(declare-function qg-elisp-swallowed-read-manifest "qg-elisp-swallowed" (reader))

(defvar qg-elisp-shape--literals nil
  "Original literal values in reverse traversal order.")

(defvar qg-elisp-shape--nodes 0
  "Number of syntax nodes visited in the current function body.")

(defun qg-elisp-shape--list (form)
  "Normalize the elements of FORM, including a dotted tail."
  (let (items)
    (while (consp form)
      (push (qg-elisp-shape--normalize (pop form)) items))
    (nconc (nreverse items) (when form (qg-elisp-shape--normalize form)))))

(defun qg-elisp-shape--normalize (form)
  "Replace strings and numbers in FORM with one placeholder."
  (setq qg-elisp-shape--nodes (1+ qg-elisp-shape--nodes))
  (cond ((or (stringp form) (numberp form))
         (push (prin1-to-string form) qg-elisp-shape--literals)
         "")
        ((consp form) (qg-elisp-shape--list form))
        ((vectorp form) (vconcat (mapcar #'qg-elisp-shape--normalize form)))
        (t form)))

(defun qg-elisp-shape--definition (form)
  "Return the normalized syntax and location of a function FORM."
  (let* ((head (car form))
         (print-symbols-bare t)
         (print-escape-nonascii t)
         (qg-elisp-shape--literals nil)
         (qg-elisp-shape--nodes 0)
         (arguments (qg-elisp-shape--normalize (nth 2 form))))
    (setq qg-elisp-shape--nodes 0)
    (let ((body (mapcar #'qg-elisp-shape--normalize (cdddr form))))
      (vector (line-number-at-pos (symbol-with-pos-pos head))
              (prin1-to-string (cadr form))
              (prin1-to-string (cons head (cons arguments body)))
              qg-elisp-shape--nodes
              (vconcat (nreverse qg-elisp-shape--literals))))))

(defun qg-elisp-shape--walk (form)
  "Collect function shapes inside the executable parts of FORM."
  (when (consp form)
    (let* ((head (car form))
           (children (qg-elisp-swallowed-children form head))
           (nested (seq-mapcat #'qg-elisp-shape--walk children)))
      (if (and (memq head '(defun cl-defun)) (symbol-with-pos-p head))
          (cons (qg-elisp-shape--definition form) nested)
        nested))))

(defun qg-elisp-shape-main ()
  "Report shapes for the files in the batch reader manifest."
  (require 'qg-elisp-swallowed)
  (qg-elisp-swallowed-read-manifest
   (lambda (forms)
     (vconcat (seq-sort-by (lambda (row) (aref row 0)) #'<
                           (seq-mapcat #'qg-elisp-shape--walk forms))))))

(provide 'qg-elisp-shape)
;;; qg-elisp-shape.el ends here
