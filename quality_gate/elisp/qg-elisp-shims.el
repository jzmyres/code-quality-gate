;;; qg-elisp-shims.el --- Read alias and obsolescence forms  -*- lexical-binding: t; -*-
;;; Commentary:
;;; Code:

(require 'json)
(require 'seq)
(require 'qg-elisp-list)
(require 'qg-elisp-walk)

(defconst qg-elisp-shims--aliases
  '((defalias . function) (define-obsolete-function-alias . function)
    (make-obsolete . function) (defvaralias . variable)
    (define-obsolete-variable-alias . variable) (make-obsolete-variable . variable))
  "Alias forms and their namespaces.")

(defun qg-elisp-shims--choices (form)
  "Return the operands whose values FORM can return."
  (pcase (car-safe form)
    ('if (list (nth 2 form) (car (last (cdddr form)))))
    ('cond (mapcar (lambda (clause) (car (last clause))) (cdr form)))
    ('or (cdr form))
    ((or 'and 'progn) (last (cdr form)))
    ((or 'when 'unless) (last (cddr form)))))

(defun qg-elisp-shims--outcomes (form)
  "Return the names or value kinds that FORM can yield."
  (let* ((quoted (memq (car-safe form) '(quote function)))
         (value (if quoted (cadr form) form)))
    (cond
     ((and quoted value (symbolp value)) (list (bare-symbol value)))
     ((memq (car-safe value) '(lambda closure)) (list "internal"))
     (t (delete-dups
         (mapcan #'qg-elisp-shims--outcomes (qg-elisp-shims--choices form)))))))

(defun qg-elisp-shims--alias-rows (form head kind definitions)
  "Return alias rows for FORM headed by HEAD in namespace KIND using DEFINITIONS."
  (let* ((line (line-number-at-pos (symbol-with-pos-pos head)))
         (aliases (seq-filter #'symbolp (qg-elisp-shims--outcomes (cadr form))))
         (outcomes (qg-elisp-shims--outcomes (nth 2 form)))
         (targets (seq-filter #'symbolp outcomes))
         (obsolete (memq head '(make-obsolete make-obsolete-variable))))
    (unless obsolete
      (dolist (alias aliases)
        (puthash (cons kind alias)
                 (or (car (member "internal" outcomes)) targets "external")
                 definitions)))
    (mapcan (lambda (alias)
              (mapcar (lambda (target) (list line alias target kind)) targets))
            aliases)))

(defun qg-elisp-shims--row (form head definitions)
  "Record DEFINITIONS made by FORM headed by HEAD and return its alias row."
  (let ((definition (car (qg-elisp-list-definition head form)))
        (kind (alist-get head qg-elisp-shims--aliases)))
    (cond
     (definition
      (when (symbolp (cadr form))
        (puthash (cons definition (bare-symbol (cadr form))) "internal" definitions))
      nil)
     (kind
      (qg-elisp-shims--alias-rows form head kind definitions)))))

(defun qg-elisp-shims--children (form definitions)
  "Record DEFINITIONS in the evaluated parts of FORM and return their alias rows."
  (mapcan (lambda (child) (qg-elisp-walk-later #'qg-elisp-shims--forms child definitions))
          (qg-elisp-list-children form (car-safe form))))

(defun qg-elisp-shims--forms (form definitions)
  "Record DEFINITIONS in FORM and return its alias rows."
  (nconc (qg-elisp-walk-later #'qg-elisp-shims--row form (car-safe form) definitions)
         (qg-elisp-walk-later #'qg-elisp-shims--children form definitions)))

(defun qg-elisp-shims--binding (kind name definitions)
  "Return the status or possible targets of NAME in KIND using DEFINITIONS."
  (or (gethash (cons kind name) definitions)
      (if (funcall (if (eq kind 'function) #'fboundp #'boundp) name)
          "external"
        "unresolved")))

(defun qg-elisp-shims--resolve (kind target definitions seen)
  "Follow TARGET in namespace KIND through DEFINITIONS, ignoring SEEN names."
  (let ((pending (list target))
        (status "external"))
    (while pending
      (let ((name (pop pending)))
        (unless (memq name seen)
          (push name seen)
          (let ((binding (qg-elisp-shims--binding kind name definitions)))
            (pcase binding
              ("internal" (setq status binding pending nil))
              ("unresolved" (setq status binding))
              ((pred consp) (setq pending (append binding pending))))))))
    status))

(defun qg-elisp-shims--main ()
  "Write one alias report for each path in the batch manifest."
  (let* ((definitions (make-hash-table :test #'equal))
         (reports (mapcar
                   (lambda (path)
                     (qg-elisp-list-file
                      path
                      (lambda (forms)
                        (let ((local (make-hash-table :test #'equal))
                              rows)
                          (dolist (form forms)
                            (setq rows (nconc (qg-elisp-walk-rows #'qg-elisp-shims--forms form local) rows)))
                          (maphash (lambda (key value) (puthash key value definitions)) local)
                          (nreverse rows)))))
                   (qg-elisp-list-manifest))))
    (princ (qg-elisp-mask-json-encode
            (vconcat
             (mapcar
              (lambda (report)
                (pcase-let ((`(,path ,rows ,error) report))
                  (if error
                      (vector path nil error)
                    (vector path
                            (vconcat
                             (mapcar (lambda (row)
                                       (pcase-let ((`(,line ,alias ,target ,kind) row))
                                         (vector line (symbol-name alias)
                                                 (symbol-name target)
                                                 (qg-elisp-shims--resolve
                                                  kind target definitions (list alias)))))
                                     rows))
                            nil))))
              reports))))))


(declare-function qg-elisp-child-temporary-file "qg-elisp-child" (prefix))

(when (bound-and-true-p edebug-all-defs)
  (require 'ert)
  (ert-deftest qg-shim-reader-coverage ()
    "Cover target classification in the instrumented reader."
    (let ((source (qg-elisp-child-temporary-file "qg-shim-"))
          (manifest (qg-elisp-child-temporary-file "qg-shim-manifest-")))
      (unwind-protect
          (progn
            (with-temp-file source
              (insert-file-contents (expand-file-name "fixtures/shims-reader.eld"
                                               (file-name-directory (locate-library "qg-elisp-shims")))))
            (with-temp-file manifest
              (insert (json-encode (vector source (concat source "/missing")))))
            (let* ((command-line-args-left (list manifest))
                   (report (json-parse-string (with-output-to-string (qg-elisp-shims--main))))
                   (rows (aref (aref report 0) 1)))
              (should (equal (mapcar (lambda (row) (aref row 3)) (append rows nil))
                             '("internal" "external" "external" "unresolved"
                               "internal" "external" "external" "internal"
                               "external" "internal" "internal" "external"
                               "external" "unresolved" "external" "external"
                               "external" "external" "internal" "internal")))
              (should (stringp (aref (aref report 1) 2)))))
        (delete-file source)
        (delete-file manifest)))))
(provide 'qg-elisp-shims)
;;; qg-elisp-shims.el ends here
