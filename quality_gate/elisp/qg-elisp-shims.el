;;; qg-elisp-shims.el --- Read alias and obsolescence forms  -*- lexical-binding: t; -*-
;;; Commentary:
;;; Code:

(require 'json)
(require 'qg-elisp-list)

(defconst qg-elisp-shims--aliases
  '((defalias . function) (define-obsolete-function-alias . function)
    (make-obsolete . function) (defvaralias . variable)
    (define-obsolete-variable-alias . variable) (make-obsolete-variable . variable))
  "Alias forms and their namespaces.")

(defun qg-elisp-shims--quoted-name (operand)
  "Return the literal symbol in OPERAND, if present."
  (when (memq (car-safe operand) '(quote function))
    (let ((name (cadr operand)))
      (and (symbolp name) (bare-symbol name)))))

(defun qg-elisp-shims--replacement (form head)
  "Return the replacement in FORM headed by HEAD, or nil for a non-alias."
  (let ((operand (nth 2 form)))
    (cond ((qg-elisp-shims--quoted-name operand))
          ((memq (car-safe operand) '(lambda closure function quote)) nil)
          ((and (memq head '(make-obsolete make-obsolete-variable))
                (or (null operand) (stringp operand)))
           nil)
          (t :computed))))

(defun qg-elisp-shims--name (symbol)
  "Return the displayed name of SYMBOL."
  (if (eq symbol :computed) "<computed symbol>" (symbol-name symbol)))

(defun qg-elisp-shims--alias-row (form head kind definitions)
  "Record alias FORM headed by HEAD in namespace KIND and track its DEFINITIONS."
  (let ((alias (qg-elisp-shims--quoted-name (cadr form)))
        (target (qg-elisp-shims--replacement form head)))
    (when (and alias (not (memq head '(make-obsolete make-obsolete-variable))))
      (puthash (cons kind alias) t definitions))
    (when target
      (list (line-number-at-pos (symbol-with-pos-pos head))
            (or alias :computed) target kind))))

(defun qg-elisp-shims--forms (form definitions)
  "Record DEFINITIONS in FORM and return its alias rows."
  (let (rows (pending (list form)))
    (while pending
      (let* ((current (pop pending))
             (head (car-safe current))
             (definition (car (alist-get head qg-elisp-list-definition-forms)))
             (kind (alist-get head qg-elisp-shims--aliases)))
        (cond
         (definition
          (when (symbolp (cadr current))
            (puthash (cons definition (bare-symbol (cadr current))) t definitions)))
         (kind
          (when-let* ((row (qg-elisp-shims--alias-row current head kind definitions)))
            (push row rows))))
        (setq pending (nconc (qg-elisp-list-children current head) pending))))
    (nreverse rows)))

(defun qg-elisp-shims--status (alias target kind definitions)
  "Resolve ALIAS and TARGET in namespace KIND using DEFINITIONS."
  (cond
   ((memq :computed (list alias target)) "unresolved")
   ((eq alias target) "external")
   ((gethash (cons kind target) definitions) "internal")
   ((funcall (if (eq kind 'function) #'fboundp #'boundp) target) "external")
   (t "unresolved")))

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
                            (setq rows (nconc (qg-elisp-shims--forms form local) rows)))
                          (maphash (lambda (key value) (puthash key value definitions)) local)
                          (nreverse rows)))))
                   (qg-elisp-list-manifest))))
    (princ (json-encode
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
                                         (vector line (qg-elisp-shims--name alias)
                                                 (qg-elisp-shims--name target)
                                                 (qg-elisp-shims--status alias target kind definitions))))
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
              (insert "(defun qg-example () nil)\n"
                      "(defalias 'new #'qg-example)\n"
                      "(defalias 'external 'message)\n"
                      "(defvaralias 'qg-shim-dir 'default-directory)\n"
                      "(defalias 'missing 'qg-no-such-function)\n"
                      "(defalias 'computed (choose-target))\n"
                      "(defalias (choose-alias) 'message)\n"
                      "(defalias 'fresh (lambda () nil))\n"
                      "(defalias 'wrapped 'fresh)\n"
                      "(defalias 'identity 'identity)\n"
                      "(make-obsolete 'old \"Use a different command\" \"1\")\n"))
            (with-temp-file manifest
              (insert (json-encode (vector source (concat source "/missing")))))
            (let* ((command-line-args-left (list manifest))
                   (report (json-parse-string (with-output-to-string (qg-elisp-shims--main))))
                   (rows (aref (aref report 0) 1)))
              (should (equal (mapcar (lambda (row) (aref row 3)) (append rows nil))
                             '("internal" "external" "external" "unresolved"
                               "unresolved" "unresolved" "internal" "external")))
              (should (stringp (aref (aref report 1) 2)))))
        (delete-file source)
        (delete-file manifest)))))

(provide 'qg-elisp-shims)
;;; qg-elisp-shims.el ends here
