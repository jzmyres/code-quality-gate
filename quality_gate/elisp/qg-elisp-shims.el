;;; qg-elisp-shims.el --- Read alias and obsolescence forms  -*- lexical-binding: t; -*-
;;; Commentary:
;;; Code:

(require 'json)
(declare-function qg-swallowed-children "qg-elisp-swallowed")

(defconst qg-shim-definitions
  '((defun . function) (defmacro . function) (defsubst . function)
    (cl-defun . function) (cl-defmacro . function) (cl-defsubst . function)
    (cl-defgeneric . function) (cl-defmethod . function)
    (define-derived-mode . function) (define-minor-mode . function)
    (define-globalized-minor-mode . function)
    (defvar . variable) (defvar-local . variable) (defconst . variable) (defcustom . variable))
  "Definition forms and their namespaces.")

(defconst qg-shim-aliases
  '((defalias . function) (define-obsolete-function-alias . function)
    (make-obsolete . function) (defvaralias . variable)
    (define-obsolete-variable-alias . variable) (make-obsolete-variable . variable))
  "Alias forms and their namespaces.")

(defun qg-shim-quoted-name (operand)
  "Return the literal symbol in OPERAND, if present."
  (when (memq (car-safe operand) '(quote function))
    (let ((name (cadr operand)))
      (and (symbolp name) (bare-symbol name)))))

(defun qg-shim-replacement (form head)
  "Return the replacement in FORM headed by HEAD, or nil for a non-alias."
  (let ((operand (nth 2 form)))
    (cond ((qg-shim-quoted-name operand))
          ((memq (car-safe operand) '(lambda closure function quote)) nil)
          ((and (memq head '(make-obsolete make-obsolete-variable))
                (or (null operand) (stringp operand)))
           nil)
          (t :computed))))

(defun qg-shim-name (symbol)
  "Return the displayed name of SYMBOL."
  (if (eq symbol :computed) "<computed symbol>" (symbol-name symbol)))

(defun qg-shim-alias-row (form head kind definitions)
  "Record alias FORM headed by HEAD in namespace KIND and track its DEFINITIONS."
  (let ((alias (qg-shim-quoted-name (cadr form)))
        (target (qg-shim-replacement form head)))
    (when (and alias (not (memq head '(make-obsolete make-obsolete-variable))))
      (puthash (cons kind alias) t definitions))
    (when target
      (list (line-number-at-pos (symbol-with-pos-pos head))
            (or alias :computed) target kind))))

(defun qg-shim-forms (form definitions)
  "Record DEFINITIONS in FORM and return its alias rows."
  (let (rows (pending (list form)))
    (while pending
      (let* ((current (pop pending))
             (head (car-safe current))
             (definition (alist-get head qg-shim-definitions))
             (kind (alist-get head qg-shim-aliases)))
        (cond
         (definition
          (when (symbolp (cadr current))
            (puthash (cons definition (bare-symbol (cadr current))) t definitions)))
         (kind
          (when-let* ((row (qg-shim-alias-row current head kind definitions)))
            (push row rows))))
        (setq pending (nconc (qg-swallowed-children current head) pending))))
    (nreverse rows)))

(defun qg-shim-read (path definitions)
  "Read PATH as data and collect its DEFINITIONS and aliases."
  (let ((read-circle nil)
        (symbols-with-pos-enabled t)
        (local (make-hash-table :test #'equal))
        rows)
    (load-with-code-conversion
     (expand-file-name path) path nil t
     (lambda (buffer filename)
       (with-current-buffer buffer
         (let ((load-read-function
                (lambda (stream)
                  (let ((load-read-function nil))
                    (setq rows (nconc (qg-shim-forms (read-positioning-symbols stream) local) rows)))
                  nil)))
           (eval-buffer buffer nil filename)))))
    (maphash (lambda (key value) (puthash key value definitions)) local)
    (nreverse rows)))

(defun qg-shim-status (alias target kind definitions)
  "Resolve ALIAS and TARGET in namespace KIND using DEFINITIONS."
  (cond
   ((memq :computed (list alias target)) "unresolved")
   ((eq alias target) "external")
   ((gethash (cons kind target) definitions) "internal")
   ((funcall (if (eq kind 'function) #'fboundp #'boundp) target) "external")
   (t "unresolved")))

(defun qg-shim-report (report definitions)
  "Resolve the aliases in REPORT using the collected DEFINITIONS."
  (pcase-let ((`(,path ,rows ,error) report))
    (vector path
            (vconcat
             (mapcar (lambda (row)
                       (pcase-let ((`(,line ,alias ,target ,kind) row))
                         (vector line (qg-shim-name alias) (qg-shim-name target)
                                 (qg-shim-status alias target kind definitions))))
                     rows))
            error)))

(defun qg-shim-main ()
  "Write one alias report for each path in the batch manifest."
  (require 'qg-elisp-swallowed)
  (let* ((manifest (pop command-line-args-left))
         (paths (with-temp-buffer
                  (insert-file-contents manifest)
                  (json-parse-buffer :array-type 'list)))
         (definitions (make-hash-table :test #'equal))
         (reports (mapcar (lambda (path)
                            (condition-case failure
                                (list path (qg-shim-read path definitions) nil)
                              (error (list path nil (error-message-string failure)))))
                          paths)))
    (princ (json-encode (vconcat (mapcar (lambda (report)
                                         (qg-shim-report report definitions))
                                       reports))))))

(when (bound-and-true-p edebug-all-defs)
  (require 'ert)
  (ert-deftest qg-shim-reader-coverage ()
    "Cover target classification in the instrumented reader."
    (let ((source (make-temp-file "qg-shim-"))
          (manifest (make-temp-file "qg-shim-manifest-")))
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
                   (report (json-parse-string (with-output-to-string (qg-shim-main))))
                   (rows (aref (aref report 0) 1)))
              (should (equal (mapcar (lambda (row) (aref row 3)) (append rows nil))
                             '("internal" "external" "external" "unresolved"
                               "unresolved" "unresolved" "internal" "external")))
              (should (stringp (aref (aref report 1) 2)))))
        (delete-file source)
        (delete-file manifest)))))

(provide 'qg-elisp-shims)
;;; qg-elisp-shims.el ends here
