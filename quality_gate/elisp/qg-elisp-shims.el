;;; qg-elisp-shims.el --- Read alias and obsolescence forms  -*- lexical-binding: t; -*-
;;; Commentary:
;;; Code:

(require 'json)
(require 'qg-elisp-list)
(require 'qg-elisp-walk)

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

(defun qg-elisp-shims--definition-outcome (form)
  "Return the definition outcome for a function FORM."
  (let ((head (car-safe form)))
    (when (or (memq head '(lambda closure function))
              (and (eq head 'quote)
                   (memq (car-safe (cadr form)) '(lambda closure))))
      '(:definition))))

(defun qg-elisp-shims--union (groups)
  "Return distinct outcomes from GROUPS."
  (delete-dups (copy-sequence (apply #'append groups))))

(defun qg-elisp-shims--choice-outcomes (form)
  "Return the outcomes FORM can choose among its operands."
  (let ((head (car-safe form)))
    (cond
     ((eq head 'if)
      (qg-elisp-shims--union
       (mapcar #'qg-elisp-shims--outcomes (cddr form))))
     ((eq head 'cond)
      (qg-elisp-shims--union
       (mapcar (lambda (clause)
                 (qg-elisp-shims--outcomes (car (last clause))))
               (cdr form))))
     ((memq head '(or and))
      (qg-elisp-shims--union
       (mapcar #'qg-elisp-shims--outcomes (cdr form))))
     (t nil))))

(defun qg-elisp-shims--outcomes (form)
  "Return the names or value kinds that FORM can yield."
  (or (when-let* ((name (qg-elisp-shims--quoted-name form)))
        (list name))
      (qg-elisp-shims--definition-outcome form)
      (qg-elisp-shims--choice-outcomes form)
      '(:value)))

(defun qg-elisp-shims--symbol-outcomes (outcomes)
  "Return the symbols among OUTCOMES."
  (let (symbols)
    (dolist (outcome outcomes)
      (unless (keywordp outcome)
        (push outcome symbols)))
    (nreverse symbols)))

(defun qg-elisp-shims--alias-rows (form head kind definitions)
  "Return alias rows for FORM headed by HEAD in namespace KIND using DEFINITIONS."
  (let* ((line (line-number-at-pos (symbol-with-pos-pos head)))
         (aliases (qg-elisp-shims--symbol-outcomes
                   (qg-elisp-shims--outcomes (cadr form))))
         (outcomes (qg-elisp-shims--outcomes (nth 2 form)))
         (targets (qg-elisp-shims--symbol-outcomes outcomes))
         (obsolete (memq head '(make-obsolete make-obsolete-variable))))
    (unless (or obsolete (null aliases))
      (dolist (alias aliases)
        (puthash (cons kind alias)
                 (cond ((memq :definition outcomes) t)
                       ((null targets) :value)
                       (t targets))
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
        (puthash (cons definition (bare-symbol (cadr form))) t definitions))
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

(defun qg-elisp-shims--entry-status (entry)
  "Return the resolved status of a stored definition ENTRY, if any."
  (cond ((eq entry t) :internal)
        ((eq entry :value) :external)))

(defun qg-elisp-shims--resolve-alternatives (kind targets definitions seen)
  "Return the combined status of TARGETS in namespace KIND."
  (let ((results (mapcar (lambda (target)
                           (qg-elisp-shims--resolve kind target definitions seen))
                         targets)))
    (cond ((memq :internal results) :internal)
          ((memq :unresolved results) :unresolved)
          (t :external))))

(defun qg-elisp-shims--resolve (kind name definitions seen)
  "Resolve NAME in namespace KIND through DEFINITIONS, tracking SEEN."
  (let ((entry (gethash (cons kind name) definitions)))
    (cond
     ((memq name seen) :external)
     ((consp entry)
      (qg-elisp-shims--resolve-alternatives kind entry definitions (cons name seen)))
     ((qg-elisp-shims--entry-status entry))
     ((funcall (if (eq kind 'function) #'fboundp #'boundp) name) :external)
     (t :unresolved))))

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
                                                 (if (eq alias target)
                                                     "external"
                                                   (pcase (qg-elisp-shims--resolve
                                                           kind target definitions (list alias))
                                                     (:internal "internal")
                                                     (:external "external")
                                                     (_ "unresolved"))))))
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
                               "external" "external")))
              (should (stringp (aref (aref report 1) 2)))))
        (delete-file source)
        (delete-file manifest)))))
(provide 'qg-elisp-shims)
;;; qg-elisp-shims.el ends here
