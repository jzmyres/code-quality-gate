;;; qg-elisp-swallowed.el --- Read swallowed error forms  -*- lexical-binding: t; -*-
;;; Commentary:
;;; Code:

(require 'json)
(require 'qg-elisp-list)
(require 'seq)

(defun qg-elisp-swallowed--row (head construct form)
  "Describe CONSTRUCT at HEAD using the reader representation of FORM."
  (let ((print-symbols-bare t)
        (print-escape-newlines t))
    (vector (line-number-at-pos (symbol-with-pos-pos head))
            construct (prin1-to-string form))))

(defun qg-elisp-swallowed--handler-kind (head)
  "Return the condition caught by the handler HEAD.
Return nil for a `:success' clause, which handles no error."
  (let ((conditions (if (listp head) head (list head))))
    (cond ((memq :success conditions) nil)
          ((memq 'error conditions) "error")
          ((memq t conditions) "t")
          (conditions (symbol-name (car conditions))))))

(defun qg-elisp-swallowed--uses-condition (forms variable)
  "Return whether evaluated FORMS refer to the caught VARIABLE."
  (seq-some (lambda (form)
              (or (eq variable form)
                  (when (consp form)
                    (qg-elisp-swallowed--uses-condition
                     (qg-elisp-swallowed-children form (car-safe form)) variable))))
            forms))

(defun qg-elisp-swallowed--discarded-p (kind body variable)
  "Return whether a handler of KIND discards VARIABLE in BODY."
  (or (member body '(nil (nil)))
      (when (member kind '("error" "t"))
        (not (and variable (qg-elisp-swallowed--uses-condition body variable))))))

(defun qg-elisp-swallowed--handlers (form)
  "Find handlers that discard the condition in the `condition-case' FORM."
  (let (rows)
    (dolist (handler (nthcdr 3 form))
      (let* ((head (car-safe handler))
             (kind (qg-elisp-swallowed--handler-kind head)))
        (when (and kind (qg-elisp-swallowed--discarded-p kind (cdr handler) (nth 1 form)))
          (push (qg-elisp-swallowed--row (if (consp head) (car head) head)
                                  (concat "condition-case " kind) form)
                rows))))
    rows))

(defun qg-elisp-swallowed--unquotes (form depth)
  "Return the evaluated subforms of the template FORM at nesting DEPTH."
  (pcase (car-safe form)
    ('\` (qg-elisp-swallowed--unquotes (cadr form) (1+ depth)))
    ((or '\, '\,@)
     (if (= depth 1)
         (list (cadr form))
       (qg-elisp-swallowed--unquotes (cadr form) (1- depth))))
    (_ (cond ((consp form)
              (nconc (qg-elisp-swallowed--unquotes (car form) depth)
                     (qg-elisp-swallowed--unquotes (cdr form) depth)))
             ((vectorp form)
              (mapcan (lambda (item) (qg-elisp-swallowed--unquotes item depth)) (append form nil)))))))

(defun qg-elisp-swallowed-binding-body (form)
  "Return the body and binding initializers evaluated by FORM."
  (append (mapcar (lambda (binding) (car-safe (cdr-safe binding))) (cadr form))
          (nthcdr 2 form)))

(defun qg-elisp-swallowed-case-body (form)
  "Return the protected expression and the handler bodies evaluated by FORM."
  (cons (nth 2 form) (apply #'append (mapcar #'cdr-safe (nthcdr 3 form)))))

(defun qg-elisp-swallowed-list-body (form)
  "Return the elements of FORM up to a dotted tail."
  (let (items)
    (while (consp form)
      (push (pop form) items))
    items))

(defconst qg-elisp-swallowed-definition-forms
  '((defun function qg-elisp-generality-function nil cdddr)
    (defmacro function qg-elisp-generality-function nil cdddr)
    (defsubst function qg-elisp-generality-function nil cdddr)
    (cl-defun function qg-elisp-generality-function nil cdddr)
    (cl-defmacro function qg-elisp-generality-function nil cdddr)
    (cl-defsubst function qg-elisp-generality-function cdddr)
    (cl-defgeneric function qg-elisp-generality-generic ignore)
    (cl-defmethod function qg-elisp-generality-method qg-elisp-generality-method-body)
    (define-derived-mode function)
    (define-minor-mode function)
    (define-globalized-minor-mode function)
    (defclass function qg-elisp-generality-class ignore)
    (defvar variable qg-elisp-generality-variable qg-elisp-generality-initializer)
    (defvar-local variable qg-elisp-generality-variable qg-elisp-generality-initializer)
    (defconst variable qg-elisp-generality-variable qg-elisp-generality-initializer)
    (defcustom variable qg-elisp-generality-custom qg-elisp-generality-initializer))
  "Definition heads with their namespace, event reader and two body readers.
The body readers serve the generality and swallowed-error checks respectively.")

(defconst qg-elisp-swallowed--body-readers
  '((lambda cddr)
    (let qg-elisp-swallowed-binding-body parallel)
    (let* qg-elisp-swallowed-binding-body sequential)
    (with-environment-variables qg-elisp-swallowed-binding-body sequential)
    (pcase-let qg-elisp-swallowed-binding-body parallel)
    (pcase-let* qg-elisp-swallowed-binding-body sequential)
    (cl-letf qg-elisp-swallowed-binding-body parallel)
    (cl-letf* qg-elisp-swallowed-binding-body sequential)
    (dlet qg-elisp-swallowed-binding-body parallel)
    (condition-case qg-elisp-swallowed-case-body)
    (condition-case-unless-debug qg-elisp-swallowed-case-body)
    (ignore-errors cdr) (ignore-error cdr))
  "Readers and optional evaluation kinds for forms with special syntax.")

(defun qg-elisp-swallowed-binding-order (head)
  "Return the initializer evaluation order of the binding form headed by HEAD."
  (nth 2 (assq head qg-elisp-swallowed--body-readers)))

(defun qg-elisp-swallowed-body-reader (head)
  "Return the reader for the evaluated parts of a form headed by HEAD."
  (or (when (qg-elisp-list-quoted-p head) #'ignore)
      (nth 3 (alist-get head qg-elisp-swallowed-definition-forms))
      (cadr (assq head qg-elisp-swallowed--body-readers))))

(defun qg-elisp-swallowed-children (form head)
  "Read the parts of FORM evaluated by HEAD."
  (let ((reader (qg-elisp-swallowed-body-reader head)))
    (cond ((eq head '\`) (qg-elisp-swallowed--unquotes (cadr form) 1))
          (reader (copy-sequence (funcall reader form)))
          (t (qg-elisp-swallowed-list-body form)))))

(defun qg-elisp-swallowed--findings (form head)
  "Find swallowed errors introduced by HEAD in FORM."
  (cond ((memq head '(ignore-errors ignore-error))
         (list (qg-elisp-swallowed--row head (symbol-name head) form)))
        ((eq (qg-elisp-swallowed-body-reader head) #'qg-elisp-swallowed-case-body)
         (qg-elisp-swallowed--handlers form))))

(defun qg-elisp-swallowed--warnings (form head)
  "Find compiler warnings that HEAD suppresses in FORM."
  (when (memq head '(with-suppressed-warnings with-no-warnings))
    (list (qg-elisp-swallowed--row head (symbol-name head) form))))

(defun qg-elisp-swallowed--forms (form findings)
  "Collect what FINDINGS reports for each evaluated form in the reader FORM."
  (let (rows (pending (list form)))
    (while pending
      (let* ((current (pop pending))
             (head (car-safe current)))
        (setq rows (nconc (funcall findings current head) rows)
              pending (nconc (qg-elisp-swallowed-children current head) pending))))
    rows))

(defun qg-elisp-swallowed-read-forms (path reader)
  "Read PATH without evaluating its forms.
Call READER on the forms in the source buffer."
  (let ((read-circle nil)
        (symbols-with-pos-enabled t)
        forms result)
    (load-with-code-conversion
     (expand-file-name path) path nil t
     (lambda (buffer _filename)
       (with-current-buffer buffer
         (let ((load-read-function
                (lambda (stream)
                  (let ((load-read-function nil))
                    (push (read-positioning-symbols stream) forms))
                  nil)))
           (eval-buffer buffer))
         (setq result (funcall reader (nreverse forms))))))
    result))

(defun qg-elisp-swallowed-read-manifest (reader)
  "Read the batch manifest and report results for each path.
Each row holds the result of READER or a reader error."
  (let* ((manifest (pop command-line-args-left))
         (paths (with-temp-buffer
                  (insert-file-contents manifest)
                  (json-parse-buffer :array-type 'list))))
    (princ
     (json-encode
      (vconcat
       (mapcar (lambda (path)
                 (condition-case failure
                     (vector path (qg-elisp-swallowed-read-forms path reader) nil)
                   (error (vector path nil (error-message-string failure)))))
               paths))))))

(defun qg-elisp-swallowed--report (findings)
  "Write what FINDINGS reports for each path in the batch manifest."
  (qg-elisp-swallowed-read-manifest
   (lambda (forms)
     (vconcat (mapcan (lambda (form) (nreverse (qg-elisp-swallowed--forms form findings)))
                      forms)))))

(defun qg-elisp-swallowed--main ()
  "Write swallowed error findings for each path in the batch manifest."
  (qg-elisp-swallowed--report #'qg-elisp-swallowed--findings))

(defun qg-elisp-swallowed--warnings-main ()
  "Write suppressed compiler warnings for each path in the batch manifest."
  (qg-elisp-swallowed--report #'qg-elisp-swallowed--warnings))

(declare-function qg-elisp-child-temporary-file "qg-elisp-child" (prefix))

(when (bound-and-true-p edebug-all-defs)
  (require 'ert)
  (ert-deftest qg-swallowed-reader-coverage ()
    "Exercise the batch reader under the shipped suite's instrumentation."
    (should (equal (qg-elisp-swallowed-binding-body '(let ((value (read-value))) (use value)))
                   '((read-value) (use value))))
    (should (equal (qg-elisp-swallowed-binding-body '(let* (value) (work) value))
                   '(nil (work) value)))
    (should (equal (qg-elisp-swallowed-case-body
                    '(condition-case failure (work) (error (recover failure))))
                   '((work) (recover failure))))
    (should (equal (qg-elisp-swallowed-case-body
                    '(condition-case nil (work) (error) (quit (clean-up) (stop))))
                   '((work) (clean-up) (stop))))
    (let ((source (qg-elisp-child-temporary-file "qg-swallowed-"))
          (manifest (qg-elisp-child-temporary-file "qg-swallowed-manifest-")))
      (unwind-protect
          (progn
            (with-temp-file source
              (insert "(defun sample (ignore-error)\n"
                      "  (let ((word (ignore-error 'file-error (work))))\n"
                      "    (condition-case failure (work)\n"
                      "      ((error quit)) (t nil) (quit (message failure)))\n"
                      "    (condition-case failed (work) (file-error) (:success nil))\n"
                      "    (condition-case-unless-debug failure (work) (error (message \"fixed\")))\n"
                      "    (lambda (ignore-errors) '(ignore-errors (work)))\n"
                      "    `[,(ignore-errors (work)) ,@(list 'word) `(,,word)]))\n"
                      "(with-suppressed-warnings ((obsolete old)) (with-no-warnings (old)))\n"
                      "'(with-no-warnings (old))\n"))
            (with-temp-file manifest
              (insert (json-encode (vector source (concat source "/missing")))))
            (let* ((command-line-args-left (list manifest))
                   (report (json-parse-string (with-output-to-string (qg-elisp-swallowed--main))))
                   (rows (aref (aref report 0) 1)))
              (should (equal (sort (mapcar (lambda (row) (aref row 1)) rows) #'string<)
                             '("condition-case error" "condition-case error" "condition-case file-error"
                               "condition-case t" "ignore-error" "ignore-errors")))
              (should (stringp (aref (aref report 1) 2))))
            (let* ((command-line-args-left (list manifest))
                   (report (json-parse-string
                            (with-output-to-string (qg-elisp-swallowed--warnings-main)))))
              (should (equal (mapcar (lambda (row) (list (aref row 0) (aref row 1)))
                                     (aref (aref report 0) 1))
                             '((9 "with-suppressed-warnings") (9 "with-no-warnings"))))))
        (delete-file source)
        (delete-file manifest)))))

(provide 'qg-elisp-swallowed)
;;; qg-elisp-swallowed.el ends here
