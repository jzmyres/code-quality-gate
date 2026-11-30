;;; qg-elisp-swallowed.el --- Read swallowed error forms  -*- lexical-binding: t; -*-
;;; Commentary:
;;; Code:

(require 'json)

(defun qg-swallowed-row (head construct form)
  "Describe CONSTRUCT at HEAD using the reader representation of FORM."
  (let ((print-symbols-bare t)
        (print-escape-newlines t))
    (vector (line-number-at-pos (symbol-with-pos-pos head))
            construct (prin1-to-string form))))

(defun qg-swallowed-handler-kind (head)
  "Return the broad condition caught by the handler HEAD."
  (let ((conditions (if (listp head) head (list head))))
    (cond ((memq 'error conditions) "error")
          ((memq t conditions) "t"))))

(defun qg-swallowed-handlers (form)
  "Find empty broad handlers in the `condition-case' FORM."
  (let (rows)
    (dolist (handler (nthcdr 3 form))
      (let* ((head (car-safe handler))
             (kind (qg-swallowed-handler-kind head)))
        (when (and kind (member (cdr handler) '(nil (nil))))
          (push (qg-swallowed-row (if (consp head) (car head) head)
                                  (concat "condition-case " kind) form)
                rows))))
    rows))

(defun qg-swallowed-unquotes (form depth)
  "Return the evaluated subforms of the template FORM at nesting DEPTH."
  (pcase (car-safe form)
    ('\` (qg-swallowed-unquotes (cadr form) (1+ depth)))
    ((or '\, '\,@)
     (if (= depth 1)
         (list (cadr form))
       (qg-swallowed-unquotes (cadr form) (1- depth))))
    (_ (cond ((consp form)
              (nconc (qg-swallowed-unquotes (car form) depth)
                     (qg-swallowed-unquotes (cdr form) depth)))
             ((vectorp form)
              (mapcan (lambda (item) (qg-swallowed-unquotes item depth)) (append form nil)))))))

(defun qg-swallowed-body (form)
  "Return the body and binding initializers evaluated by FORM."
  (append (mapcar (lambda (binding) (car-safe (cdr-safe binding))) (cadr form))
          (nthcdr 2 form)))

(defun qg-swallowed-case-body (form)
  "Return the protected expression and the handler bodies evaluated by FORM."
  (cons (nth 2 form) (apply #'append (mapcar #'cdr-safe (nthcdr 3 form)))))

(defun qg-swallowed-list-body (form)
  "Return the elements of FORM up to a dotted tail."
  (let (items)
    (while (consp form)
      (push (pop form) items))
    items))

(defconst qg-elisp-definition-forms
  '((defun function qg-generality-function nil cdddr)
    (defmacro function qg-generality-function nil cdddr)
    (defsubst function qg-generality-function nil cdddr)
    (cl-defun function qg-generality-function nil cdddr)
    (cl-defmacro function qg-generality-function nil cdddr)
    (cl-defsubst function qg-generality-function cdddr)
    (cl-defgeneric function qg-generality-generic ignore)
    (cl-defmethod function qg-generality-method qg-generality-method-body)
    (define-derived-mode function)
    (define-minor-mode function)
    (define-globalized-minor-mode function)
    (defclass function qg-generality-class ignore)
    (defvar variable qg-generality-variable qg-generality-initializer)
    (defvar-local variable qg-generality-variable qg-generality-initializer)
    (defconst variable qg-generality-variable qg-generality-initializer)
    (defcustom variable qg-generality-custom qg-generality-initializer))
  "Definition heads with their namespace, event reader and two body readers.
The body readers serve the generality and swallowed-error checks respectively.")

(defconst qg-swallowed-body-readers
  '((quote . ignore) (lambda . cddr)
    (let . qg-swallowed-body) (let* . qg-swallowed-body)
    (condition-case . qg-swallowed-case-body)
    (ignore-errors . cdr) (ignore-error . cdr))
  "Readers for evaluated parts of other forms with special syntax.")

(defun qg-swallowed-body-reader (head)
  "Return the reader for the evaluated parts of a form headed by HEAD."
  (or (nth 3 (alist-get head qg-elisp-definition-forms))
      (alist-get head qg-swallowed-body-readers)))

(defun qg-swallowed-children (form head)
  "Read the parts of FORM evaluated by HEAD."
  (let ((reader (qg-swallowed-body-reader head)))
    (cond ((eq head '\`) (qg-swallowed-unquotes (cadr form) 1))
          (reader (copy-sequence (funcall reader form)))
          (t (qg-swallowed-list-body form)))))

(defun qg-swallowed-findings (form head)
  "Find swallowed errors introduced by HEAD in FORM."
  (cond ((memq head '(ignore-errors ignore-error))
         (list (qg-swallowed-row head (symbol-name head) form)))
        ((eq head 'condition-case) (qg-swallowed-handlers form))))

(defun qg-swallowed-forms (form)
  "Find swallowed errors in the reader FORM."
  (let (rows (pending (list form)))
    (while pending
      (let* ((current (pop pending))
             (head (car-safe current)))
        (setq rows (nconc (qg-swallowed-findings current head) rows)
              pending (nconc (qg-swallowed-children current head) pending))))
    rows))

(defun qg-swallowed-read (path)
  "Read PATH without evaluating its forms and return reader findings."
  (let ((read-circle nil)
        (symbols-with-pos-enabled t)
        rows)
    (load-with-code-conversion
     (expand-file-name path) path nil t
     (lambda (buffer _filename)
       (with-current-buffer buffer
         (let ((load-read-function
                (lambda (stream)
                  (let ((load-read-function nil))
                    (setq rows (nconc (qg-swallowed-forms (read-positioning-symbols stream)) rows)))
                  nil)))
           (eval-buffer buffer)))))
    (vconcat (nreverse rows))))

(defun qg-swallowed-main ()
  "Write the findings or reader error for each path in the batch manifest."
  (let* ((manifest (pop command-line-args-left))
         (paths (with-temp-buffer
                  (insert-file-contents manifest)
                  (json-parse-buffer :array-type 'list))))
    (princ
     (json-encode
      (vconcat
       (mapcar (lambda (path)
                 (condition-case failure
                     (vector path (qg-swallowed-read path) nil)
                   (error (vector path nil (error-message-string failure)))))
               paths))))))

(when (bound-and-true-p edebug-all-defs)
  (require 'ert)
  (ert-deftest qg-swallowed-reader-coverage ()
    "Exercise the batch reader under the shipped suite's instrumentation."
    (let ((source (make-temp-file "qg-swallowed-"))
          (manifest (make-temp-file "qg-swallowed-manifest-")))
      (unwind-protect
          (progn
            (with-temp-file source
              (insert "(defun sample (ignore-error)\n"
                      "  (let ((word (ignore-error 'file-error (work))))\n"
                      "    (condition-case failure (work)\n"
                      "      ((error quit)) (t nil) (quit (message failure)))\n"
                      "    (lambda (ignore-errors) '(ignore-errors (work)))\n"
                      "    `[,(ignore-errors (work)) ,@(list 'word) `(,,word)]))\n"))
            (with-temp-file manifest
              (insert (json-encode (vector source (concat source "/missing")))))
            (let* ((command-line-args-left (list manifest))
                   (report (json-parse-string (with-output-to-string (qg-swallowed-main))))
                   (rows (aref (aref report 0) 1)))
              (should (equal (sort (mapcar (lambda (row) (aref row 1)) rows) #'string<)
                             '("condition-case error" "condition-case t"
                               "ignore-error" "ignore-errors")))
              (should (stringp (aref (aref report 1) 2)))))
        (delete-file source)
        (delete-file manifest)))))

(provide 'qg-elisp-swallowed)
;;; qg-elisp-swallowed.el ends here
