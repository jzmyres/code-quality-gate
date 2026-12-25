;;; qg-elisp-swallowed.el --- Read swallowed error forms  -*- lexical-binding: t; -*-
;;; Commentary:
;;; Code:

(require 'json)
(require 'qg-elisp-list)
(require 'qg-elisp-walk)
(require 'seq)

(defun qg-elisp-swallowed--row (head construct form)
  "Describe CONSTRUCT at HEAD using the reader representation of FORM."
  (let ((print-symbols-bare t)
        (print-circle t)
        (print-escape-newlines t)
        (position (if (symbol-with-pos-p head)
                      (symbol-with-pos-pos head)
                    (point-min))))
    (vector (line-number-at-pos position)
            construct (prin1-to-string form))))

(defun qg-elisp-swallowed--handler-kind (head)
  "Return the condition caught by the handler HEAD.
Return nil for a `:success' clause, which handles no error."
  (let ((conditions (if (or (consp head) (null head)) head (list head))))
    (cond ((memq :success conditions) nil)
          ((memq 'error conditions) "error")
          ((memq t conditions) "t")
          ((and (consp conditions) (symbolp (car conditions)))
           (symbol-name (car conditions))))))

(defun qg-elisp-swallowed--uses-condition (forms variable)
  "Return whether evaluated FORMS refer to the caught VARIABLE."
  (let (found)
    (qg-elisp-walk
     (qg-elisp-walk-elements forms)
     (lambda (form)
       (when (eq variable form) (setq found t))
       (when (consp form)
         (qg-elisp-list-children form (car-safe form)))))
    found))

(defun qg-elisp-swallowed--discarded-p (kind body variable)
  "Return whether a handler of KIND discards VARIABLE in BODY."
  (or (member body '(nil (nil)))
      (when (member kind '("error" "t"))
        (not (and variable (qg-elisp-swallowed--uses-condition body variable))))))

(defun qg-elisp-swallowed--handlers (form)
  "Find handlers that discard the condition in the `condition-case' FORM."
  (let (rows)
    (qg-elisp-walk
     (qg-elisp-walk-elements (cdr-safe (cdr-safe (cdr-safe form))))
     (lambda (handler)
       (let* ((head (car-safe handler))
              (kind (qg-elisp-swallowed--handler-kind head)))
         (when (and kind (qg-elisp-swallowed--discarded-p
                          kind (cdr-safe handler) (car-safe (cdr-safe form))))
           (push (qg-elisp-swallowed--row (if (consp head) (car head) head)
                                          (concat "condition-case " kind) form)
                 rows)))
       nil))
    rows))

(defun qg-elisp-swallowed--findings (form head)
  "Find swallowed errors introduced by HEAD in FORM."
  (cond ((memq head '(ignore-errors ignore-error))
         (list (qg-elisp-swallowed--row head (symbol-name head) form)))
        ((eq (qg-elisp-list-body-reader head) #'qg-elisp-list-case-body)
         (qg-elisp-swallowed--handlers form))))

(defun qg-elisp-swallowed--warnings (form head)
  "Find compiler warnings that HEAD suppresses in FORM."
  (when (memq head '(with-suppressed-warnings with-no-warnings))
    (list (qg-elisp-swallowed--row head (symbol-name head) form))))

(defun qg-elisp-swallowed--evaluations (form head)
  "Find the evaluation of data as code in FORM, headed by HEAD."
  (let ((evaluator
         (if (memq head '(eval))
             head
           (let ((operand (car-safe (cdr-safe form))))
             (cond ((eq head 'function) operand)
                   ((qg-elisp-list-quoted-p (car-safe operand))
                    (car-safe (cdr-safe operand)))
                   (t head))))))
    (when (memq evaluator '(eval))
      (list (qg-elisp-swallowed--row evaluator "eval" form)))))

(defun qg-elisp-swallowed--report (findings)
  "Write what FINDINGS reports for each path in the batch manifest."
  (qg-elisp-list-report
   (lambda (forms)
     (vconcat
      (mapcan
       (lambda (form)
         (let (rows (pending (list form)))
           (while pending
             (let* ((current (pop pending))
                    (head (car-safe current)))
               (setq rows (nconc (funcall findings current head) rows)
                     pending (nconc (qg-elisp-list-children current head) pending))))
           (nreverse rows)))
       forms)))))

(defun qg-elisp-swallowed--main ()
  "Write swallowed error findings for each path in the batch manifest."
  (qg-elisp-swallowed--report #'qg-elisp-swallowed--findings))

(defun qg-elisp-swallowed--warnings-main ()
  "Write suppressed compiler warnings for each path in the batch manifest."
  (qg-elisp-swallowed--report #'qg-elisp-swallowed--warnings))

(defun qg-elisp-swallowed--evaluations-main ()
  "Write the forms that evaluate data for each path in the batch manifest."
  (qg-elisp-swallowed--report #'qg-elisp-swallowed--evaluations))


(declare-function qg-elisp-child-temporary-file "qg-elisp-child" (prefix))

(when (bound-and-true-p edebug-all-defs)
  (require 'ert)
  (ert-deftest qg-swallowed-reader-coverage ()
    "Exercise the batch reader under the shipped suite's instrumentation."
    (should (equal (qg-elisp-list-binding-body '(let ((value (read-value))) (use value)))
                   '((read-value) (use value))))
    (should (equal (qg-elisp-list-binding-body '(let* (value) (work) value))
                   '(nil (work) value)))
    (should (equal (qg-elisp-list-case-body
                    '(condition-case failure (work) (error (recover failure))))
                   '((work) (recover failure))))
    (should (equal (qg-elisp-list-case-body
                    '(condition-case nil (work) (error) (quit (clean-up) (stop))))
                   '((work) (clean-up) (stop))))
    (let ((source (qg-elisp-child-temporary-file "qg-swallowed-"))
          (manifest (qg-elisp-child-temporary-file "qg-swallowed-manifest-")))
      (unwind-protect
          (progn
            (with-temp-file source
              (insert-file-contents (expand-file-name "fixtures/swallowed-reader.eld"
                                               (file-name-directory (locate-library "qg-elisp-swallowed")))))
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
                             '((9 "with-suppressed-warnings") (9 "with-no-warnings")))))
            (with-temp-file source
              (insert-file-contents (expand-file-name "fixtures/swallowed-eval.eld"
                                               (file-name-directory (locate-library "qg-elisp-swallowed")))))
            (with-temp-file manifest (insert (json-encode (vector source))))
            (let* ((command-line-args-left (list manifest))
                   (report (json-parse-string
                            (with-output-to-string (qg-elisp-swallowed--evaluations-main)))))
              (should (equal (mapcar (lambda (row) (aref row 0)) (aref (aref report 0) 1))
                             '(1 2 3)))))
        (delete-file source)
        (delete-file manifest)))))
(provide 'qg-elisp-swallowed)
;;; qg-elisp-swallowed.el ends here
