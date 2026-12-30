;;; qg-elisp-swallowed.el --- Read swallowed error forms  -*- lexical-binding: t; -*-
;;; Commentary:
;;; Code:

(require 'json)
(require 'qg-elisp-list)
(require 'qg-elisp-walk)
(require 'seq)

(defun qg-elisp-swallowed--row (head construct form)
  "Describe CONSTRUCT at HEAD using the reader representation of FORM."
  (let ((print-escape-newlines t))
    (vector (line-number-at-pos (symbol-with-pos-pos head))
            construct (qg-elisp-walk-print form))))

(defun qg-elisp-swallowed--handler-kind (head)
  "Return the condition caught by the handler HEAD.
Return nil for a `:success' clause, which handles no error."
  (let ((conditions (if (listp head) head (list head))))
    (cond ((memq :success conditions) nil)
          ((memq 'error conditions) "error")
          ((memq t conditions) "t")
          (conditions (symbol-name (car conditions))))))

(defun qg-elisp-swallowed--references (form variable)
  "Return t for each evaluated reference to VARIABLE in FORM."
  (if (consp form)
      (mapcan (lambda (child) (qg-elisp-walk-later #'qg-elisp-swallowed--references child variable))
              (qg-elisp-list-children form (car form)))
    (when (eq variable form) (list t))))

(defun qg-elisp-swallowed--uses-condition (forms variable)
  "Return whether evaluated FORMS refer to the caught VARIABLE."
  (seq-some (lambda (form) (car (qg-elisp-walk-rows #'qg-elisp-swallowed--references form variable)))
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
    (nreverse rows)))

(defun qg-elisp-swallowed--findings (form head)
  "Find swallowed errors introduced by HEAD in FORM."
  (cond ((memq head '(ignore-errors ignore-error))
         (list (qg-elisp-swallowed--row head (symbol-name head) form)))
        ((eq (qg-elisp-list-body-reader head) #'qg-elisp-list-case-body)
         (qg-elisp-swallowed--handlers form))))

(defun qg-elisp-swallowed--warnings (form head)
  "Find compiler warnings and skipped tests that HEAD marks in FORM."
  (cond ((memq head '(with-suppressed-warnings with-no-warnings))
         (list (qg-elisp-swallowed--row head (symbol-name head) form)))
        ((memq head '(ert-skip ert-skip-unless))
         (list (qg-elisp-swallowed--row head (symbol-name head) form)))))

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

(defun qg-elisp-swallowed--children (findings form)
  "Return what FINDINGS reports for the evaluated parts of FORM."
  (mapcan (lambda (child) (qg-elisp-walk-later #'qg-elisp-swallowed--visit findings child))
          (qg-elisp-list-children form (car-safe form))))

(defun qg-elisp-swallowed--visit (findings form)
  "Return what FINDINGS reports for FORM and its evaluated parts."
  (nconc (qg-elisp-walk-later findings form (car-safe form))
         (qg-elisp-walk-later #'qg-elisp-swallowed--children findings form)))

(defun qg-elisp-swallowed--report (findings)
  "Write what FINDINGS reports for each path in the batch manifest."
  (qg-elisp-list-report
   (lambda (forms)
     (mapcan (lambda (form) (qg-elisp-walk-rows #'qg-elisp-swallowed--visit findings form)) forms))))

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
