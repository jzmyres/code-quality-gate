;;; qg-elisp-complexity.el --- Read Emacs Lisp complexity  -*- lexical-binding: t; -*-

;;; Commentary:

;;; Code:

(require 'cl-lib)
(require 'json)
(require 'qg-elisp-list)

(defvar qg-elisp-complexity--rules nil
  "Effective decision families, loop clauses and catch-all symbols.")

(defun qg-elisp-complexity--clauses (clauses)
  "Count CLAUSES except a final catch-all."
  (- (length clauses)
     (if (and clauses
              (memq (car-safe (car (last clauses)))
                    (alist-get 'catch_all qg-elisp-complexity--rules)))
         1 0)))

(defun qg-elisp-complexity--in (forms)
  "Count decisions in each element of FORMS, which may be dotted."
  (let ((total 0))
    (while (consp forms)
      (setq total (+ total (qg-elisp-complexity--decisions (pop forms)))))
    total))

(defun qg-elisp-complexity--branch (args)
  "Count a branch and the decisions in its ARGS."
  (1+ (qg-elisp-complexity--in args)))

(defun qg-elisp-complexity--operands (args)
  "Count operands after the first and the decisions in ARGS."
  (+ (max 0 (1- (length args))) (qg-elisp-complexity--in args)))

(defun qg-elisp-complexity--cond (args)
  "Count `cond' clauses and their ARGS."
  (+ (qg-elisp-complexity--clauses args) (qg-elisp-complexity--in args)))

(defun qg-elisp-complexity--bindings (args)
  "Count bindings and the decisions in ARGS."
  (+ (length (car args)) (qg-elisp-complexity--in args)))

(defun qg-elisp-complexity--handlers (args)
  "Count handlers and the decisions in ARGS."
  (+ (length (cddr args)) (qg-elisp-complexity--in (cdr args))))

(defun qg-elisp-complexity--case (args)
  "Count case clauses and decisions in ARGS, excluding patterns."
  (+ (qg-elisp-complexity--clauses (cdr args))
     (qg-elisp-complexity--decisions (car args))
     (cl-loop for clause in (cdr args)
              sum (qg-elisp-complexity--in (cdr-safe clause)))))

(defun qg-elisp-complexity--loop (args)
  "Count a loop, conditional clause keywords and decisions in ARGS."
  (+ 1
     (cl-count-if (lambda (arg)
                    (memq arg (alist-get 'loop_clauses qg-elisp-complexity--rules)))
                  args)
     (qg-elisp-complexity--in args)))

(defconst qg-elisp-complexity--counters
  `((branch . ,#'qg-elisp-complexity--branch)
    (operands . ,#'qg-elisp-complexity--operands)
    (cond . ,#'qg-elisp-complexity--cond)
    (bindings . ,#'qg-elisp-complexity--bindings)
    (handlers . ,#'qg-elisp-complexity--handlers)
    (case . ,#'qg-elisp-complexity--case)
    (loop . ,#'qg-elisp-complexity--loop))
  "Map decision families to their complexity counters.")

(defun qg-elisp-complexity--rule (head)
  "Return the counter for HEAD from the effective decision families."
  (cl-loop for (family . forms) in qg-elisp-complexity--rules
           for counter = (alist-get family qg-elisp-complexity--counters)
           when (and (fboundp counter) (memq head forms))
           return counter))

(defun qg-elisp-complexity-rule (head)
  "Return the counter for HEAD from the effective decision families."
  (qg-elisp-complexity--rule head))

(defun qg-elisp-complexity-set-rules (rules)
  "Use RULES as the effective decision families and loop clauses."
  (setq qg-elisp-complexity--rules rules))

(defun qg-elisp-complexity--decisions (form)
  "Count decisions in FORM, skipping quoted data."
  (let ((head (car-safe form)))
    (cond
     ((or (not (consp form)) (eq head 'quote)) 0)
     ((qg-elisp-complexity--rule head)
      (funcall (qg-elisp-complexity--rule head) (cdr form)))
     (t (qg-elisp-complexity--in form)))))

(defun qg-elisp-complexity--definition (file form end)
  "Describe FORM in FILE with its source span and complexity, ending at END."
  (backward-sexp)
  (let ((start (point))
        (line (line-number-at-pos)))
    (goto-char end)
    `((file . ,file)
      (name . ,(symbol-name (nth 1 form)))
      (line . ,line)
      (end_line . ,(line-number-at-pos (1- end)))
      (start . ,start)
      (end . ,end)
      (cc . ,(1+ (qg-elisp-complexity--decisions (nthcdr 3 form)))))))

(defun qg-elisp-complexity-definition (file form end)
  "Describe FORM in FILE with its source span and complexity, ending at END."
  (qg-elisp-complexity--definition file form end))

(defconst qg-elisp-complexity-indirect-call-forms '(funcall apply)
  "Forms that call the function supplied as their first operand.")

(defconst qg-elisp-complexity--binding-forms
  '((cl-labels) (labels) (flet) (cl-flet . expression) (cl-flet* . expression))
  "Forms whose bindings define local functions.
A form marked `expression' also accepts (FUNC EXP), binding FUNC to
the value of EXP.")

(defun qg-elisp-complexity--local (form name body)
  "Return FORM's source span, NAME and BODY."
  (save-excursion
    (goto-char (symbol-with-pos-pos (car form)))
    (backward-up-list)
    (list name (point) (scan-sexps (point) 1) body)))

(defun qg-elisp-complexity--binding (head binding)
  "Find the local functions in BINDING of the form headed by HEAD.
A (FUNC EXP) binding defines no function itself: EXP runs in the
enclosing body, so only the definitions inside EXP are returned."
  (cond ((and (cdr (assq head qg-elisp-complexity--binding-forms))
              (null (cddr binding)))
         (qg-elisp-complexity--direct (cadr binding)))
        ((listp (cadr binding))
         (list (qg-elisp-complexity--local
                binding (symbol-name (car binding)) (cddr binding))))))

(defun qg-elisp-complexity--direct (form)
  "Find definitions immediately owned by the function containing FORM."
  (when (consp form)
    (let* ((head (car form))
           (reader (qg-elisp-list-body-reader head)))
      (cond
       ((memq reader '(cddr cdddr))
        (list (qg-elisp-complexity--local
               form (when (eq reader 'cdddr) (symbol-name (cadr form)))
               (funcall reader form))))
       ((assq head qg-elisp-complexity--binding-forms)
        (nconc (mapcan (lambda (binding) (qg-elisp-complexity--binding head binding))
                       (cadr form))
               (mapcan #'qg-elisp-complexity--direct (cddr form))))
       (t (mapcan #'qg-elisp-complexity--direct
                  (qg-elisp-list-children form head)))))))

(defun qg-elisp-complexity--entries (file definition identity)
  "Describe DEFINITION and its children in FILE, using IDENTITY."
  (pcase-let ((`(,name ,start ,end ,body) definition))
    (let ((occurrences (make-hash-table :test 'equal)))
      (cons
       `((file . ,file)
         (name . ,name)
         (identity . ,(vconcat identity))
         (line . ,(line-number-at-pos start))
         (end_line . ,(line-number-at-pos (1- end)))
         (start . ,start)
         (end . ,end)
         (has_body . ,(if (if (stringp (car body)) (cdr body) body) t :json-false))
         (cc . ,(1+ (qg-elisp-complexity--in body))))
       (cl-loop with children = (mapcan #'qg-elisp-complexity--direct body)
                for child in (sort children :key #'cadr)
                for child-name = (car child)
                for occurrence = (1+ (gethash child-name occurrences 0))
                do (puthash child-name occurrence occurrences)
                append (qg-elisp-complexity--entries
                        file child (append identity (list (vector child-name occurrence)))))))))

(defun qg-elisp-complexity--run (root files result-file)
  "Read FILES under ROOT and write complexity JSON to RESULT-FILE.
Count decisions in top-level definitions using the default or policy
rules that the caller supplies in `qg-elisp-complexity--rules'.
Read the source without evaluating or instrumenting it."
  (let ((default-directory root)
        (create-lockfiles nil))
    (condition-case failure
        (let ((definitions
               (cl-mapcan
                (lambda (file)
                  (let ((input (qg-elisp-list-read-file (expand-file-name file root))))
                    (if (stringp (car input))
                        (qg-elisp-list-at-source
                         (car input)
                         (lambda ()
                           (delay-mode-hooks (emacs-lisp-mode))
                           (goto-char (point-min))
                           (let ((forms (cadr input))
                                 definitions)
                             (dolist (form forms)
                               (when (eq (qg-elisp-list-body-reader (car-safe form)) 'cdddr)
                                 (let ((head (car-safe form)))
                                   (save-excursion
                                     (goto-char (symbol-with-pos-pos head))
                                     (backward-up-list)
                                     (let ((end (scan-sexps (point) 1)))
                                       (goto-char end)
                                       (let* ((record (qg-elisp-complexity--definition file form end))
                                              (name (alist-get 'name record))
                                              (definition (list name (alist-get 'start record) end (cdddr form))))
                                         (push (qg-elisp-complexity--entries file definition (list name))
                                               definitions)))))))
                             (apply #'append (nreverse definitions)))))
                      (error "Cannot read %s: %s" file (qg-elisp-list-error file input)))))
                files)))
          (with-temp-file result-file
            (insert (json-encode `((definitions . ,(vconcat definitions)))))))
      (error
       (with-temp-file result-file
         (insert (json-encode `((error . ,(error-message-string failure))))))
       (kill-emacs 1)))))

(provide 'qg-elisp-complexity)
;;; qg-elisp-complexity.el ends here
