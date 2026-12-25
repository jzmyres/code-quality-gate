;;; qg-elisp-complexity.el --- Read Emacs Lisp complexity  -*- lexical-binding: t; -*-

;;; Commentary:

;;; Code:

(require 'cl-lib)
(require 'json)
(require 'qg-elisp-list)
(require 'qg-elisp-mask)
(require 'qg-elisp-walk)

(defvar qg-elisp-complexity--rules nil
  "Effective decision families, loop clauses and catch-all symbols.")

(defconst qg-elisp-complexity--result-tag (make-symbol "result")
  "Uninterned tag for a local definition result task.")

(defun qg-elisp-complexity--elements (value)
  "Return the cons-list prefix of VALUE as a proper list."
  (qg-elisp-walk-elements value))

(defun qg-elisp-complexity--count (value)
  "Return the length of the proper prefix of VALUE."
  (length (qg-elisp-walk-elements value)))

(defun qg-elisp-complexity--tail (form count)
  "Return FORM without its first COUNT elements."
  (let ((rest form) (left count))
    (while (and (consp rest) (> left 0))
      (setq rest (cdr rest) left (1- left)))
    rest))

(defun qg-elisp-complexity--last-element (value)
  "Return the last element of the proper prefix of VALUE, or nil."
  (let ((elements (qg-elisp-walk-elements value)))
    (car (last elements))))

(defun qg-elisp-complexity--clauses (clauses)
  "Count CLAUSES except a final catch-all."
  (let ((count (qg-elisp-complexity--count clauses)))
    (- count
       (if (and clauses (> count 0)
                (memq (car-safe (qg-elisp-complexity--last-element clauses))
                      (alist-get 'catch_all qg-elisp-complexity--rules)))
           1 0))))

(defun qg-elisp-complexity--in (forms)
  "Count decisions in each element of FORMS, which may be dotted."
  (let ((total 0) (rest forms))
    (while (consp rest)
      (setq total (+ total (qg-elisp-complexity--decisions (pop rest)))))
    total))

(defun qg-elisp-complexity--branch (args)
  "Return the base and children for a branch and its ARGS."
  (cons 1 (qg-elisp-complexity--elements args)))

(defun qg-elisp-complexity--operands (args)
  "Return the base and children for operands after the first in ARGS."
  (cons (max 0 (1- (qg-elisp-complexity--count args)))
        (qg-elisp-complexity--elements args)))

(defun qg-elisp-complexity--cond (args)
  "Return the base and children for `cond' clauses and their ARGS."
  (cons (qg-elisp-complexity--clauses args)
        (qg-elisp-complexity--elements args)))

(defun qg-elisp-complexity--bindings (args)
  "Return the base and children for bindings and decisions in ARGS."
  (cons (qg-elisp-complexity--count (car-safe args))
        (qg-elisp-complexity--elements args)))

(defun qg-elisp-complexity--handlers (args)
  "Return the base and children for handlers and decisions in ARGS."
  (let ((rest (cdr-safe args)))
    (cons (qg-elisp-complexity--count (cdr-safe rest))
          (qg-elisp-complexity--elements rest))))

(defun qg-elisp-complexity--case-children (clauses)
  "Return the body child forms of each clause in CLAUSES."
  (let ((rest clauses) children)
    (while (consp rest)
      (let ((body (cdr-safe (pop rest))))
        (while (consp body)
          (push (pop body) children))))
    (nreverse children)))

(defun qg-elisp-complexity--case (args)
  "Return the base and children for case clauses and decisions in ARGS."
  (let ((clauses (cdr-safe args)))
    (cons (qg-elisp-complexity--clauses clauses)
          (cons (car-safe args)
                (qg-elisp-complexity--case-children clauses)))))

(defun qg-elisp-complexity--loop (args)
  "Return the base and children for a loop, clause keywords and ARGS."
  (let ((elements (qg-elisp-complexity--elements args)))
    (cons (1+ (cl-count-if (lambda (arg)
                            (memq arg (alist-get 'loop_clauses qg-elisp-complexity--rules)))
                          elements))
          elements)))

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
  (let ((pending (list form))
        (seen (make-hash-table :test 'eq))
        (total 0))
    (while pending
      (let ((current (pop pending)))
        (when (and (consp current) (not (gethash current seen))
                   (not (eq (car current) 'quote)))
          (puthash current t seen)
          (let* ((head (car current))
                 (rule (qg-elisp-complexity--rule head))
                 (shape (if rule
                            (funcall rule (cdr-safe current))
                          (cons 0 (qg-elisp-complexity--elements current)))))
            (setq total (+ total (car shape)))
            (dolist (child (reverse (cdr shape)))
              (when (consp child) (push child pending)))))))
    total))

(defun qg-elisp-complexity--definition (file form end)
  "Describe FORM in FILE with its source span and complexity, ending at END."
  (let* ((span (qg-elisp-mask-form-span form))
         (name (car-safe (cdr-safe form)))
         (start (or (car span)
                    (and (symbol-with-pos-p (car-safe form))
                         (symbol-with-pos-pos (car-safe form)))
                    (point-min)))
         (finish (or (cdr span) end (point-max))))
    `((file . ,file)
      (name . ,(if (symbolp name) (symbol-name name) ""))
      (line . ,(line-number-at-pos start))
      (end_line . ,(line-number-at-pos (1- finish)))
      (start . ,start)
      (end . ,finish)
      (cc . ,(1+ (qg-elisp-complexity--decisions
                  (qg-elisp-complexity--tail form 3)))))))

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
  (let* ((span (qg-elisp-mask-form-span form))
         (start (or (car span)
                    (and (symbol-with-pos-p (car-safe form))
                         (symbol-with-pos-pos (car-safe form)))
                    (point-min)))
         (finish (or (cdr span) start)))
    (list name start finish body)))

(defun qg-elisp-complexity--binding-task (head binding)
  "Return the task for BINDING of local form HEAD, or nil."
  (let ((expression (cdr (assq head qg-elisp-complexity--binding-forms)))
        (name (car-safe binding))
        (args (car-safe (cdr-safe binding))))
    (cond
     ((and expression (consp binding)
           (consp (cdr-safe binding))
           (null (cdr-safe (cdr-safe binding))))
      (car-safe (cdr-safe binding)))
     ((and (symbolp name) (listp args))
      (cons qg-elisp-complexity--result-tag
            (qg-elisp-complexity--local
             binding (symbol-name name)
             (qg-elisp-complexity--tail binding 2)))))))

(defun qg-elisp-complexity--direct (form)
  "Find definitions immediately owned by the function containing FORM."
  (let ((pending (list form))
        (seen (make-hash-table :test 'eq))
        results)
    (while pending
      (let ((task (pop pending)))
        (cond
         ((and (consp task) (eq (car task) qg-elisp-complexity--result-tag))
          (push (cdr task) results))
         ((and (consp task) (not (gethash task seen)))
          (puthash task t seen)
          (let* ((head (car task))
                 (reader (qg-elisp-list-body-reader head)))
            (cond
             ((memq reader '(cddr cdddr))
              (let* ((count (if (eq reader 'cdddr) 3 2))
                     (name (when (and (= count 3) (symbolp (car-safe (cdr-safe task))))
                             (symbol-name (car-safe (cdr-safe task)))))
                     (local (qg-elisp-complexity--local
                             task name (qg-elisp-complexity--tail task count))))
                (push (cons qg-elisp-complexity--result-tag local) pending)))
             ((assq head qg-elisp-complexity--binding-forms)
              (let ((tasks nil)
                    (bindings (qg-elisp-walk-elements (car-safe (cdr-safe task)))))
                (while (consp bindings)
                  (let ((entry (qg-elisp-complexity--binding-task
                                head (pop bindings))))
                    (when entry (push entry tasks))))
                (dolist (body (qg-elisp-walk-elements (qg-elisp-complexity--tail task 2)))
                  (push body tasks))
                (dolist (child (reverse tasks)) (push child pending))))
             (t
              (let ((children (qg-elisp-list-children task head)))
                (dolist (child (reverse children))
                  (when (consp child) (push child pending)))))))))))
    (nreverse results)))

(defun qg-elisp-complexity--entries (file definition identity)
  "Describe DEFINITION and its children in FILE, using IDENTITY."
  (let ((pending (list (cons definition identity)))
        rows)
    (while pending
      (pcase-let* ((`(,definition . ,identity) (pop pending))
                   (`(,name ,start ,end ,body) definition)
                   (`(,body-head . ,body-rest)
                    (if (and body (not (stringp (car-safe body))))
                        (cons body nil)
                      (cons nil (cdr-safe body)))))
        (let* ((occurrences (make-hash-table :test 'equal))
               (children (sort (qg-elisp-complexity--direct body) :key #'cadr))
               (tasks nil))
          (push `((file . ,file)
                  (name . ,name)
                  (identity . ,(vconcat identity))
                  (line . ,(line-number-at-pos start))
                  (end_line . ,(line-number-at-pos (1- end)))
                  (start . ,start)
                  (end . ,end)
                  (has_body . ,(if (or body-head body-rest) t :json-false))
                  (cc . ,(1+ (qg-elisp-complexity--in
                              (if (and body (stringp (car-safe body)))
                                  (cdr-safe body)
                                body)))))
                rows)
          (dolist (child children)
            (let* ((child-name (car child))
                   (occurrence (1+ (gethash child-name occurrences 0))))
              (puthash child-name occurrence occurrences)
              (push (cons child (append identity (list (vector child-name occurrence))))
                    tasks)))
          (dolist (task tasks) (push task pending)))))
    (nreverse rows)))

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
                             (while forms
                               (let* ((source (qg-elisp-list-positioned-form (pop forms)))
                                      (form (car source))
                                      (end (point)))
                                 (when (and (consp form)
                                            (eq (qg-elisp-list-body-reader (car-safe form))
                                                'cdddr)
                                            (symbolp (car-safe (cdr-safe form))))
                                   (let* ((record (qg-elisp-complexity--definition file form end))
                                          (name (alist-get 'name record))
                                          (definition (list name (alist-get 'start record)
                                                            end (qg-elisp-complexity--tail form 3))))
                                     (push (qg-elisp-complexity--entries
                                            file definition (list name))
                                           definitions)))))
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
