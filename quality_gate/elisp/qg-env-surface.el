;;; qg-env-surface.el --- Inventory environment accesses  -*- lexical-binding: t; -*-

;;; Commentary:

;;; Code:

(require 'json)
(require 'qg-elisp-list)
(require 'qg-elisp-mask)
(require 'qg-elisp-walk)

(defun qg-env-surface--nth (form index)
  "Return element INDEX of FORM, or nil for a short or improper shape."
  (nth index (qg-elisp-walk-elements form)))

(defun qg-env-surface--row (name path position access read)
  "Build a row for NAME in PATH at POSITION with ACCESS and READ."
  `((name . ,name)
    (path . ,path)
    (line . ,(line-number-at-pos position))
    (access . ,(if (and (not name) (string= access "read")) "computed" access))
    (read . ,(if read t :json-false))))

(defun qg-env-surface--assignments (form)
  "Return environment assignment names in the literal strings in FORM."
  (let ((pending (list form))
        (seen (make-hash-table :test 'eq))
        rows)
    (while pending
      (let ((current (pop pending)))
        (cond
         ((stringp current)
          (when (string-match "\\`\\([^=]+\\)=" current)
            (push (match-string 1 current) rows)))
         ((consp current)
          (unless (gethash current seen)
            (puthash current t seen)
            (push (cdr current) pending)
            (push (car current) pending))))))
    (nreverse rows)))

(defun qg-env-surface--bindings (bindings path position)
  "Report environment BINDINGS for PATH at POSITION."
  (if (proper-list-p bindings)
      (let ((rest bindings) rows)
        (while (consp rest)
          (let ((name (car-safe (pop rest))))
            (push (qg-env-surface--row (and (stringp name) name) path position "write" nil)
                  rows)))
        (nreverse rows))
    (list (qg-env-surface--row nil path position "write" nil))))

(defun qg-env-surface--reference-p (form)
  "Return whether FORM directly refers to the environment as an operand."
  (and (consp form) (proper-list-p form)
       (not (memq (car form) '(progn prog1 prog2)))
       (memq 'process-environment form)))

(defun qg-env-surface--named (head name path position)
  "Report the named operation HEAD on NAME at POSITION in PATH."
  (list (qg-env-surface--row (and (stringp name) name) path position
                            (if (eq head 'getenv) "read" "write")
                            (eq head 'getenv))))

(defun qg-env-surface--reference (form path position)
  "Report the environment variables that FORM may read at POSITION in PATH."
  (mapcar (lambda (key) (qg-env-surface--row key path position "read" t))
          (or (qg-env-surface--assignments form) '(nil))))

(defun qg-env-surface--setq-values (args)
  "Return values assigned to the environment in alternating ARGS."
  (let (values)
    (while (consp args)
      (let ((target (pop args))
            (value (and (consp args) (pop args))))
        (when (eq target 'process-environment)
          (push value values))))
    (nreverse values)))

(defun qg-env-surface--list-mutation (form)
  "Return the environment list value added by FORM."
  (pcase (car-safe form)
    ('add-to-list
     (when (equal (qg-env-surface--nth form 1) '(quote process-environment))
       (list (qg-env-surface--nth form 2))))
    ('push
     (when (eq (qg-env-surface--nth form 2) 'process-environment)
       (list (qg-env-surface--nth form 1))))))

(defun qg-env-surface--mutation (form context)
  "Return the values FORM writes to the environment in CONTEXT."
  (pcase (car-safe form)
    ('setq (qg-env-surface--setq-values (cdr-safe form)))
    ('process-environment
     (when (eq context 'binding)
       (list (qg-env-surface--nth form 1))))
    (_ (qg-env-surface--list-mutation form))))

(defun qg-env-surface--value-names (value)
  "Return literal names and unknown parts of an environment VALUE."
  (qg-elisp-list-read value #'qg-env-surface--assignments
                      #'qg-env-surface--list-names #'qg-env-surface--other-value-names))

(defun qg-env-surface--list-names (elements)
  "Return environment assignment names from the evaluated ELEMENTS."
  (let ((rest (qg-elisp-walk-elements elements)) names)
    (while (consp rest)
      (setq names (append names (qg-env-surface--value-names (pop rest)))))
    names))

(defun qg-env-surface--other-value-names (value)
  "Return environment assignment names outside a literal list VALUE."
  (if (memq (car-safe value) '(cons append))
      (qg-env-surface--list-names (cdr-safe value))
    (unless (memq value '(nil process-environment))
      (or (and (stringp value) (qg-env-surface--assignments value)) '(nil)))))

(defun qg-env-surface--writes (values path position)
  "Report each assignment in VALUES in PATH at POSITION."
  (let ((rest values) rows)
    (while (consp rest)
      (dolist (key (or (qg-env-surface--value-names (pop rest)) '(nil)))
        (push (qg-env-surface--row key path position "write" nil) rows)))
    (nreverse rows)))

(defun qg-env-surface--direct (form path position)
  "Report read and named access rows for FORM in PATH at POSITION."
  (let ((head (car-safe form))
        (name (car-safe (cdr-safe form))))
    (cond
     ((memq head '(getenv setenv))
      (qg-env-surface--named head name path position))
     ((eq (nth 3 (assq head qg-elisp-list-body-readers)) 'environment)
      (qg-env-surface--bindings name path position))
     ((qg-env-surface--reference-p form)
      (qg-env-surface--reference form path position))
     ((memq form '(process-environment initial-environment))
      (list (qg-env-surface--row nil path position "read" t))))))

(defun qg-env-surface--child-context (context head index)
  "Return the role of child INDEX of HEAD in CONTEXT."
  (cond
   ((eq context 'bindings) 'binding)
   ((and (= index 1) (eq (nth 3 (assq head qg-elisp-list-body-readers)) 'variable)) 'bindings)))

(defun qg-env-surface--covered-child (child values suppress)
  "Return whether CHILD is already covered by VALUES or SUPPRESS."
  (or (eq suppress 'covered)
      (and values (or (eq child 'process-environment) (memq child values)))))

(defun qg-env-surface--covered-p (form suppress)
  "Return whether FORM's process environment access was counted by SUPPRESS."
  (pcase suppress
    ('covered
     (or (eq form 'process-environment)
         (and (memq (car-safe form) '(cons list append))
              (qg-env-surface--reference-p form))))
    ('operand (eq form 'process-environment))))

(defun qg-env-surface--rows (form path position values suppress)
  "Report FORM at POSITION in PATH using write VALUES and inherited SUPPRESS."
  (cond
   (values (qg-env-surface--writes values path position))
   ((not (qg-env-surface--covered-p form suppress))
    (qg-env-surface--direct form path position))))

(defun qg-env-surface--children-tasks (source context values suppress nested-suppress)
  "Return child source tasks for SOURCE with CONTEXT, VALUES and SUPPRESS.
NESTED-SUPPRESS is inherited by the children."
  (let ((parts (qg-elisp-list-positioned-parts source))
        (form (car-safe source)))
    (cond
     ((null parts) nil)
     ((eq (car parts) source)
      (let ((head (car-safe form))
            (child (car-safe (cdr-safe parts))))
        (when (and (eq head 'function) child)
          (let ((inner (qg-elisp-list-positioned-parts child)))
            (when (and inner (not (eq (car inner) child)))
              (list (list child nil nested-suppress)))))))
     (t
      (let ((head (car-safe form)) (index 0) tasks)
        (dolist (child parts)
          (let* ((child-form (car-safe child))
                 (child-context (qg-env-surface--child-context context head index))
                 (child-suppress
                  (if (qg-env-surface--covered-child child-form values nested-suppress)
                      'covered
                    nested-suppress)))
            (push (list child child-context child-suppress) tasks))
          (setq index (1+ index)))
        (nreverse tasks))))))

(defun qg-env-surface--source-rows (source path &optional context suppress)
  "Return environment rows for the source tree at SOURCE in PATH.
CONTEXT and SUPPRESS supply the initial evaluation context."
  (let ((symbols-with-pos-enabled t)
        (pending (list (list source context suppress)))
        rows)
    (while pending
      (pcase-let* ((`(,current ,context ,suppress) (pop pending))
                   (form (car-safe current))
                   (position (cdr-safe current)))
        (unless (eq (car-safe form) 'quote)
          (let* ((values (qg-env-surface--mutation form context))
                 (direct (qg-env-surface--rows form path position values suppress)))
            (when direct
              (let ((signature (let ((print-symbols-bare t)
                                       (print-circle t))
                                 (secure-hash 'sha256 (prin1-to-string form)))))
                (dolist (row direct)
                  (push (cons (cons 'signature signature) row) rows))))
            (let ((nested-suppress
                   (if (eq suppress 'covered)
                       suppress
                     (when (qg-env-surface--reference-p form) 'operand))))
              (dolist (child (reverse (qg-env-surface--children-tasks
                                       current context values suppress nested-suppress)))
                (push child pending)))))))
    (nreverse rows)))

(defun qg-env-surface--source-at-point ()
  "Return the positioned source at point and advance over it."
  (let ((node (qg-elisp-mask-node-at-point)))
    (when node (cons (nth 0 node) (nth 1 node)))))

(defun qg-env-surface--read (path context suppress)
  "Read one form in PATH with CONTEXT and inherited SUPPRESS."
  (let ((source (qg-env-surface--source-at-point)))
    (when source
      (qg-env-surface--source-rows source path context suppress))))

(defun qg-env-surface--run (paths report)
  "Read PATHS and write environment rows and reader errors to REPORT."
  (let (findings errors)
    (dolist (path paths)
      (condition-case failure
          (let ((input (qg-elisp-list-read-file path)))
            (setq findings
                  (nconc findings
                         (if (stringp (car input))
                             (qg-elisp-list-at-source
                              (car input)
                              (lambda ()
                                (goto-char (point-min))
                                (let (rows
                                      (source (qg-env-surface--source-at-point)))
                                  (while source
                                    (setq rows (nconc rows (qg-env-surface--source-rows
                                                             source path)))
                                    (setq source (qg-env-surface--source-at-point)))
                                  rows)))
                           (error "%s" (qg-elisp-list-error path input))))))
        (error (push (format "cannot read %s: %s" path (error-message-string failure)) errors))))
    (with-temp-file report
      (insert (json-encode `((findings . ,(vconcat findings))
                            (errors . ,(vconcat (nreverse errors)))))))))

(provide 'qg-env-surface)
;;; qg-env-surface.el ends here
