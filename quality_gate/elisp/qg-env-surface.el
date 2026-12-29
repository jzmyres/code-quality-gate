;;; qg-env-surface.el --- Inventory environment accesses  -*- lexical-binding: t; -*-

;;; Commentary:

;;; Code:

(require 'json)
(require 'seq)
(require 'qg-api)
(require 'qg-elisp-list)
(require 'qg-elisp-mask)
(require 'qg-elisp-walk)

(defun qg-env-surface--row (name path position access read)
  "Build a row for NAME in PATH at POSITION with ACCESS and READ."
  `((name . ,name)
    (path . ,path)
    (line . ,(line-number-at-pos position))
    (access . ,(if (and (not name) (string= access "read")) "computed" access))
    (read . ,(if read t :json-false))))

(defun qg-env-surface--assignment-names (form)
  "Return environment assignment names in the literal strings in FORM."
  (cond
   ((stringp form)
    (when (string-match "\\`\\([^=]+\\)=" form)
      (list (match-string 1 form))))
   ((consp form)
    (nconc (qg-elisp-walk-later #'qg-env-surface--assignment-names (car form))
           (qg-elisp-walk-later #'qg-env-surface--assignment-names (cdr form))))))

(defun qg-env-surface--assignments (form)
  "Return the finished list of assignment names in FORM."
  (qg-elisp-walk-rows #'qg-env-surface--assignment-names form))

(defun qg-env-surface--bindings (bindings path position)
  "Report environment BINDINGS for PATH at POSITION."
  (if (proper-list-p bindings)
      (mapcar (lambda (binding)
                (let ((name (car-safe binding)))
                  (qg-env-surface--row (and (stringp name) name) path position "write" nil)))
              bindings)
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
            (value (pop args)))
        (when (eq target 'process-environment)
          (push value values))))
    (nreverse values)))

(defun qg-env-surface--list-mutation (form)
  "Return the environment list value added by FORM."
  (pcase (car-safe form)
    ('add-to-list
     (when (equal (nth 1 form) '(quote process-environment))
       (list (nth 2 form))))
    ('push
     (when (eq (nth 2 form) 'process-environment)
       (list (nth 1 form))))))

(defun qg-env-surface--mutation (form context)
  "Return the values FORM writes to the environment in CONTEXT."
  (pcase (car-safe form)
    ('setq (qg-env-surface--setq-values (cdr form)))
    ('process-environment
     (when (and (memq context '(binding child-binding))
                (not (eq (nth 1 form) 'process-environment)))
       (list (nth 1 form))))
    (_ (qg-env-surface--list-mutation form))))

(defun qg-env-surface--value-names (value)
  "Return literal names and unknown parts of an environment VALUE."
  (qg-elisp-list-read value #'qg-env-surface--assignments
                      #'qg-env-surface--list-names #'qg-env-surface--other-value-names))

(defun qg-env-surface--list-names (elements)
  "Return environment assignment names from the evaluated ELEMENTS."
  (mapcan (lambda (element) (qg-elisp-walk-later #'qg-env-surface--value-names element)) elements))

(defun qg-env-surface--other-value-names (value)
  "Return environment assignment names outside a literal list VALUE."
  (if (memq (car-safe value) '(cons append))
      (qg-env-surface--list-names (cdr value))
    (unless (memq value '(nil process-environment))
      (or (and (stringp value) (qg-env-surface--assignments value)) '(nil)))))

(defun qg-env-surface--writes (values path position)
  "Report each assignment in VALUES in PATH at POSITION."
  (let (rows)
    (dolist (value values)
      (dolist (key (or (qg-elisp-walk-rows #'qg-env-surface--value-names value) '(nil)))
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

(defun qg-env-surface--child-launch (form)
  "Return the sole launch in the binding body of FORM."
  (pcase form
    (`(,_ ,_ ,body) (qg-api-launch body))))

(defun qg-env-surface--child-context (context form index)
  "Return the role of child INDEX of FORM in CONTEXT."
  (cond
   ((eq context 'bindings) 'binding)
   ((eq context 'child-bindings) 'child-binding)
   ((and (= index 1) (eq (nth 3 (assq (car form) qg-elisp-list-body-readers)) 'variable))
    (if (qg-env-surface--child-launch form) 'child-bindings 'bindings))))

(defun qg-env-surface--covered-child (child values suppress)
  "Return whether CHILD is already covered by VALUES or SUPPRESS."
  (or (eq suppress 'covered)
      (and values (or (eq child 'process-environment) (memq child values)))))

(defun qg-env-surface--nested (source path context values suppress)
  "Read children of SOURCE in PATH, using CONTEXT, VALUES and SUPPRESS."
  (pcase (and (consp (car source)) (char-after (cdr source)))
    (?\( (seq-mapcat
          (pcase-lambda (`(,child . ,index))
            (qg-elisp-walk-later
             #'qg-env-surface--source child path
             (qg-env-surface--child-context context (car source) index)
             (if (qg-env-surface--covered-child (car child) values suppress) 'covered suppress)))
          (seq-map-indexed #'cons (qg-elisp-list-positioned-parts source))))
    (?# (let ((function (cadr (qg-elisp-list-positioned-parts source))))
          (when (eq (char-after (cdr function)) ?\()
            (qg-elisp-walk-later #'qg-env-surface--source function path nil suppress))))))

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

(defun qg-env-surface--evidence (form path position context rows)
  "Add launches of FORM in PATH at POSITION and mark ROWS in child CONTEXT."
  (let ((words (qg-api-launch form))
        (child (or (eq context 'child-binding)
                   (and (eq (nth 3 (assq (car-safe form) qg-elisp-list-body-readers)) 'environment)
                        (qg-env-surface--child-launch form)))))
    (when child
      (dolist (row rows)
        (nconc row (list '(child . t)))))
    (when words
      (push `((path . ,path) (line . ,(line-number-at-pos position)) (words . ,words)) rows))
    rows))

(defun qg-env-surface--source (source path context suppress)
  "Report the form at SOURCE in PATH with CONTEXT and inherited SUPPRESS."
  (pcase-let* ((`(,form . ,position) source)
               (values (qg-env-surface--mutation form context)))
    (unless (eq (car-safe form) 'quote)
      (let ((rows (qg-env-surface--rows form path position values suppress)))
        (nconc
         (qg-env-surface--evidence form path position (and values context) rows)
         (qg-env-surface--nested
          source path context (unless (eq context 'child-binding) values)
          (if (eq suppress 'covered)
              suppress
            (when (qg-env-surface--reference-p form) 'operand))))))))

(defun qg-env-surface--read (path context suppress)
  "Read one form in PATH with CONTEXT and inherited SUPPRESS."
  (pcase-let ((`(,form ,start . ,_) (qg-elisp-mask-next)))
    (qg-env-surface--source (cons form start) path context suppress)))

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
                                (mapcan (lambda (_form)
                                          (qg-elisp-walk-rows #'qg-env-surface--read path nil nil))
                                        (cadr input))))
                           (error "%s" (qg-elisp-list-error path input))))))
        (error (push (format "cannot read %s: %s" path (error-message-string failure)) errors))))
    (with-temp-file report
      (insert (qg-elisp-mask-json-encode `((findings . ,(vconcat findings))
                            (errors . ,(vconcat (nreverse errors)))))))))

(provide 'qg-env-surface)
;;; qg-env-surface.el ends here
