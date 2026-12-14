;;; qg-elisp-complexity.el --- Read Emacs Lisp complexity  -*- lexical-binding: t; -*-

;;; Commentary:

;;; Code:

(require 'cl-lib)
(require 'json)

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

(defun qg-elisp-complexity-rule (head)
  "Return the counter for HEAD from the effective decision families."
  (cl-loop for (family . forms) in qg-elisp-complexity--rules
           for counter = (alist-get family qg-elisp-complexity--counters)
           when (and (fboundp counter) (memq head forms))
           return counter))

(defun qg-elisp-complexity--decisions (form)
  "Count decisions in FORM, skipping quoted data."
  (let ((head (car-safe form)))
    (cond
     ((or (not (consp form)) (eq head 'quote)) 0)
     ((qg-elisp-complexity-rule head)
      (funcall (qg-elisp-complexity-rule head) (cdr form)))
     (t (qg-elisp-complexity--in form)))))

(defun qg-elisp-complexity-definition (file form end)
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

(defconst qg-elisp-complexity-indirect-call-forms '(funcall apply)
  "Forms that call the function supplied as their first operand.")

(defconst qg-elisp-complexity--definition-forms
  '(defun defsubst defmacro cl-defun)
  "Forms that define a named top-level or nested function.")

(defconst qg-elisp-complexity--binding-forms
  '(cl-labels labels cl-flet flet)
  "Forms whose bindings define local functions.")

(defun qg-elisp-complexity--read-atom (start quoted _char)
  "Read one atom at point into a source node beginning at START."
  (let ((form (read (current-buffer))))
    (list :form form :start start :end (point)
          :children nil :quoted quoted)))

(defun qg-elisp-complexity--read-sequence (start quoted _char)
  "Read a list at point into a source node beginning at START."
  (forward-char 1)
  (let (children)
    (while (progn (forward-comment (point-max))
                  (not (eq (char-after) ?\))))
      (push (qg-elisp-complexity--read-node quoted) children))
    (forward-char 1)
    (list :form (car (read-from-string
                      (buffer-substring-no-properties start (point))))
          :start start :end (point)
          :children (nreverse children) :quoted quoted)))

(defun qg-elisp-complexity--read-quote (start quoted _char)
  "Read a quoted expression at point into a source node beginning at START."
  (forward-char 1)
  (let ((child (qg-elisp-complexity--read-node t)))
    (list :form (list 'quote (plist-get child :form))
          :start start :end (point)
          :children (list child) :quoted t)))

(defun qg-elisp-complexity--read-unquote (start quoted _char)
  "Read an unquoted expression at point into a source node beginning at START."
  (forward-char 1)
  (when (eq (char-after) ?@)
    (forward-char 1))
  (let ((child (qg-elisp-complexity--read-node t)))
    (list :form (list 'unquote (plist-get child :form))
          :start start :end (point)
          :children (list child) :quoted t)))

(defun qg-elisp-complexity--read-hash (start quoted _char)
  "Read a hash-prefixed expression at point into a source node beginning at START."
  (if (eq (char-after (1+ (point))) ?\')
      (progn
        (forward-char 2)
        (let ((child (qg-elisp-complexity--read-node quoted)))
          (list :form (list 'function (plist-get child :form))
                :start start :end (point)
                :children (list child) :quoted quoted)))
    (qg-elisp-complexity--read-atom start quoted nil)))

(defun qg-elisp-complexity--read-dot (start quoted _char)
  "Read a dotted-list marker at point into a source node beginning at START."
  (let ((next (char-after (1+ (point)))))
    (if (or (null next)
            (memq next '(?\s ?\n ?\t ?\r ?\) ?\] ?\;)))
        (progn
          (forward-char 1)
          (list :form (intern ".") :start start :end (point)
                :children nil :quoted quoted))
      (qg-elisp-complexity--read-atom start quoted nil))))

(defconst qg-elisp-complexity--reader-handlers
  `((?\( . qg-elisp-complexity--read-sequence)
    (?\' . qg-elisp-complexity--read-quote)
    (?\` . qg-elisp-complexity--read-quote)
    (?, . qg-elisp-complexity--read-unquote)
    (?# . qg-elisp-complexity--read-hash)
    (?. . qg-elisp-complexity--read-dot))
  "Map a reader prefix character to its source node reader.")

(defun qg-elisp-complexity--read-node (quoted)
  "Read one expression at point as a source tree, marking QUOTED data."
  (let* ((start (point))
         (char (char-after))
         (handler (alist-get char qg-elisp-complexity--reader-handlers)))
    (if handler
        (funcall handler start quoted char)
      (qg-elisp-complexity--read-atom start quoted char))))

(defun qg-elisp-complexity--defun-p (form)
  "Return whether FORM is a named function definition."
  (memq (car-safe form) qg-elisp-complexity--definition-forms))

(defun qg-elisp-complexity--record-name (node)
  "Return NODE's function name, or nil for an anonymous function."
  (let ((form (plist-get node :form)))
    (cond
     ((qg-elisp-complexity--defun-p form)
      (symbol-name (nth 1 form)))
     ((eq (car-safe form) 'lambda) nil)
     (t (symbol-name (car-safe form))))))

(defun qg-elisp-complexity--body-form (form)
  "Return the executable body of a function FORM."
  (if (qg-elisp-complexity--defun-p form)
      (nthcdr 3 form)
    (nthcdr 2 form)))

(defun qg-elisp-complexity--body-nodes (node)
  "Return NODE's function body as source tree nodes."
  (let ((form (plist-get node :form)))
    (if (qg-elisp-complexity--defun-p form)
        (nthcdr 3 (plist-get node :children))
      (nthcdr 2 (plist-get node :children)))))

(defun qg-elisp-complexity--direct-definitions (nodes)
  "Return the function definitions directly owned by NODES, in source order."
  (let (found)
    (dolist (node (cl-remove-if (lambda (item) (plist-get item :quoted)) nodes))
      (let* ((form (plist-get node :form))
             (children (plist-get node :children)))
        (cond
         ((or (qg-elisp-complexity--defun-p form)
              (eq (car-safe form) 'lambda))
          (setq found (append found (list node))))
         ((memq (car-safe form) qg-elisp-complexity--binding-forms)
          (let* ((bindings (nth 1 children))
                 (binding-nodes (plist-get bindings :children)))
            (dolist (binding binding-nodes)
              (plist-put binding :owner-start (plist-get node :start))
              (plist-put binding :owner-end (plist-get node :end))
              (setq found (append found (list binding))))
            (setq found (append
                         found
                         (qg-elisp-complexity--direct-definitions
                          (nthcdr 2 children))))))
         (t
          (setq found
                (append found
                        (qg-elisp-complexity--direct-definitions children)))))))
    found))

(defun qg-elisp-complexity--json-array (value)
  "Encode VALUE as compact ASCII JSON with colons escaped."
  (replace-regexp-in-string ":" "\\\\u003a" (json-encode value)))

(defun qg-elisp-complexity--subject (path nested)
  "Return the stable subject for PATH, with NESTED selecting an array."
  (let ((name (car path)))
    (if (and (not nested)
             (= (length path) 1)
             (not (string-prefix-p "[" name)))
        name
      (qg-elisp-complexity--json-array path))))

(defun qg-elisp-complexity--entry (file node path nested-p)
  "Return NODE's definition entry in FILE at PATH, with NESTED-P."
  (let* ((form (plist-get node :form))
         (start (plist-get node :start))
         (end (plist-get node :end))
         (owner-start (or (plist-get node :owner-start) start))
         (owner-end (or (plist-get node :owner-end) end)))
    `((file . ,file)
      (name . ,(qg-elisp-complexity--record-name node))
      (subject . ,(qg-elisp-complexity--subject path nested-p))
      (line . ,(line-number-at-pos start))
      (end_line . ,(line-number-at-pos (1- end)))
      (start . ,start)
      (end . ,end)
      (owner_start . ,owner-start)
      (owner_end . ,owner-end)
      (cc . ,(1+ (qg-elisp-complexity--decisions
                  (qg-elisp-complexity--body-form form)))))))

(defun qg-elisp-complexity--definition-entries (file node path nested)
  "Return FILE's entries for NODE at PATH, with NESTED selecting an array."
  (let* ((children (qg-elisp-complexity--direct-definitions
                    (qg-elisp-complexity--body-nodes node)))
         (occurrences (make-hash-table :test 'equal))
         (pairs nil))
    (dolist (child children)
      (let* ((name (qg-elisp-complexity--record-name child))
             (occurrence (1+ (gethash name occurrences 0))))
        (puthash name occurrence occurrences)
        (unless (plist-get child :owner-start)
          (plist-put child :owner-start (plist-get node :start))
          (plist-put child :owner-end (plist-get node :end)))
        (push (list child (append path (list (list name occurrence)))) pairs)))
    (append
     (list (qg-elisp-complexity--entry file node path nested))
     (cl-mapcan (lambda (pair)
                  (qg-elisp-complexity--definition-entries
                   file (nth 0 pair) (nth 1 pair) t))
                (nreverse pairs)))))

(defun qg-elisp-complexity--read-file (root file)
  "Read FILE under ROOT and return its top-level and nested definitions."
  (condition-case failure
      (with-temp-buffer
        (insert-file-contents (expand-file-name file root))
        (emacs-lisp-mode)
        (goto-char (point-min))
        (let (definitions)
          (forward-comment (point-max))
          (while (not (eobp))
            (let ((node (qg-elisp-complexity--read-node nil)))
              (when (qg-elisp-complexity--defun-p (plist-get node :form))
                (setq definitions
                      (append
                       definitions
                       (qg-elisp-complexity--definition-entries
                        file node
                        (list (qg-elisp-complexity--record-name node))
                        nil)))))
            (forward-comment (point-max)))
          definitions))
    (error (error "Cannot read %s: %s" file (error-message-string failure)))))

(defun qg-elisp-complexity-run (root files result-file)
  "Read FILES under ROOT and write complexity JSON to RESULT-FILE.
Count decisions in top-level definitions using the default or policy
rules that the caller supplies in `qg-elisp-complexity--rules'.
Read the source without evaluating or instrumenting it."
  (let ((default-directory root)
        (create-lockfiles nil))
    (condition-case failure
        (let ((definitions (cl-mapcan (lambda (file) (qg-elisp-complexity--read-file root file))
                                      files)))
          (with-temp-file result-file
            (insert (json-encode `((definitions . ,(vconcat definitions)))))))
      (error
       (with-temp-file result-file
         (insert (json-encode `((error . ,(error-message-string failure))))))
       (kill-emacs 1)))))

(provide 'qg-elisp-complexity)
;;; qg-elisp-complexity.el ends here
