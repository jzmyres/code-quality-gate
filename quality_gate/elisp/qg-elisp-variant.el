;;; qg-elisp-variant.el --- Locate external vocabulary literals  -*- lexical-binding: t; -*-
;;; Commentary:
;;; Code:

(require 'cl-lib)
(require 'seq)
(require 'qg-elisp-list)
(require 'qg-elisp-mask)
(require 'qg-elisp-walk)

(declare-function qg-variant-atom "ext:qg-variant-reader" (form))
(declare-function qg-variant-literal "ext:qg-variant-reader" (form))
(declare-function qg-variant-table "ext:qg-variant-reader" (form))

(defvar qg-elisp-variant--reads nil
  "Symbols read in the named function body being scanned, or nil outside it.")

(defvar qg-elisp-variant--fixed-positions nil
  "Role and symbol lists supplied by the variant-dispatch check.")

(defvar qg-elisp-variant--row-output nil
  "Rows collected while running one task.")

(defvar qg-elisp-variant--reads-stack nil
  "Saved read tables of enclosing function task scopes.")

(defun qg-elisp-variant--parts (source)
  "Return the positioned elements of SOURCE, or nil."
  (qg-elisp-list-positioned-parts source))

(defun qg-elisp-variant--nth-part (source index)
  "Return element INDEX of SOURCE, or nil."
  (nth index (qg-elisp-variant--parts source)))

(defun qg-elisp-variant--fixed-p (name role)
  "Return non-nil when NAME has a fixed position for ROLE."
  (memq name (cdr (assq role qg-elisp-variant--fixed-positions))))

(defun qg-elisp-variant--row (source literal &optional callee)
  "Locate LITERAL at SOURCE and record its CALLEE when present."
  (when (and literal (consp source) (integerp (cdr source)))
    (list (vector (line-number-at-pos (cdr source)) literal callee))))

(defun qg-elisp-variant--emit (source literal &optional callee)
  "Record LITERAL at SOURCE with CALLEE in the current row output."
  (dolist (row (qg-elisp-variant--row source literal callee))
    (push row qg-elisp-variant--row-output)))

(defun qg-elisp-variant--record-read (form)
  "Record a variable read in FORM while scanning a function body."
  (when (and qg-elisp-variant--reads (symbolp form) form)
    (puthash form t qg-elisp-variant--reads))
  nil)

(defun qg-elisp-variant--member-operand-p (head argument index)
  "Return non-nil for HEAD's quoted membership list at ARGUMENT and INDEX."
  (and (eq head 'member) (= index 1)
       (eq (car-safe (car-safe argument)) 'quote)))

(defun qg-elisp-variant--message-operand-p (head index)
  "Return non-nil for message data at INDEX of HEAD."
  (or (qg-elisp-variant--fixed-p head 'data)
      (and (= index 1) (qg-elisp-variant--fixed-p head 'signal-data))))

(defun qg-elisp-variant--fixed-operand-p (head index previous)
  "Return non-nil when INDEX or PREVIOUS fixes the operand for HEAD."
  (or (qg-elisp-variant--fixed-p head (nth index '(arg0 arg1 arg2)))
      (and (keywordp previous) (qg-elisp-variant--fixed-p head 'keywords))))

(defun qg-elisp-variant--call-context (head reader)
  "Identify an argument to HEAD when READER and HEAD do not describe a body."
  (when (and (symbolp head) (not (or reader (special-form-p head)
                                     (memq head '(when unless)))))
    (or head 'argument)))

(defun qg-elisp-variant--indirect-target (head arguments)
  "Resolve the named target in ARGUMENTS of an indirect call to HEAD."
  (when (memq head '(apply funcall))
    (let* ((first-source (car-safe arguments))
           (target (car-safe first-source))
           (name (car-safe (cdr-safe target))))
      (when (and (memq (car-safe target) '(function quote))
                 (symbolp name))
        name))))

(defun qg-elisp-variant--task-uses (task)
  "Process a `uses' TASK and return child tasks."
  (pcase-let ((`(,_ ,source ,context) task))
    (let* ((form (car-safe source))
           (literal (qg-variant-literal form))
           (callee (unless (eq context 'argument)
                     (and context (symbol-name context)))))
      (cond
       ((and context literal)
        (qg-elisp-variant--emit source literal callee)
        nil)
       ((consp form)
        (let ((head (car-safe form)))
          (cond
           ((eq head 'quote)
            (let ((inner (qg-elisp-variant--nth-part source 1)))
              (when inner (list (list 'alist inner)))))
           ((eq head (intern "`"))
            (let ((inner (qg-elisp-variant--nth-part source 1)))
              (when inner
                (list (list 'alist inner) (list 'unquotes inner 1)))))
           (t (list (list 'forms source))))))
       (t
        (qg-elisp-variant--record-read form)
        nil)))))

(defun qg-elisp-variant--task-alist (task)
  "Process an `alist' TASK and return child tasks."
  (pcase-let ((`(,_ ,source) task))
    (let ((entries (qg-elisp-variant--parts source)))
      (while (consp entries)
        (let* ((entry (pop entries))
               (key (car-safe (qg-elisp-variant--parts entry))))
          (when key
            (qg-elisp-variant--emit key (qg-variant-atom (car-safe key)))))))
    nil))

(defun qg-elisp-variant--task-unquotes (task)
  "Process an `unquotes' TASK and return child tasks."
  (pcase-let ((`(,_ ,source ,depth) task))
    (let ((pending (list (list source depth)))
          (seen (make-hash-table :test 'eq))
          tasks)
      (while pending
        (pcase-let ((`(,current ,at) (pop pending)))
          (when (and (consp current) (not (gethash current seen)))
            (puthash current t seen)
            (let ((head (car-safe (car-safe current))))
              (cond
               ((eq head (intern "`"))
                (let ((inner (qg-elisp-variant--nth-part current 1)))
                  (when inner (push (list inner (1+ at)) pending))))
               ((memq head (list (intern ",") (intern ",@")))
                (let ((expression (qg-elisp-variant--nth-part current 1)))
                  (if (= at 1)
                      (when expression
                        (setq tasks (append tasks (list (list 'uses expression nil)))))
                    (when expression
                      (push (list expression (1- at)) pending)))))
               (t
                (dolist (part (reverse (qg-elisp-variant--parts current)))
                  (push (list part at) pending))))))))
      tasks)))

(defun qg-elisp-variant--task-pattern (task)
  "Process a `pattern' TASK and return child tasks."
  (pcase-let ((`(,_ ,source ,style) task))
    (if (memq style '(pcase pcase-exhaustive))
        (let ((pending (list source))
              (seen (make-hash-table :test 'eq)))
          (while pending
            (let ((current (pop pending)))
              (when (and (consp current) (not (gethash current seen)))
                (puthash current t seen)
                (let ((form (car-safe current)))
                  (if (memq (car-safe form) '(or and not))
                      (let ((parts (cdr-safe (qg-elisp-variant--parts current))))
                        (dolist (part (reverse parts)) (push part pending)))
                    (qg-elisp-variant--emit current (qg-variant-literal form)))))))
          nil)
      (let ((form (car-safe source)))
        (unless (memq form '(t otherwise))
          (let ((parts (if (consp form)
                           (qg-elisp-variant--parts source)
                         (list source))))
            (dolist (part parts)
              (qg-elisp-variant--emit part (qg-variant-atom (car-safe part)))))))
      nil)))

(defun qg-elisp-variant--task-sequence (task)
  "Process a `sequence' TASK and return child tasks."
  (pcase-let ((`(,_ ,sources) task))
    (mapcar (lambda (source) (list 'uses source nil))
            (qg-elisp-walk-elements sources))))

(defun qg-elisp-variant--task-clauses (task)
  "Process a `clauses' TASK and return child tasks."
  (pcase-let ((`(,_ ,parts ,style) task))
    (let ((rest parts) tasks)
      (while (consp rest)
        (let* ((clause (pop rest))
               (fields (qg-elisp-variant--parts clause)))
          (setq tasks
                (append tasks
                        (if style
                            (list (list 'pattern (car-safe fields) style))
                          (list (list 'uses (car-safe fields) nil)))
                        (if (cdr-safe fields)
                            (list (list 'sequence (cdr-safe fields)))
                          nil)))))
      tasks)))

(defun qg-elisp-variant--task-initializers (task)
  "Process an `initializers' TASK and return child tasks."
  (pcase-let ((`(,_ ,source ,context) task))
    (let ((parameters (qg-elisp-variant--parts source)) tasks)
      (while (consp parameters)
        (let* ((parameter (pop parameters))
               (initializer (qg-elisp-variant--nth-part parameter 1)))
          (when initializer
            (setq tasks
                  (append tasks
                          (list (list 'initializer
                                      (car-safe (car-safe parameter))
                                      initializer context)))))))
      tasks)))

(defun qg-elisp-variant--task-function (task)
  "Process a `function' TASK and return child tasks."
  (pcase-let ((`(,_ ,parts ,name) task))
    (let* ((defaults (car-safe parts))
           (body-parts (cdr-safe parts))
           (body (if (and body-parts
                          (stringp (car-safe (car-safe body-parts))))
                     (cdr-safe body-parts)
                   body-parts)))
      (append (list (list 'reads-push)
                    (list 'initializers defaults 'argument)
                    (list 'reads-prepare name))
              (when body (list (list 'sequence body)))
              (list (list 'reads-row name)
                    (list 'reads-pop))))))

(defun qg-elisp-variant--task-forms (task)
  "Process a `forms' TASK and return child tasks."
  (pcase-let ((`(,_ ,source) task))
    (let* ((parts (qg-elisp-variant--parts source))
           (head (car-safe (car-safe source)))
           (arguments (cdr-safe parts))
           (definition (qg-elisp-list-definition head)))
      (cond
       ((consp head)
        (append (when (car-safe parts)
                  (list (list 'uses (car-safe parts) nil)))
                (when arguments (list (list 'eval nil arguments)))))
       ((eq (car-safe definition) 'variable)
        (let ((value (car-safe (cdr-safe arguments))))
          (when value
            (list (list 'initializer (car-safe (car-safe arguments)) value
                        (when (eq (cadr definition)
                                  'qg-elisp-generality-custom)
                          'argument))))))
       ((eq (car-safe definition) 'function)
        (when (eq (cadr definition) 'qg-elisp-generality-function)
          (let ((name (car-safe (car-safe arguments))))
            (list (list 'function (cdr-safe arguments)
                        (and (symbolp name) name))))))
       (t (list (list 'eval head arguments)))))))

(defun qg-elisp-variant--task-eval (task)
  "Process an `eval' TASK and return child tasks."
  (pcase-let ((`(,_ ,head ,arguments) task))
    (cond
     ((memq head '(pcase pcase-exhaustive case cl-case cl-ecase))
      (append (when (car-safe arguments)
                (list (list 'uses (car-safe arguments) nil)))
              (list (list 'clauses (cdr-safe arguments) head))))
     ((eq head 'cond)
      (list (list 'clauses arguments nil)))
     (t (list (list 'arguments head arguments))))))

(defun qg-elisp-variant--task-arguments (task)
  "Process an `arguments' TASK and return child tasks."
  (pcase-let ((`(,_ ,head ,arguments) task))
    (let ((reader (qg-elisp-list-body-reader head)))
      (cond
       ((eq reader #'cddr)
        (list (list 'function arguments nil)))
       ((qg-elisp-list-binding-order head)
        (append (when (car-safe arguments)
                  (list (list 'initializers (car-safe arguments) nil)))
                (when (cdr-safe arguments)
                  (list (list 'sequence (cdr-safe arguments))))))
       ((eq reader #'qg-elisp-list-case-body)
        (let ((tasks nil)
              (handlers (cdr-safe (cdr-safe arguments)))
              (protected (car-safe (cdr-safe arguments))))
          (when protected
            (setq tasks (append tasks (list (list 'uses protected nil)))))
          (while (consp handlers)
            (let* ((handler (pop handlers))
                   (parts (qg-elisp-variant--parts handler))
                   (body (cdr-safe parts)))
              (when body
                (setq tasks (append tasks (list (list 'sequence body)))))))
          tasks))
       (t
        (let* ((context (qg-elisp-variant--call-context head reader))
               (target (qg-elisp-variant--indirect-target head arguments)))
          (if target
              (append (when (car-safe arguments)
                        (list (list 'uses (car-safe arguments) context)))
                      (list (list 'direct target (cdr-safe arguments) context)))
            (list (list 'direct head arguments context)))))))))

(defun qg-elisp-variant--task-direct (task)
  "Process a `direct' TASK and return child tasks."
  (pcase-let ((`(,_ ,head ,arguments ,context) task))
    (if (memq head '(setq setq-local setq-default))
        (let ((pairs arguments) tasks)
          (while (consp pairs)
            (let ((name (pop pairs)))
              (setq tasks (append tasks (list (list 'uses name context))))
              (when (consp pairs)
                (let ((value (pop pairs)))
                  (setq tasks
                        (append tasks
                                (list (list 'initializer
                                            (car-safe (car-safe name))
                                            value context))))))))
          tasks)
      (let ((rest arguments) (index 0) previous tasks)
        (while (consp rest)
          (let* ((argument (pop rest))
                 (children
                  (cond
                   ((qg-elisp-variant--member-operand-p head argument index)
                    (let* ((items (qg-elisp-variant--nth-part argument 1))
                           (elements (when items
                                       (qg-elisp-variant--parts items)))
                           (entries (list (list 'uses argument context))))
                      (dolist (item elements)
                        (setq entries
                              (append entries (list (list 'row-item item)))))
                      entries))
                   ((qg-elisp-variant--message-operand-p head index)
                    (list (list 'message-use argument)))
                   (t
                    (list (list 'call-value head argument index previous context))))))
            (setq tasks (append tasks children))
            (setq index (1+ index) previous (car-safe argument))))
        tasks))))

(defun qg-elisp-variant--task-call-value (task)
  "Process a `call-value' TASK and return child tasks."
  (pcase-let ((`(,_ ,head ,argument ,index ,previous ,context) task))
    (cond
     ((and (eq previous :command) (qg-elisp-variant--fixed-p head 'argv))
      (list (list 'label-value argument)))
     ((qg-elisp-variant--fixed-operand-p head index previous)
      (list (list 'fixed-use argument)))
     (t (list (list 'uses argument context))))))

(defun qg-elisp-variant--task-fixed-use (task)
  "Process a `fixed-use' TASK and return child tasks."
  (pcase-let ((`(,_ ,source) task))
    (let ((head (car-safe (car-safe source))))
      (cond
       ((null source) nil)
       ((eq head 'quote) nil)
       ((eq head (intern "`"))
        (let ((inner (qg-elisp-variant--nth-part source 1)))
          (when inner (list (list 'unquotes inner 1)))))
       (t (list (list 'uses source nil)))))))

(defun qg-elisp-variant--task-message-use (task)
  "Process a `message-use' TASK and return child tasks."
  (pcase-let ((`(,_ ,source) task))
    (let ((head (car-safe (car-safe source))))
      (if (memq head '(list cons vector))
          (mapcar (lambda (field) (list 'message-use field))
                  (cdr-safe (qg-elisp-variant--parts source)))
        (list (list 'fixed-use source))))))

(defun qg-elisp-variant--task-label-value (task)
  "Process a `label-value' TASK and return child tasks."
  (pcase-let ((`(,_ ,source) task))
    (let ((head (car-safe (car-safe source))))
      (if (memq head '(list cons))
          (let ((fields (cdr-safe (qg-elisp-variant--parts source))))
            (append (if (car-safe fields)
                        (list (list 'fixed-use (car-safe fields)))
                      nil)
                    (mapcar (lambda (field) (list 'uses field head))
                            (cdr-safe fields))))
        (list (list 'fixed-use source))))))

(defun qg-elisp-variant--task-initializer (task)
  "Process an `initializer' TASK and return child tasks."
  (pcase-let ((`(,_ ,name ,source ,context) task))
    (cond
     ((qg-elisp-variant--fixed-p name 'sort-key)
      (list (list 'label-value source)))
     ((qg-elisp-variant--fixed-p name 'columns)
      (if (memq (car-safe (car-safe source)) '(vector list))
          (mapcar (lambda (field) (list 'label-value field))
                  (cdr-safe (qg-elisp-variant--parts source)))
        (list (list 'fixed-use source))))
     (t (list (list 'uses source context))))))

(defun qg-elisp-variant--task-row-item (task)
  "Process a `row-item' TASK and emit its row."
  (pcase-let ((`(,_ ,source) task))
    (qg-elisp-variant--emit source (qg-variant-atom (car-safe source)))
    nil))

(defun qg-elisp-variant--task-reads-push (_task)
  "Save the current read table and start an empty function scope."
  (push qg-elisp-variant--reads qg-elisp-variant--reads-stack)
  (setq qg-elisp-variant--reads nil)
  nil)

(defun qg-elisp-variant--task-reads-prepare (task)
  "Start the named read table for a function TASK."
  (setq qg-elisp-variant--reads
        (when (nth 1 task) (make-hash-table :test #'eq)))
  nil)

(defun qg-elisp-variant--task-reads-row (task)
  "Emit the final reads row for a function TASK."
  (let ((name (nth 1 task)))
    (when (and name (symbolp name))
      (push (vector (symbol-name name)
                    (vconcat (sort (mapcar #'symbol-name
                                           (hash-table-keys qg-elisp-variant--reads))
                                   #'string<)))
            qg-elisp-variant--row-output)))
  nil)

(defun qg-elisp-variant--task-reads-pop (_task)
  "Restore the enclosing read table."
  (setq qg-elisp-variant--reads (pop qg-elisp-variant--reads-stack))
  nil)

(defconst qg-elisp-variant--task-handlers
  `((uses . qg-elisp-variant--task-uses)
    (alist . qg-elisp-variant--task-alist)
    (unquotes . qg-elisp-variant--task-unquotes)
    (pattern . qg-elisp-variant--task-pattern)
    (sequence . qg-elisp-variant--task-sequence)
    (clauses . qg-elisp-variant--task-clauses)
    (initializers . qg-elisp-variant--task-initializers)
    (function . qg-elisp-variant--task-function)
    (forms . qg-elisp-variant--task-forms)
    (eval . qg-elisp-variant--task-eval)
    (arguments . qg-elisp-variant--task-arguments)
    (direct . qg-elisp-variant--task-direct)
    (call-value . qg-elisp-variant--task-call-value)
    (fixed-use . qg-elisp-variant--task-fixed-use)
    (message-use . qg-elisp-variant--task-message-use)
    (label-value . qg-elisp-variant--task-label-value)
    (initializer . qg-elisp-variant--task-initializer)
    (row-item . qg-elisp-variant--task-row-item)
    (reads-push . qg-elisp-variant--task-reads-push)
    (reads-prepare . qg-elisp-variant--task-reads-prepare)
    (reads-row . qg-elisp-variant--task-reads-row)
    (reads-pop . qg-elisp-variant--task-reads-pop))
  "Task kinds and their handlers.")

(defun qg-elisp-variant--run (task)
  "Run TASK through the task handlers and return its row list."
  (let ((pending (list task))
        (qg-elisp-variant--row-output nil)
        (qg-elisp-variant--reads qg-elisp-variant--reads)
        (qg-elisp-variant--reads-stack nil))
    (while pending
      (let* ((current (pop pending))
             (handler (alist-get (car current) qg-elisp-variant--task-handlers)))
        (unless handler
          (error "Unknown variant task: %S" current))
        (dolist (child (reverse (funcall handler current)))
          (push child pending))))
    (nreverse qg-elisp-variant--row-output)))

(defun qg-elisp-variant--uses (source &optional context)
  "Read literals at SOURCE, including direct literals in CONTEXT."
  (qg-elisp-variant--run (list 'uses source context)))

(defun qg-elisp-variant--unquotes (source depth)
  "Read executable unquotes in the template at SOURCE and DEPTH."
  (qg-elisp-variant--run (list 'unquotes source depth)))

(defun qg-elisp-variant--pattern (source style)
  "Read literal patterns at SOURCE according to STYLE."
  (qg-elisp-variant--run (list 'pattern source style)))

(defun qg-elisp-variant--alist-rows (source)
  "Read the literal keys of the alist in SOURCE."
  (qg-elisp-variant--run (list 'alist source)))

(defun qg-elisp-variant--initializers (source context)
  "Read initializers in the binding list at SOURCE in CONTEXT."
  (qg-elisp-variant--run (list 'initializers source context)))

(defun qg-elisp-variant--top (source)
  "Read vocabulary literals written outside their tables in top-level SOURCE."
  (let* ((form (car-safe source))
         (head (car-safe form))
         (keys (when (memq head '(defconst defvar defcustom))
                 (qg-variant-table (car-safe (cdr-safe (cdr-safe form))))))
         (rows (qg-elisp-variant--uses source)))
    (when keys
      (setq keys (delete-dups
                  (seq-filter (lambda (key)
                                (and (> (length key) 1)
                                     (string-match-p "[[:alpha:]]" key)))
                              keys))))
    (if (> (length keys) 1)
        (seq-remove (lambda (row) (member (aref row 1) keys)) rows)
      rows)))

(defun qg-elisp-variant--rows (owner-reader forms)
  "Append positioned literal occurrences in FORMS to the rows from OWNER-READER."
  (let ((owners (funcall owner-reader forms))
        uses)
    (save-excursion
      (goto-char (point-min))
      (dolist (form forms)
        (setq uses (nconc uses (qg-elisp-variant--top
                                (qg-elisp-list-positioned-form form))))))
    (vconcat owners uses)))

(advice-add 'qg-variant-rows :around #'qg-elisp-variant--rows)

(provide 'qg-elisp-variant)
;;; qg-elisp-variant.el ends here
