;;; qg-elisp-mutation.el --- Source edits for Lisp mutation testing  -*- lexical-binding: t; -*-
;;; Commentary:
;;; Code:

(require 'cl-lib)
(require 'json)
(require 'subr-x)
(require 'qg-shape)
(require 'qg-elisp-list)
(require 'qg-elisp-mask)
(require 'qg-elisp-generality)
(require 'qg-elisp-walk)

(defconst qg-elisp-mutation--comparisons
  '((< . <=) (> . >=) (= . /=))
  "Pairs of comparison operators that can replace each other.")

(defconst qg-elisp-mutation--short-circuit
  (list #'and #'or)
  "Short-circuit operators whose operands can return from a form.")

(defvar qg-elisp-mutation--edits nil
  "Edits collected while walking one form.")

(defun qg-elisp-mutation--swap (name)
  "Return the replacement spelling for operator NAME."
  (when-let* ((pair (or (assq name qg-elisp-mutation--comparisons)
                       (rassq name qg-elisp-mutation--comparisons))))
    (symbol-name (if (eq name (car pair)) (cdr pair) (car pair)))))

(defun qg-elisp-mutation--logical-swap (name)
  "Replace short-circuit operator NAME with its opposite."
  (when (memq name qg-elisp-mutation--short-circuit)
    (pcase-let ((`(,first ,second) qg-elisp-mutation--short-circuit))
      (symbol-name (if (eq name first) second first)))))

(defun qg-elisp-mutation--children (entry)
  "Return the direct members of the list at ENTRY, keeping their bounds."
  (let ((node (qg-elisp-mask-node (nth 1 entry))))
    (when (and node (eq (nth 3 node) 'list))
      (mapcar (lambda (child)
                (list (nth 0 child) (nth 1 child) (nth 2 child)))
              (nth 4 node)))))

(defun qg-elisp-mutation--position (position)
  "Describe POSITION by its line and UTF-8 byte column."
  (save-excursion
    (goto-char position)
    (let ((prefix (buffer-substring-no-properties (line-beginning-position) position)))
      (list (line-number-at-pos) (length (encode-coding-string prefix 'utf-8-unix))))))

(defun qg-elisp-mutation--edit (entry operator replacement)
  "Replace ENTRY with REPLACEMENT and label the edit OPERATOR."
  (vconcat (qg-elisp-mutation--position (nth 1 entry))
           (qg-elisp-mutation--position (nth 2 entry))
           (list operator replacement)))

(defun qg-elisp-mutation--text (entry)
  "Return ENTRY's original spelling."
  (buffer-substring-no-properties (nth 1 entry) (nth 2 entry)))

(defun qg-elisp-mutation--boolean (entry)
  "Flip literal boolean ENTRY, leaving quoted forms alone."
  (when (memq (char-after (nth 1 entry)) '(?t ?n))
    (let ((replacement (if (car entry) "nil" "t")))
      (list (qg-elisp-mutation--edit entry replacement replacement)))))

(defun qg-elisp-mutation--atom (entry returned)
  "Generate an edit for atom ENTRY, which may be RETURNED."
  (let ((form (car entry)))
    (cond
     ((integerp form)
      (list (qg-elisp-mutation--edit entry "n+1" (number-to-string (1+ form)))))
     ((and returned (memq form '(t nil)))
      (qg-elisp-mutation--boolean entry)))))

(defun qg-elisp-mutation--drop-not (entry operand)
  "Replace negation ENTRY with its OPERAND."
  (qg-elisp-mutation--edit
   entry (if (eq (car-safe (car operand)) 'eq) "eq" "drop not")
   (qg-elisp-mutation--text operand)))

(defun qg-elisp-mutation--operator (entry head entries)
  "Generate edits for ENTRY with operator HEAD and operand ENTRIES."
  (let* ((name (car-safe head))
         (swap (or (qg-elisp-mutation--swap name)
                   (qg-elisp-mutation--logical-swap name))))
    (cond
     (swap (list (qg-elisp-mutation--edit head swap swap)))
     ((eq name 'eq)
      (list (qg-elisp-mutation--edit
             entry "not eq" (concat "(not " (qg-elisp-mutation--text entry) ")"))))
     ((and (eq name 'not) (= (length entries) 1))
      (list (qg-elisp-mutation--drop-not entry (car entries)))))))

(defun qg-elisp-mutation--negated-equality-p (head operands)
  "Recognize HEAD with an equality call as its only OPERANDS entry."
  (and (eq head 'not) (= (length operands) 1)
       (eq (car-safe (car-safe (car operands))) 'eq)))

(defconst qg-elisp-mutation--operand-readers
  (list (cons 'if 'qg-elisp-mutation--task-if)
        (cons 'when 'qg-elisp-mutation--task-when)
        (cons 'unless 'qg-elisp-mutation--task-when)
        (cons 'progn 'qg-elisp-mutation--task-body)
        (cons 'save-excursion 'qg-elisp-mutation--task-body)
        (cons 'save-restriction 'qg-elisp-mutation--task-body)
        (cons 'save-current-buffer 'qg-elisp-mutation--task-body)
        (cons 'setq 'qg-elisp-mutation--task-assignments)
        (cons 'setq-default 'qg-elisp-mutation--task-assignments)
        (cons 'interactive 'qg-elisp-mutation--ignore)
        (cons 'declare 'qg-elisp-mutation--ignore))
  "Operand list task builders by form head.")

(defun qg-elisp-mutation--shared-reader (head)
  "Choose a mutation reader based on the shared evaluation rules for HEAD."
  (let ((rule (or (qg-elisp-generality-form-reader head)
                  (qg-elisp-list-body-reader head))))
    (cond
     ((eq rule #'ignore) 'qg-elisp-mutation--ignore)
     ((eq rule #'qg-elisp-list-binding-body) 'qg-elisp-mutation--task-bindings)
     ((eq rule #'qg-elisp-generality-cond-body) 'qg-elisp-mutation--task-branches)
     ((qg-elisp-list-definition head) 'qg-elisp-mutation--ignore))))

(defun qg-elisp-mutation--ignore (_entries _returned)
  "Return no child tasks."
  nil)

(defun qg-elisp-mutation--task-body (entries returned)
  "Return tasks that walk ENTRIES, propagating RETURNED to the last form."
  (let ((rest (qg-elisp-walk-elements entries)) tasks)
    (while (consp rest)
      (let ((entry (pop rest)))
        (push (list 'form entry (and returned (null rest))) tasks)))
    (nreverse tasks)))

(defun qg-elisp-mutation--task-branches (entries returned)
  "Return tasks that walk clause ENTRIES with RETURNED."
  (let ((rest (qg-elisp-walk-elements entries)) tasks)
    (while (consp rest)
      (let* ((clause (pop rest))
             (children (qg-elisp-mutation--children clause)))
        (setq tasks (append tasks
                            (list (list 'body children returned))))))
    tasks))

(defun qg-elisp-mutation--task-bindings (entries returned)
  "Return tasks for binding form operands ENTRIES with RETURNED."
  (let ((bindings (qg-elisp-mutation--children (car-safe entries))) tasks)
    (while (consp bindings)
      (let* ((binding (pop bindings))
             (children (qg-elisp-mutation--children binding)))
        (setq tasks (append tasks (list (list 'body (cdr-safe children) nil))))))
    (append tasks (list (list 'body (cdr-safe entries) returned)))))

(defun qg-elisp-mutation--task-assignments (entries returned)
  "Return tasks for assignment form operands ENTRIES with RETURNED."
  (let ((rest entries) values)
    (while (consp rest)
      (pop rest)
      (when (consp rest)
        (let ((value (pop rest)))
          (when value (push value values)))))
    (list (list 'body (nreverse values) returned))))

(defun qg-elisp-mutation--task-if (entries returned)
  "Return tasks for an if form ENTRIES with RETURNED."
  (let ((first (car-safe entries))
        (rest (cdr-safe entries))
        (second (car-safe (cdr-safe entries)))
        (tail (cdr-safe (cdr-safe entries))))
    (append (list (list 'form first nil)
                  (list 'form second returned))
            (when tail (list (list 'body tail returned))))))

(defun qg-elisp-mutation--task-when (entries returned)
  "Return tasks for a when form ENTRIES with RETURNED."
  (append (list (list 'form (car-safe entries) nil))
          (when (cdr-safe entries)
            (list (list 'body (cdr-safe entries) returned)))))

(defun qg-elisp-mutation--operand-tasks (name operands returned)
  "Return operand tasks for NAME with OPERANDS and RETURNED."
  (let ((builder (or (alist-get name qg-elisp-mutation--operand-readers)
                     (qg-elisp-mutation--shared-reader name))))
    (cond
     (builder (funcall builder operands returned))
     ((memq name qg-elisp-mutation--short-circuit)
      (mapcar (lambda (entry) (list 'form entry returned))
              (qg-elisp-walk-elements operands)))
     (t (list (list 'body operands nil))))))

(defun qg-elisp-mutation--step (task)
  "Process one mutation TASK and return its child tasks."
  (pcase-let ((`(,kind . ,arguments) task))
    (cond
     ((eq kind 'form)
      (pcase-let ((`(,entry ,returned) arguments))
        (when entry
          (if (consp (car entry))
              (when-let* ((items (qg-elisp-mutation--children entry)))
                (let* ((head (car items))
                       (operands (cdr items))
                       (name (car-safe head)))
                  (dolist (edit (qg-elisp-mutation--operator entry head operands))
                    (push edit qg-elisp-mutation--edits))
                  (cond
                   ((qg-elisp-mutation--negated-equality-p name operands)
                    (let* ((inner (car-safe operands))
                           (children (and inner
                                          (qg-elisp-mutation--children inner))))
                      (when children
                        (list (list 'body (cdr-safe children) nil)))))
                   (t (qg-elisp-mutation--operand-tasks
                       name operands returned)))))
            (dolist (edit (qg-elisp-mutation--atom entry returned))
              (push edit qg-elisp-mutation--edits))
            nil))))
     ((eq kind 'body)
      (qg-elisp-mutation--task-body (car arguments) (cadr arguments))))))

(defun qg-elisp-mutation--collect (entries returned)
  "Collect edits for the list of ENTRIES, propagating RETURNED."
  (let ((pending (list (list 'body entries returned)))
        (qg-elisp-mutation--edits nil))
    (while pending
      (dolist (child (reverse (qg-elisp-mutation--step (pop pending))))
        (push child pending)))
    (nreverse qg-elisp-mutation--edits)))

(defun qg-elisp-mutation--definition (head)
  "Read a selected definition at HEAD and generate edits for its body.
The first edit marks where a call enters the body and changes nothing."
  (let* ((node (qg-elisp-mask-head-node head))
         (end (and node (nth 2 node)))
         (entry (and node (list (nth 0 node) (nth 1 node) (nth 2 node))))
         (body (and entry (nthcdr 3 (qg-elisp-mutation--children entry))))
         (entry-body body))
    (when entry
      (when (and entry-body (stringp (car-safe (car entry-body)))
                 (cdr entry-body))
        (pop entry-body))
      (while (and entry-body
                  (memq (car-safe (car-safe (car entry-body)))
                        '(declare interactive)))
        (pop entry-body))
      (let ((marker (or (car entry-body) (list nil (1- end) end))))
        (cons (qg-elisp-mutation--edit marker "reach"
                                       (qg-elisp-mutation--text marker))
              (qg-elisp-mutation--collect body t))))))

(defun qg-elisp-mutation--main ()
  "Write the mutation spans for the selected definition in the manifest."
  (let* ((qg-elisp-mutation--name (pop command-line-args-left))
         (qg-elisp-mutation--line (string-to-number (pop command-line-args-left)))
         (qg-elisp-mutation--report nil))
    (advice-add 'qg-shape-definition :before
      (lambda (form head _enclosing)
        (let ((name (car-safe (cdr-safe form))))
          (when (and (symbolp name)
                     (equal (symbol-name name) qg-elisp-mutation--name)
                     (symbol-with-pos-p head)
                     (= (line-number-at-pos (symbol-with-pos-pos head))
                        qg-elisp-mutation--line))
            (setq qg-elisp-mutation--report
                  (vconcat (qg-elisp-mutation--definition head)))))))
    (pcase (json-parse-string
            (with-output-to-string
              (qg-shape-main)))
      (`[[,_ ,_ ,_ ,_ ,(and (pred stringp) failure) ,_ ,_]] (error "%s" failure)))
    (princ (json-encode qg-elisp-mutation--report))))

(provide 'qg-elisp-mutation)
;;; qg-elisp-mutation.el ends here
