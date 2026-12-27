;;; qg-elisp-mutation.el --- Source edits for Lisp mutation testing  -*- lexical-binding: t; -*-
;;; Commentary:
;;; Code:

(require 'cl-lib)
(require 'json)
(require 'subr-x)
(require 'qg-shape)
(require 'qg-elisp-index)
(require 'qg-elisp-list)
(require 'qg-elisp-mask)
(require 'qg-elisp-walk)
(require 'qg-elisp-generality)

(defconst qg-elisp-mutation--comparisons
  '((< . <=) (> . >=) (= . /=))
  "Pairs of comparison operators that can replace each other.")

(defconst qg-elisp-mutation--short-circuit
  (list #'and #'or)
  "Short-circuit operators whose operands can return from a form.")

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

(defun qg-elisp-mutation--entry (located)
  "Return the form of LOCATED with its buffer bounds as a list."
  (pcase-let ((`(,form ,start . ,end) located))
    (list form start end)))

(defun qg-elisp-mutation--children (entry)
  "Read the direct members of the list at ENTRY, keeping their bounds."
  (when (and (eq (char-after (nth 1 entry)) ?\() (proper-list-p (car entry)))
    (let ((members (qg-elisp-mask-members (nth 1 entry))))
      (unless (cl-some #'qg-elisp-mask-dot-p members)
        (mapcar #'qg-elisp-mutation--entry members)))))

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

(defun qg-elisp-mutation--body (entries returned)
  "Walk ENTRIES, propagating RETURNED to the last form."
  (let (edits)
    (while entries
      (let ((entry (pop entries)))
        (setq edits (nconc edits (qg-elisp-walk-later #'qg-elisp-mutation--form entry
                                                       (and returned (null entries)))))))
    edits))

(defun qg-elisp-mutation--branches (entries returned)
  "Walk the clauses in ENTRIES, propagating RETURNED to their final forms."
  (cl-mapcan (lambda (entry)
               (qg-elisp-mutation--body (qg-elisp-mutation--children entry) returned))
             entries))

(defun qg-elisp-mutation--binding (entry)
  "Walk the initializer of let binding ENTRY."
  (qg-elisp-mutation--body (cdr (qg-elisp-mutation--children entry)) nil))

(defun qg-elisp-mutation--bindings (entries returned)
  "Walk the binders of ENTRIES and propagate RETURNED into their body."
  (nconc (cl-mapcan #'qg-elisp-mutation--binding (qg-elisp-mutation--children (car entries)))
         (qg-elisp-mutation--body (cdr entries) returned)))

(defun qg-elisp-mutation--assignments (entries returned)
  "Walk the assigned values in ENTRIES, passing RETURNED to the final value."
  (qg-elisp-mutation--body
   (cl-loop for (_name value) on entries by #'cddr when value collect value)
   returned))

(defun qg-elisp-mutation--if (entries returned)
  "Walk an if condition and both branches of ENTRIES, which may be RETURNED."
  (nconc (qg-elisp-walk-later #'qg-elisp-mutation--form (car entries) nil)
         (qg-elisp-walk-later #'qg-elisp-mutation--form (cadr entries) returned)
         (qg-elisp-mutation--body (cddr entries) returned)))

(defun qg-elisp-mutation--when (entries returned)
  "Walk a conditional test and body in ENTRIES, which may be RETURNED."
  (nconc (qg-elisp-walk-later #'qg-elisp-mutation--form (car entries) nil)
         (qg-elisp-mutation--body (cdr entries) returned)))

(defconst qg-elisp-mutation--operand-readers
  (list (cons #'if #'qg-elisp-mutation--if)
        (cons #'when #'qg-elisp-mutation--when) (cons #'unless #'qg-elisp-mutation--when)
        (cons #'progn #'qg-elisp-mutation--body) (cons #'save-excursion #'qg-elisp-mutation--body)
        (cons #'save-restriction #'qg-elisp-mutation--body)
        (cons #'save-current-buffer #'qg-elisp-mutation--body)
        (cons #'setq #'qg-elisp-mutation--assignments) (cons #'setq-default #'qg-elisp-mutation--assignments)
        (cons #'interactive #'ignore) (cons #'declare #'ignore))
  "Readers for operand lists with special return semantics.")

(defun qg-elisp-mutation--shared-reader (head)
  "Choose a mutation reader based on the shared evaluation rules for HEAD."
  (let ((rule (or (qg-elisp-generality-form-reader head)
                  (qg-elisp-list-body-reader head))))
    (cond
     ((eq rule #'ignore) #'ignore)
     ((eq rule #'qg-elisp-list-binding-body) #'qg-elisp-mutation--bindings)
     ((eq rule #'qg-elisp-generality-cond-body) #'qg-elisp-mutation--branches)
     ((qg-elisp-list-definition head) #'ignore))))

(defun qg-elisp-mutation--operands (head entries returned)
  "Walk ENTRIES according to the evaluation and return semantics of HEAD."
  (let ((reader (or (alist-get head qg-elisp-mutation--operand-readers)
                    (qg-elisp-mutation--shared-reader head))))
    (cond
     (reader (funcall reader entries returned))
     ((memq head qg-elisp-mutation--short-circuit)
      (cl-mapcan (lambda (entry) (qg-elisp-walk-later #'qg-elisp-mutation--form entry returned))
                 entries))
     (t (qg-elisp-mutation--body entries nil)))))

(defun qg-elisp-mutation--drop-not (entry operand)
  "Replace negation ENTRY with its OPERAND."
  (qg-elisp-mutation--edit
   entry (if (eq (car-safe (car operand)) 'eq) "eq" "drop not")
   (qg-elisp-mutation--text operand)))

(defun qg-elisp-mutation--operator (entry head entries)
  "Generate edits for ENTRY with operator HEAD and operand ENTRIES."
  (let* ((name (car head))
         (swap (or (qg-elisp-mutation--swap name) (qg-elisp-mutation--logical-swap name))))
    (cond
     (swap (list (qg-elisp-mutation--edit head swap swap)))
     ((eq name 'eq)
      (list (qg-elisp-mutation--edit entry "not eq" (concat "(not " (qg-elisp-mutation--text entry) ")"))))
     ((and (eq name 'not) (= (length entries) 1))
      (list (qg-elisp-mutation--drop-not entry (car entries)))))))

(defun qg-elisp-mutation--negated-equality-p (head operands)
  "Recognize HEAD with an equality call as its only OPERANDS entry."
  (and (eq head 'not) (= (length operands) 1)
       (eq (car-safe (caar operands)) 'eq)))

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

(defun qg-elisp-mutation--form (entry returned)
  "Generate edits for an evaluated ENTRY that may be RETURNED."
  (when entry
    (if (consp (car entry))
        (when-let* ((items (qg-elisp-mutation--children entry)))
          (let* ((head (car items))
                 (operands (cdr items))
                 (name (car head)))
            (nconc (qg-elisp-mutation--operator entry head operands)
                   (if (qg-elisp-mutation--negated-equality-p name operands)
                       (qg-elisp-mutation--body
                        (cdr (qg-elisp-mutation--children (car operands))) nil)
                     (qg-elisp-mutation--operands name operands returned)))))
      (qg-elisp-mutation--atom entry returned))))

(defun qg-elisp-mutation--definition (head)
  "Read a selected definition at HEAD and generate edits for its body.
The first edit marks where a call enters the body and changes nothing."
  (save-excursion
    (goto-char (car (qg-elisp-index-list head)))
    (let* ((definition (qg-elisp-mutation--entry (qg-elisp-mask-next)))
           (body (nthcdr 3 (qg-elisp-mutation--children definition)))
           (entry-body body))
      (when (and (stringp (caar entry-body)) (cdr entry-body))
        (pop entry-body))
      (while (memq (car-safe (caar entry-body)) '(declare interactive))
        (pop entry-body))
      (let* ((end (nth 2 definition))
             (entry (or (car entry-body) (list nil (1- end) end))))
        (cons (qg-elisp-mutation--edit entry "reach" (qg-elisp-mutation--text entry))
              (qg-elisp-walk-rows #'qg-elisp-mutation--body body t))))))

(defun qg-elisp-mutation--main ()
  "Write the mutation spans for the selected definition in the manifest."
  (let* ((qg-elisp-mutation--name (pop command-line-args-left))
         (qg-elisp-mutation--line (string-to-number (pop command-line-args-left)))
         (qg-elisp-mutation--report nil))
    (advice-add 'qg-shape-definition :before
      (lambda (form head _enclosing)
        (when (and (equal (symbol-name (cadr form)) qg-elisp-mutation--name)
                   (= (line-number-at-pos (car (qg-elisp-index-list head))) qg-elisp-mutation--line))
          (setq qg-elisp-mutation--report
                (vconcat qg-elisp-mutation--report (qg-elisp-mutation--definition head))))))
    (pcase (json-parse-string
            (with-output-to-string
              (qg-shape-main)))
      (`[[,_ ,_ ,_ ,_ ,(and (pred stringp) failure) ,_ ,_]] (error "%s" failure)))
    (princ (qg-elisp-mask-json-encode qg-elisp-mutation--report))))

(provide 'qg-elisp-mutation)
;;; qg-elisp-mutation.el ends here
