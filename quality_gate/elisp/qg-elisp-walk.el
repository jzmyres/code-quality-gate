;;; qg-elisp-walk.el --- Walk forms of any depth and shape  -*- lexical-binding: t; -*-
;;; Commentary:
;;; Code:

(require 'cl-lib)
(require 'seq)
(require 'subr-x)

(defvar qg-elisp-walk--running nil
  "Whether a walk is collecting rows.")

(defvar qg-elisp-walk--scope nil
  "Variables that a postponed call sees as they were when it was postponed.")

(defconst qg-elisp-walk--step (make-symbol "step")
  "Tag that tells a postponed step from a row.")

(defconst qg-elisp-walk--group (make-symbol "group")
  "Item that starts the rows of one group of a gathering step.")

(defconst qg-elisp-walk--shapes
  '(listp sequencep symbolp symbol-with-pos-p)
  "Predicates that fail when a form lacks the shape its head suggests.")

(defun qg-elisp-walk-keep (&rest variables)
  "Give each postponed call the values that VARIABLES have when it is postponed."
  (setq qg-elisp-walk--scope (append variables qg-elisp-walk--scope)))

(defun qg-elisp-walk--call (step groups)
  "Return the rows of the call that STEP postponed, given the finished GROUPS.
A form without the shape that the function expects is data and has no rows."
  (pcase-let ((`[,_ ,values ,function ,arguments ,count] step))
    (cl-mapc #'set qg-elisp-walk--scope values)
    (condition-case failure
        (apply function (if count
                            (cons (nreverse (mapcar #'reverse (seq-take groups count))) arguments)
                          arguments))
      (wrong-type-argument
       (unless (memq (cadr failure) qg-elisp-walk--shapes)
         (signal (car failure) (cdr failure)))))))

(defun qg-elisp-walk--collect (pending)
  "Replace each step in PENDING by its rows and return all rows in order."
  (let ((qg-elisp-walk--running t)
        (outside (mapcar #'symbol-value qg-elisp-walk--scope))
        (groups (list nil)))
    (unwind-protect
        (while pending
          (let ((item (pop pending)))
            (cond ((eq item qg-elisp-walk--group) (push nil groups))
                  ((and (recordp item) (eq (aref item 0) qg-elisp-walk--step))
                   (setq pending (append (qg-elisp-walk--call item groups) pending)
                         groups (nthcdr (or (aref item 4) 0) groups)))
                  (t (push item (car groups))))))
      (cl-mapc #'set qg-elisp-walk--scope outside))
    (nreverse (car groups))))

(defun qg-elisp-walk--postpone (leading count function arguments)
  "Put LEADING before a call of FUNCTION with ARGUMENTS after COUNT groups.
Outside a walk, return the rows that they stand for."
  (let ((all (append leading
                     (list (record qg-elisp-walk--step
                                   (mapcar #'symbol-value qg-elisp-walk--scope)
                                   function arguments count)))))
    (if qg-elisp-walk--running all (qg-elisp-walk--collect all))))

(defun qg-elisp-walk-later (function &rest arguments)
  "Return the rows of FUNCTION called with ARGUMENTS.
Inside a walk the call is postponed, so nested forms use no Lisp stack."
  (qg-elisp-walk--postpone nil nil function arguments))

(defun qg-elisp-walk-gather (groups function &rest arguments)
  "Return the rows of FUNCTION called with the finished rows of GROUPS.
FUNCTION takes the list of groups and then ARGUMENTS."
  (qg-elisp-walk--postpone (mapcan (lambda (group) (cons qg-elisp-walk--group group)) groups)
                           (length groups) function arguments))

(defun qg-elisp-walk-rows (function &rest arguments)
  "Return the finished rows of FUNCTION called with ARGUMENTS."
  (let ((qg-elisp-walk--running nil))
    (apply #'qg-elisp-walk-later function arguments)))

(defun qg-elisp-walk-elements (form)
  "Return the elements of the list FORM without the tail of a dotted list."
  (let (elements)
    (while (consp form)
      (push (pop form) elements))
    (nreverse elements)))

(defun qg-elisp-walk--members (form depth)
  "Return the texts of the members of FORM inside DEPTH templates.
FORM is a list, a vector or a record."
  (let ((members (if (consp form)
                     (qg-elisp-walk-elements form)
                   (mapcar (lambda (index) (aref form index))
                           (number-sequence 0 (1- (length form))))))
        (tail (when (consp form) (cdr (last form)))))
    (cdr (nconc (mapcan (lambda (member)
                          (cons " " (qg-elisp-walk-later #'qg-elisp-walk--text member depth)))
                        members)
                (when tail (cons " . " (qg-elisp-walk-later #'qg-elisp-walk--text tail depth)))))))

(defun qg-elisp-walk--prefix (form depth)
  "Return the prefix that stands for the head of FORM inside DEPTH templates."
  (when (and (eq (proper-list-p form) 2) (symbolp (car form)))
    (let* ((sample (list (car form) nil))
           (text (if (> depth 0)
                     (substring (prin1-to-string (list '\` sample)) 1)
                   (prin1-to-string sample))))
      (unless (string-prefix-p "(" text)
        (string-remove-suffix "nil" text)))))

(defun qg-elisp-walk--operand-depth (head depth)
  "Return how many templates surround the operand of HEAD inside DEPTH templates."
  (cond ((eq head '\`) (1+ depth))
        ((memq head '(\, \,@)) (1- depth))
        (t depth)))

(defun qg-elisp-walk--text (form depth)
  "Return the pieces of the printed text of FORM inside DEPTH templates."
  (let ((prefix (qg-elisp-walk--prefix form depth)))
    (cond (prefix
           (cons prefix (qg-elisp-walk-later #'qg-elisp-walk--text (cadr form)
                                             (qg-elisp-walk--operand-depth (car form) depth))))
          ((consp form) `("(" ,@(qg-elisp-walk--members form depth) ")"))
          ((vectorp form) `("[" ,@(qg-elisp-walk--members form depth) "]"))
          ((recordp form) `("#s(" ,@(qg-elisp-walk--members form depth) ")"))
          (t (list (prin1-to-string form))))))

(defun qg-elisp-walk-print (form)
  "Return the text that the printer gives FORM, with plain symbols."
  (let ((print-symbols-bare t))
    (apply #'concat (qg-elisp-walk-rows #'qg-elisp-walk--text form 0))))

(provide 'qg-elisp-walk)
;;; qg-elisp-walk.el ends here
