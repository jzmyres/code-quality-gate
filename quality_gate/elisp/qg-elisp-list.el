;;; qg-elisp-list.el --- Read Lisp list expressions and source forms  -*- lexical-binding: t; -*-
;;; Commentary:
;;; Code:

(require 'cl-lib)
(require 'json)
(require 'qg-elisp-index)
(require 'qg-elisp-mask)
(require 'qg-elisp-walk)
(require 'seq)
(require 'subr-x)

(defun qg-elisp-list-quoted-p (head)
  "Return whether HEAD introduces quoted data."
  (eq head 'quote))

(defun qg-elisp-list-read (form quoted evaluated fallback)
  "Read FORM with QUOTED, EVALUATED or FALLBACK.
Pass the quoted datum or the evaluated list constructor's operands to
the respective reader.  Pass other forms to FALLBACK as written."
  (let ((head (car-safe form)))
    (cond ((qg-elisp-list-quoted-p head)
           (funcall quoted (cadr form)))
          ((eq head 'list) (funcall evaluated (cdr form)))
          (t (funcall fallback form)))))

(defun qg-elisp-list-positioned-form (form)
  "Return FORM with its starting position and advance over its text."
  (cons form (cadr (qg-elisp-mask-next))))

(defun qg-elisp-list-positioned-parts (source)
  "Return the list elements and positions of SOURCE."
  (when (consp (car source))
    (let ((members (qg-elisp-mask-members (cdr source))))
      (if (not (eq (char-after (cdr source)) ?\())
          (list source (cons (cadr (car source)) (cadar members)))
        (let ((rest (car source)) tail parts)
          (dolist (member members)
            (cond ((qg-elisp-mask-dot-p member) (setq tail t))
                  (tail (push (cons rest (cadr member)) parts))
                  (t (push (cons (pop rest) (cadr member)) parts))))
          (nreverse parts))))))

(defconst qg-elisp-list--definition-forms
  '((defun function qg-elisp-generality-function nil cdddr)
    (defmacro function qg-elisp-generality-function nil cdddr)
    (defsubst function qg-elisp-generality-function nil cdddr)
    (cl-defun function qg-elisp-generality-function nil cdddr)
    (cl-defmacro function qg-elisp-generality-function nil cdddr)
    (cl-defsubst function qg-elisp-generality-function cdddr)
    (cl-defgeneric function qg-elisp-generality-generic ignore)
    (cl-defmethod function qg-elisp-generality-method qg-elisp-generality-method-body)
    (define-derived-mode function)
    (define-minor-mode function)
    (define-globalized-minor-mode function)
    (defclass function qg-elisp-generality-class ignore)
    (defvar variable qg-elisp-generality-variable qg-elisp-generality-initializer nil t)
    (defvar-local variable qg-elisp-generality-variable qg-elisp-generality-initializer)
    (defconst variable qg-elisp-generality-variable qg-elisp-generality-initializer)
    (defcustom variable qg-elisp-generality-custom qg-elisp-generality-initializer))
  "Definition heads with their namespace, event reader and two body readers.
A final non-nil element says that a form without a value declares only its name.")

(defun qg-elisp-list-definition (head &optional form)
  "Return the entry of definition head HEAD, or nil when FORM is a declaration."
  (let ((entry (assq head qg-elisp-list--definition-forms)))
    (unless (and form (nth 5 entry) (null (cddr form)))
      (cdr entry))))

(defconst qg-elisp-list-body-readers
  '((lambda cddr nil parameters)
    (let qg-elisp-list-binding-body parallel variable)
    (let* qg-elisp-list-binding-body sequential variable)
    (with-environment-variables qg-elisp-list-binding-body sequential environment)
    (pcase-let qg-elisp-list-binding-body parallel)
    (pcase-let* qg-elisp-list-binding-body sequential)
    (cl-letf qg-elisp-list-binding-body parallel)
    (cl-letf* qg-elisp-list-binding-body sequential)
    (dlet qg-elisp-list-binding-body parallel)
    (condition-case qg-elisp-list-case-body)
    (condition-case-unless-debug qg-elisp-list-case-body)
    (ignore-errors cdr) (ignore-error cdr))
  "Readers and optional evaluation kinds for forms with special syntax.")

(defun qg-elisp-list-binding-order (head)
  "Return the initializer evaluation order of the binding form headed by HEAD."
  (nth 2 (assq head qg-elisp-list-body-readers)))

(defun qg-elisp-list-body-reader (head)
  "Return the reader for the evaluated parts of a form headed by HEAD."
  (or (when (qg-elisp-list-quoted-p head) #'ignore)
      (nth 3 (qg-elisp-list-definition head))
      (cadr (assq head qg-elisp-list-body-readers))))

(defun qg-elisp-list-unquote-elements (form depth recurse)
  "Traverse FORM's elements at nesting DEPTH, collecting RECURSE results.
RECURSE receives one form and its nesting depth and returns a list."
  (cond ((consp form)
         (nconc (qg-elisp-walk-later recurse (car form) depth)
                (qg-elisp-walk-later recurse (cdr form) depth)))
        ((vectorp form)
         (mapcan (lambda (item) (qg-elisp-walk-later recurse item depth)) (append form nil)))))

(defun qg-elisp-list--unquotes (form depth)
  "Return the evaluated subforms of the template FORM at nesting DEPTH."
  (pcase (car-safe form)
    ('\` (qg-elisp-walk-later #'qg-elisp-list--unquotes (cadr form) (1+ depth)))
    ((or '\, '\,@)
     (if (= depth 1)
         (list (cadr form))
       (qg-elisp-walk-later #'qg-elisp-list--unquotes (cadr form) (1- depth))))
    (_ (qg-elisp-list-unquote-elements form depth #'qg-elisp-list--unquotes))))

(defun qg-elisp-list-binding-body (form)
  "Return the body and binding initializers evaluated by FORM.
A pattern such as (let NAME VALUE) has no binding list."
  (let ((bindings (cadr form)))
    (append (when (listp bindings)
              (mapcar (lambda (binding) (car-safe (cdr-safe binding))) bindings))
            (nthcdr 2 form))))

(defun qg-elisp-list-case-body (form)
  "Return the protected expression and the handler bodies evaluated by FORM."
  (cons (nth 2 form) (apply #'append (mapcar #'cdr-safe (nthcdr 3 form)))))

(defun qg-elisp-list-children (form head)
  "Read the parts of FORM evaluated by HEAD."
  (let ((reader (qg-elisp-list-body-reader head)))
    (cond ((eq head '\`) (qg-elisp-walk-rows #'qg-elisp-list--unquotes (cadr form) 1))
          (reader (copy-sequence (funcall reader form)))
          (t (let (items)
               (while (consp form)
                 (push (pop form) items))
               items)))))

(defun qg-elisp-list-manifest (&rest options)
  "Read the batch manifest named on the command line with OPTIONS."
  (with-temp-buffer
    (insert-file-contents (pop command-line-args-left))
    (apply #'json-parse-buffer :array-type 'list options)))

(defun qg-elisp-list--nested-definitions (form)
  "Return the head of each function and class definition inside FORM."
  (cond
   ((not (consp form)) nil)
   ((memq (car form) '(quote function)) nil)
   ((or (memq (car form) '(cl-defstruct define-global-minor-mode))
        (eq (car (qg-elisp-list-definition (car form))) 'function))
    (cons (car form) (qg-elisp-walk-later #'qg-elisp-list--nested-definitions (cdr form))))
   (t (nconc (qg-elisp-walk-later #'qg-elisp-list--nested-definitions (car form))
             (qg-elisp-walk-later #'qg-elisp-list--nested-definitions (cdr form))))))

(defun qg-elisp-list--definition-count (form)
  "Count function and class definitions inside FORM."
  (length (qg-elisp-walk-rows #'qg-elisp-list--nested-definitions form)))

(defun qg-elisp-list--program-definitions (text)
  "Return the definition count when TEXT is Emacs Lisp, else nil."
  (with-temp-buffer
    (insert text)
    (condition-case result
        (qg-elisp-mask-read t)
      (error
       (unless (memq (car result) '(invalid-read-syntax end-of-file error))
         (signal (car result) (cdr result))))
      (:success (cl-loop for entry in result sum (qg-elisp-list--definition-count entry))))))

(defun qg-elisp-list--string-values ()
  "Return rows of line and text for string literals in the current buffer."
  (vconcat (mapcar (lambda (entry) (vector (line-number-at-pos (cadr entry)) (car entry)))
                   (qg-elisp-index-strings))))

(defun qg-elisp-list--string-values-main ()
  "Write the string literal rows for each path in the batch manifest."
  (qg-elisp-list-report (lambda (_forms) (qg-elisp-list--string-values))))

(defun qg-elisp-list--program-counts-main ()
  "Write the program definition count for each text in the batch manifest."
  (let ((texts (qg-elisp-list-manifest)))
    (princ (qg-elisp-mask-json-encode
            (vconcat (mapcar (lambda (text)
                               (or (qg-elisp-list--program-definitions text) 0))
                             texts))))))

(defvar qg-elisp-list--read-forms #'qg-elisp-mask-read
  "Function reading forms from the decoded source buffer.")

(defun qg-elisp-list-read-file (path)
  "Read PATH without evaluating it and return its decoded text and forms."
  (let ((caller-buffer (current-buffer))
        (error-line 1)
        (error-stage "preparation")
        (read-shorthands hack-read-symbol-shorthands-function)
        shorthand-source-buffer
        content forms)
    (condition-case failure
        (handler-bind
            ((error
              (lambda (_failure)
                (setq error-line
                      (cond
                       ((eq (current-buffer) caller-buffer) 1)
                       ((and shorthand-source-buffer
                             (not (eq (current-buffer) shorthand-source-buffer)))
                        (+ (line-number-at-pos)
                           (with-current-buffer shorthand-source-buffer
                             (1- (line-number-at-pos)))))
                       (t (line-number-at-pos)))))))
          (let ((after-load-alist nil)
                (after-load-functions nil)
                (hack-read-symbol-shorthands-function
                 (when read-shorthands
                   (lambda ()
                     (setq shorthand-source-buffer (current-buffer))
                     (unwind-protect
                         (funcall read-shorthands)
                       (setq shorthand-source-buffer nil))))))
            (access-file (expand-file-name path) "Opening input file")
            (load-with-code-conversion
             (expand-file-name path) path nil t
             (lambda (buffer _filename)
               (setq error-stage "reader")
               (with-current-buffer buffer
                 (setq forms (funcall qg-elisp-list--read-forms))
                 (setq content (buffer-string)))))
            (list content forms)))
      (error
       (let ((detail (error-message-string failure)))
         (list (list 'reader-error error-line error-stage
                     (format "Emacs Lisp source with a %s error (%s)" error-stage detail)
                     detail)))))))

(defun qg-elisp-list-at-source (content function)
  "Use decoded CONTENT for source positions while calling FUNCTION."
  (with-temp-buffer
    (insert content)
    (let ((symbols-with-pos-enabled t))
      (funcall function))))

(defun qg-elisp-list-error (path input)
  "Describe the source failure in INPUT at PATH with its line and stage."
  (let ((failure (car input)))
    (format "line %s at %s:%s: Emacs Lisp source with a %s error (%s)"
            (nth 1 failure) path (nth 1 failure) (nth 2 failure) (nth 4 failure))))

(defun qg-elisp-list-file (path reader)
  "Read PATH without evaluation and return its report using READER."
  (let ((input (qg-elisp-list-read-file path)))
    (if (stringp (car input))
        (condition-case failure
            (qg-elisp-list-at-source
             (car input)
             (lambda ()
               (list path (funcall reader (cadr input)) nil)))
          (error (list path nil (error-message-string failure))))
      (list path nil (qg-elisp-list-error path input)))))

(defun qg-elisp-list-report (reader)
  "Write one reader report for every path in the batch manifest using READER."
  (princ (qg-elisp-mask-json-encode
          (vconcat
           (mapcar
            (lambda (path)
              (pcase-let ((`(,name ,result ,error)
                           (qg-elisp-list-file path reader)))
                (if error
                    (vector name nil error)
                  (vector name (vconcat result) nil))))
            (qg-elisp-list-manifest))))))

(defun qg-elisp-list--doc-index (head form)
  "Locate documentation in FORM with HEAD, keeping lone string bodies as code."
  (let* ((reader (cadr (qg-elisp-list-definition head)))
         (position (if (eq reader 'qg-elisp-generality-method)
                       (+ 3 (length (seq-take-while (lambda (arg) (not (listp arg))) (cddr form))))
                     (get head 'doc-string-elt))))
    (when (and (integerp position)
               (or (nthcdr (1+ position) form)
                   (not (or (memq reader '(qg-elisp-generality-function qg-elisp-generality-method))
                            (memq head '(lambda pcase-lambda define-inline))))))
      position)))

(defun qg-elisp-list--strip-doc (form)
  "Remove the documentation in FORM without copying shared expressions."
  (let* ((head (car form))
         (index (and (symbolp head) (qg-elisp-list--doc-index head form))))
    (cond
     ((and index (stringp (nth index form))) (pop (nthcdr index form)))
     ((and (eq head 'defvar-keymap) (stringp (plist-get (cddr form) :doc)))
      (cl-remf (cddr form) :doc)))))

(defun qg-elisp-list--code-forms ()
  "Read the code of the current buffer, retaining shared and circular data."
  (require 'eieio)
  (let* ((print-circle t)
         (print-gensym t)
         (forms (mapcar #'car (qg-elisp-mask-entries (point-min) (point-max))))
         (pending (copy-sequence forms))
         (seen (make-hash-table :test #'eq)))
    (while pending
      (let ((form (pop pending)))
        (when (and (proper-list-p form) (not (gethash form seen))
                   (or (not (eq (car form) 'function)) (functionp (cadr form))))
          (puthash form t seen)
          (qg-elisp-list--strip-doc form)
          (setq pending (nconc (qg-elisp-list-children form (car form)) pending)))))
    (list (prin1-to-string forms))))

(provide 'qg-elisp-list)
;;; qg-elisp-list.el ends here
