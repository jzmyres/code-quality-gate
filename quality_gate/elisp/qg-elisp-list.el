;;; qg-elisp-list.el --- Read Lisp list expressions and source forms  -*- lexical-binding: t; -*-
;;; Commentary:
;;; Code:

(require 'cl-lib)
(require 'json)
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
           (funcall quoted (car-safe (cdr-safe form))))
          ((eq head 'list) (funcall evaluated (cdr-safe form)))
          (t (funcall fallback form)))))

(defun qg-elisp-list-positioned-form (form)
  "Return FORM with its starting position and advance over its text."
  (let ((node (qg-elisp-mask-node-at-point)))
    (cons form (and node (nth 1 node)))))

(defun qg-elisp-list--source (node)
  "Return the positioned source pair for reader NODE."
  (cons (nth 0 node) (nth 1 node)))

(defun qg-elisp-list--list-sources (form children dotted)
  "Pair FORM elements with CHILDREN, keeping a dotted tail as one source."
  (let ((rest form) (nodes children) (keep-tail dotted) parts)
    (while (consp nodes)
      (let ((node (pop nodes)))
        (if (and keep-tail (null nodes))
            (push (cons rest (nth 1 node)) parts)
          (push (cons (car-safe rest) (nth 1 node)) parts)
          (setq rest (cdr-safe rest)))))
    (nreverse parts)))

(defun qg-elisp-list-positioned-parts (source)
  "Return the list elements and positions of SOURCE."
  (when (consp (car source))
    (let ((node (qg-elisp-mask-node (cdr source))))
      (when node
        (pcase (nth 3 node)
          ((or 'list 'dotted)
           (qg-elisp-list--list-sources
            (car source) (nth 4 node) (eq (nth 3 node) 'dotted)))
          ('prefix
           (let ((child (car (nth 4 node))))
             (list source
                   (cons (car-safe (cdr-safe (car source))) (nth 1 child))))))))))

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
  (let ((entry (assq head qg-elisp-list--definition-forms))
        (rest (and (consp form) (cdr-safe form))))
    (unless (and form (nth 5 entry) (consp form)
                 (or (null rest) (null (cdr-safe rest))))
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
  (let ((pending (list (list :expand form depth)))
        (seen (make-hash-table :test 'eq))
        (rows nil))
    (while pending
      (pcase (pop pending)
        (`(:expand ,current ,at)
         (cond
          ((consp current)
           (unless (gethash current seen)
             (puthash current t seen)
             (push (list :visit (cdr current) at) pending)
             (push (list :visit (car current) at) pending)))
          ((vectorp current)
           (unless (gethash current seen)
             (puthash current t seen)
             (dolist (item (reverse (append current nil)))
               (push (list :visit item at) pending))))))
        (`(:visit ,current ,at)
         (setq rows (nconc rows (funcall recurse current at))))))
    rows))

(defun qg-elisp-list--unquotes (form depth)
  "Return the evaluated subforms of the template FORM at nesting DEPTH."
  (let ((pending (list (cons form depth)))
        (seen (make-hash-table :test 'eq))
        rows)
    (while pending
      (let* ((task (pop pending))
             (current (car task))
             (at (cdr task)))
        (pcase (car-safe current)
          ('\` (push (cons (car-safe (cdr-safe current)) (1+ at)) pending))
          ((or '\, '\,@)
           (let ((operand (car-safe (cdr-safe current))))
             (if (= at 1)
                 (push operand rows)
               (push (cons operand (1- at)) pending))))
          (_
           (cond
            ((consp current)
             (unless (gethash current seen)
               (puthash current t seen)
               (push (cons (cdr current) at) pending)
               (push (cons (car current) at) pending)))
            ((vectorp current)
             (unless (gethash current seen)
               (puthash current t seen)
               (dolist (item (reverse (append current nil)))
                 (push (cons item at) pending)))))))))
    (nreverse rows)))

(defun qg-elisp-list-binding-body (form)
  "Return the body and binding initializers evaluated by FORM."
  (let ((bindings (car-safe (cdr-safe form)))
        (inits nil))
    (while (consp bindings)
      (push (car-safe (cdr-safe (pop bindings))) inits))
    (append (nreverse inits)
            (qg-elisp-walk-elements (cdr-safe (cdr-safe form))))))

(defun qg-elisp-list-case-body (form)
  "Return the protected expression and the handler bodies evaluated by FORM."
  (let ((handlers nil)
        (rest (cdr-safe (cdr-safe (cdr-safe form)))))
    (while (consp rest)
      (let ((body (cdr-safe (pop rest))))
        (setq handlers (append handlers (qg-elisp-walk-elements body)))))
    (cons (car-safe (cdr-safe (cdr-safe form))) handlers)))

(defun qg-elisp-list--safe-tail (form count)
  "Return FORM without its first COUNT elements, stopping at a non-list tail."
  (let ((rest form) (left count))
    (while (and (consp rest) (> left 0))
      (setq rest (cdr rest) left (1- left)))
    rest))

(defun qg-elisp-list-children (form head)
  "Read the parts of FORM evaluated by HEAD."
  (let ((reader (qg-elisp-list-body-reader head)))
    (cond ((eq head '\`) (qg-elisp-list--unquotes (car-safe (cdr-safe form)) 1))
          ((memq reader '(cddr cdddr))
           (qg-elisp-walk-elements
            (qg-elisp-list--safe-tail form (if (eq reader 'cdddr) 3 2))))
          (reader (qg-elisp-walk-elements (funcall reader form)))
          (t (qg-elisp-walk-elements form)))))

(defun qg-elisp-list-manifest (&rest options)
  "Read the batch manifest named on the command line with OPTIONS."
  (with-temp-buffer
    (insert-file-contents (pop command-line-args-left))
    (apply #'json-parse-buffer :array-type 'list options)))

(defun qg-elisp-list--definition-count (form)
  "Count function and class definitions inside FORM."
  (let ((pending (list form))
        (seen (make-hash-table :test 'eq))
        (count 0))
    (while pending
      (let ((current (pop pending)))
        (when (and (consp current) (not (gethash current seen)))
          (puthash current t seen)
          (let ((head (car current)))
            (cond
             ((memq head '(quote function)))
             ((or (memq head '(cl-defstruct define-global-minor-mode))
                  (eq (car (qg-elisp-list-definition head)) 'function))
              (setq count (1+ count))
              (push (cdr current) pending))
             (t
              (push (cdr current) pending)
              (push (car current) pending)))))))
    count))

(defun qg-elisp-list--program-definitions (text)
  "Return the definition count when TEXT is Emacs Lisp, else nil."
  (condition-case failure
      (with-temp-buffer
        (insert text)
        (goto-char (point-min))
        (let ((read-circle t)
              (count 0))
          (while (progn (forward-comment (point-max)) (not (eobp)))
            (setq count (+ count (qg-elisp-list--definition-count (read (current-buffer))))))
          count))
    ((invalid-read-syntax end-of-file) (and failure nil))))

(defun qg-elisp-list--string-values ()
  "Return rows of line and text for string literals in the current buffer."
  (delay-mode-hooks (emacs-lisp-mode))
  (let ((literals (qg-elisp-mask-string-literals))
        rows)
    (dolist (literal literals)
      (push (vector (line-number-at-pos (cdr literal)) (car literal)) rows))
    (vconcat (nreverse rows))))

(defun qg-elisp-list--string-values-main ()
  "Write the string literal rows for each path in the batch manifest."
  (qg-elisp-list-report (lambda (_forms) (qg-elisp-list--string-values))))

(defun qg-elisp-list--program-counts-main ()
  "Write the program definition count for each text in the batch manifest."
  (let ((texts (qg-elisp-list-manifest)))
    (princ (json-encode
            (vconcat (mapcar (lambda (text)
                               (or (qg-elisp-list--program-definitions text) 0))
                             texts))))))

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
          (let ((hack-read-symbol-shorthands-function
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
                 (setq forms (qg-elisp-mask-read))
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
    (let ((read-circle t)
          (symbols-with-pos-enabled t))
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
  (princ (json-encode
          (vconcat
           (mapcar
            (lambda (path)
              (pcase-let ((`(,name ,result ,error)
                           (qg-elisp-list-file path reader)))
                (if error
                    (vector name nil error)
                  (vector name (vconcat result) nil))))
            (qg-elisp-list-manifest))))))

(provide 'qg-elisp-list)
;;; qg-elisp-list.el ends here
