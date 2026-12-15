"""Build invocations of trusted helpers in a clean batch Emacs."""
from pathlib import Path

from .elisp_tests import BATCH_PREFIX
from .run_state import READ_MANIFEST


def batch_command(
    helper: Path | None, form: str, load_path: tuple[str, ...] = (),
) -> list[str]:
    """Invoke a trusted Lisp helper in a clean batch Emacs."""
    if not load_path and helper is not None and helper.is_absolute():
        load_path = (str(helper.parent),)
    command = [*BATCH_PREFIX, "--eval", "(setq vc-handled-backends nil)"]
    for directory in load_path:
        command.extend(("-L", directory))
    if helper is not None:
        command.extend(("-l", str(helper)))
    return [*command, "--eval", form]


_POSITIONED_READER = r"""
(progn
  (require 'cl-lib)
  (require 'json)
  (require 'seq)
  (require 'subr-x)

  (defun qg-reader-file (path)
    (let ((read-circle nil)
          (caller-buffer (current-buffer))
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
              (load-with-code-conversion
               (expand-file-name path) path nil t
               (lambda (buffer _filename)
                 (setq error-stage "reader")
                 (with-current-buffer buffer
                   (setq content (buffer-string))
                   (goto-char (point-min))
                   (let ((load-read-function
                          (lambda (stream)
                            (let ((load-read-function nil)
                                  (symbols-with-pos-enabled t))
                              (push (read-positioning-symbols stream) forms))
                            nil)))
                     (eval-buffer buffer)))))
              (list content (nreverse forms))))
        (error
         (list (list 'reader-error error-line error-stage
                     (format "Emacs Lisp source with a %s error (%s)"
                             error-stage (error-message-string failure))))))))

  (defun qg-reader-at-source (content function)
    ;; Use the decoded text for positioned heads after the reader handler has exited.
    (with-temp-buffer
      (insert content)
      (let ((symbols-with-pos-enabled t))
        (funcall function))))

"""


_NAMES_FILE_READER = _POSITIONED_READER + READ_MANIFEST + r"""
  (defun qg-reader-names-file (path read-forms)
    (let ((input (qg-reader-file path)))
      (if (stringp (car input))
          (qg-reader-at-source
           (car input)
           (lambda () (vector path (vconcat (funcall read-forms (cadr input))) nil)))
        (vector path nil (nth 3 (car input))))))

  (defun qg-reader-print-names (read-forms)
    (princ (json-encode
            (vconcat (mapcar (lambda (path) (qg-reader-names-file path read-forms))
                             (qg-reader-manifest))))))
"""


NAMES_READER = _NAMES_FILE_READER + r"""
  (defun qg-names-row (symbol global)
    (when (and (symbolp symbol) (symbol-with-pos-p symbol))
      (let ((name (symbol-name symbol)))
        (unless (or (memq symbol '(nil t)) (string-prefix-p "&" name) (keywordp symbol))
          (vector (line-number-at-pos (symbol-with-pos-pos symbol)) name
                  (if global t :json-false))))))

  (defun qg-names-arguments (arguments)
    (mapcan (lambda (argument)
              (let ((name (if (consp argument) (car argument) argument)))
                (append (list (qg-names-row name nil))
                        (when (consp argument)
                          (cons (qg-names-row (nth 2 argument) nil)
                                (qg-names-forms (list (cadr argument))))))))
            arguments))

  (defun qg-names-bindings (bindings index)
    (mapcan (lambda (binding)
              (let ((name (if (consp binding) (car binding) binding)))
                (cons (unless index (qg-names-row name nil))
                      (when (consp binding) (qg-names-forms (cdr binding))))))
            bindings))

  (defun qg-names-clauses (clauses)
    (mapcan (lambda (clause) (qg-names-forms (cdr-safe clause))) clauses))

  (defun qg-names-assignments (operands)
    (let (rows)
      (while operands
        (push (qg-names-row (pop operands) nil) rows)
        (setq rows (nconc (qg-names-form (pop operands)) rows)))
      rows))

  (defun qg-names-definition (head)
    (pcase head
      ((or 'defun 'defmacro 'defsubst 'cl-defun 'cl-defmacro 'cl-defsubst
           'cl-defmethod 'cl-defgeneric 'cl-deftype) 'function)
      ((or 'defvar 'defvar-local 'defconst 'defcustom 'defvar-keymap 'defgroup
           'defface 'defclass 'cl-defstruct 'define-symbol-macro 'cl-define-compiler-macro
           'define-derived-mode 'define-minor-mode 'define-globalized-minor-mode) 'symbol)
      ((or 'defalias 'defvaralias 'define-obsolete-function-alias
           'define-obsolete-variable-alias 'define-error 'fset 'defsetf 'gv-define-setter
           'gv-define-simple-setter) 'quoted)))

  (defun qg-names-definition-rows (head operands kind)
    (let* ((operand (car operands))
           (name (cond ((and (eq head 'cl-defstruct) (consp operand)) (car operand))
                       ((memq (car-safe operand) '(quote function setf)) (cadr operand))
                       ((memq head '(defsetf gv-define-setter gv-define-simple-setter)) operand)
                       ((not (eq kind 'quoted)) operand))))
      (cons (unless (and (eq head 'defvar) (null (cdr operands)))
              (qg-names-row name t))
            (if (eq kind 'function)
                (let ((tail (seq-drop-while #'keywordp (cdr operands))))
                  (append (qg-names-arguments (car tail)) (qg-names-forms (cdr tail))))
              (qg-names-forms (cdr operands))))))

  (defun qg-names-unquotes (form depth)
    (pcase (car-safe form)
      ('\` (qg-names-unquotes (cadr form) (1+ depth)))
      ((or '\, '\,@)
       (if (= depth 1)
           (qg-names-form (cadr form))
         (qg-names-unquotes (cadr form) (1- depth))))
      (_ (cond ((consp form)
                (nconc (qg-names-unquotes (car form) depth)
                       (qg-names-unquotes (cdr form) depth)))
               ((vectorp form)
                (mapcan (lambda (item) (qg-names-unquotes item depth)) (append form nil)))))))

  (defun qg-names-form (form)
    (when (and (consp form) (proper-list-p form))
      (let* ((head (car form))
             (operands (cdr form))
             (kind (qg-names-definition head)))
        (if kind
            (qg-names-definition-rows head operands kind)
          (pcase head
            ('quote nil)
            ('\` (qg-names-unquotes (car operands) 1))
            ('function (qg-names-forms operands))
            ('lambda (nconc (qg-names-arguments (car operands))
                            (qg-names-forms (cdr operands))))
            ((or 'setq 'setq-default 'setopt) (qg-names-assignments operands))
            ((or 'cl-flet 'cl-labels 'cl-macrolet)
             (nconc (mapcan (lambda (definition)
                              (cons (qg-names-row (car definition) nil)
                                    (nconc (qg-names-arguments (cadr definition))
                                           (qg-names-forms (cddr definition)))))
                            (car operands))
                    (qg-names-forms (cdr operands))))
            ((or 'let 'let* 'if-let 'if-let* 'when-let 'when-let* 'and-let*)
             (let ((bindings (car operands)))
               (nconc (qg-names-bindings
                       (if (and (consp bindings) (symbolp (car bindings))
                                (memq head '(if-let when-let)))
                           (list bindings) bindings) nil)
                      (qg-names-forms (cdr operands)))))
            ((or 'dolist 'dotimes 'cl-dolist 'cl-dotimes 'dolist-with-progress-reporter)
             (nconc (qg-names-forms (cdar operands)) (qg-names-forms (cdr operands))))
            ((or 'cl-do 'cl-do*)
             (nconc (qg-names-bindings (car operands) t) (qg-names-forms (cdr operands))))
            ((or 'condition-case 'condition-case-unless-debug)
             (cons (qg-names-row (car operands) nil)
                   (nconc (qg-names-form (cadr operands)) (qg-names-clauses (cddr operands)))))
            ('cond (mapcan #'qg-names-forms operands))
            ((or 'pcase 'pcase-exhaustive 'cl-case 'cl-ecase 'cl-typecase)
             (nconc (qg-names-form (car operands)) (qg-names-clauses (cdr operands))))
            (_ (nconc (when (consp head) (qg-names-form head))
                      (qg-names-forms operands))))))))

  (defun qg-names-forms (forms)
    (when (proper-list-p forms)
      (mapcan #'qg-names-form forms)))

  (qg-reader-print-names (lambda (forms) (delq nil (qg-names-forms forms)))))
"""


DEFINITIONS_READER = _NAMES_FILE_READER + r"""
  (defun qg-definition-stub (name)
    (let ((print-length nil) (print-level nil))
      (prin1-to-string
       `(unless (fboundp ',name) (defun ,name (&rest _) (error "not implemented"))))))

  (defun qg-definitions (form)
    (when (and (consp form) (proper-list-p form))
      (pcase (car form)
        ((and (or 'defun 'cl-defun 'defmacro 'defvar 'defconst 'defcustom) head)
         (when (and (cdr form) (symbolp (cadr form)))
           (let ((name (bare-symbol (cadr form))))
             (list (vector (symbol-name name)
                           (when (memq head '(defun cl-defun defmacro))
                             (qg-definition-stub name)))))))
        ((or 'quote 'function '\`) nil)
        (_ (mapcan #'qg-definitions (cdr form))))))

  (qg-reader-print-names (lambda (forms) (mapcan #'qg-definitions forms))))
"""


MODULE_GRAPH_READER = _POSITIONED_READER + READ_MANIFEST + r"""
  (defvar qg-graph-bound-variables nil
    "Variables bound in the evaluation position currently being visited.")

  (defvar qg-graph-file-load-bases nil
    "File-relative variables visible through the current file's declarations and requires.")

  (defun qg-graph-quoted-symbol-p (form)
    (and (eq (proper-list-p form) 2)
         (eq (car form) 'quote)
         (symbolp (cadr form))))

  (defun qg-graph-outside (line head operand reason &optional lookup)
    (append (list (cons 'kind "outside") (cons 'line line)
                  (cons 'form (symbol-name head)) (cons 'operand operand) (cons 'reason reason)
                  (cons 'message (format "%s is outside the extractor" reason)))
            lookup))

  (defun qg-graph-canonical-filename-p (filename)
    (let ((case-fold-search nil))
      (seq-every-p (lambda (part)
                     (and (not (member part '("." "..")))
                          (string-match-p
                           (rx string-start (+ (any "A-Za-z0-9._+-")) string-end)
                           part)))
                   (split-string filename "/" nil))))

  (defun qg-graph-head-line (form)
    (line-number-at-pos (symbol-with-pos-pos (car form))))

  (defun qg-graph-operand (operand)
    (let ((print-symbols-bare t)
          (print-escape-newlines t))
      (cond ((stringp operand) operand)
            ((qg-graph-quoted-symbol-p operand) (symbol-name (cadr operand)))
            (t (prin1-to-string operand)))))

  (defun qg-graph-feature (operand)
    (and (qg-graph-quoted-symbol-p operand) (bare-symbol (cadr operand))))

  (defun qg-graph-feature-key (feature)
    (vconcat (string-to-list (string-to-multibyte (symbol-name feature)))))

  (defun qg-graph-feature-problem (operand feature)
    (cond ((not (qg-graph-quoted-symbol-p operand)) "computed")
          ((not (eq feature (intern-soft feature))) "uninterned")))

  (defun qg-graph-feature-evidence (feature problem)
    (when (not problem)
      (list (cons 'feature-key (qg-graph-feature-key feature)))))

  (defun qg-graph-file-evidence (name append-suffix exact)
    (list (cons 'names (vconcat (when (and name exact) (list name))
                                (when (and name append-suffix) (list (concat name ".el")))))))

  (defun qg-graph-filename-lookup (line head operand filename name append-suffix must-suffix)
    (list (cons 'kind "filename-lookup") (cons 'line line)
          (cons 'form (symbol-name head)) (cons 'operand operand)
          (cons 'description (format "%s filename '%s'" head filename))
          (cons 'name name)
          (cons 'exact (if (or (not must-suffix) (string-suffix-p ".el" name)) t :json-false))
          (cons 'append (if append-suffix t :json-false))))

  (defun qg-graph-require (form line operand role)
    (let* ((feature-operand (cadr form))
           (feature (qg-graph-feature feature-operand))
           (feature-problem (qg-graph-feature-problem feature-operand feature))
           (filename (nth 2 form))
           (filename-problem
            (cond ((and (stringp filename) (not (qg-graph-canonical-filename-p filename)))
                   "noncanonical")
                  ((not (or (stringp filename) (null filename))) "computed")))
           (problem
            (cond ((and feature-problem filename-problem)
                   (format "require with a %s feature and a %s filename"
                           feature-problem filename-problem))
                  (feature-problem (format "%s require feature" feature-problem))
                  (filename-problem (format "%s require filename" filename-problem)))))
      (cond (problem (qg-graph-outside line 'require
                                      (if (and filename-problem (not feature-problem))
                                          (qg-graph-operand filename)
                                        operand)
                                      problem
                                      (append
                                       (qg-graph-feature-evidence feature feature-problem)
                                       (when (stringp filename)
                                         (qg-graph-file-evidence
                                          (and (not filename-problem) filename) t t)))))
            (t
             (let ((lookup
                    (if filename
                        (qg-graph-filename-lookup line 'require filename filename filename t nil)
                      (list (cons 'kind "feature-lookup") (cons 'line line)
                            (cons 'operand operand) (cons 'feature-key (qg-graph-feature-key feature))
                            (cons 'description (format "require feature '%S'" feature))))))
               (if (eq role 'deferred) (cons '(deferred . t) lookup) lookup))))))

  (defun qg-graph-provide (form line operand arity)
    (let* ((feature-operand (cadr form))
           (feature (qg-graph-feature feature-operand))
           (problem (qg-graph-feature-problem feature-operand feature))
           (subfeatures (nth 2 form)))
      (cond (problem (qg-graph-outside line 'provide operand (format "%s provide feature" problem)))
            ((not (or (null subfeatures)
                      (and (eq (proper-list-p subfeatures) 2)
                           (eq (car subfeatures) 'quote)
                           (listp (cadr subfeatures)))))
             (qg-graph-outside line 'provide operand "provide with unsupported arguments"))
            (t (list 'provide line feature (= arity 2))))))

  (defun qg-graph-relative-path-p (path)
    (and (stringp path) (not (string-empty-p path))
         (not (string-prefix-p "/" path))
         (not (string-prefix-p "~" path))
         (not (string-match-p "[$:[:cntrl:]]" path))
         (not (string-search "\\" path))))

  (defun qg-graph-path-parts (path prefix)
    (catch 'escape
      (let ((parts (reverse prefix)))
        (dolist (part (split-string path "/" t))
          (cond ((equal part "."))
                ((equal part "..") (unless (pop parts) (throw 'escape 'escape)))
                (t (push part parts))))
        (nreverse parts))))

  (defun qg-graph-file-directory-p (form)
    (and (eq (car-safe form) 'file-name-directory)
         (eq (proper-list-p form) 2)
         (let ((source (cadr form)))
           (or (eq source 'load-file-name)
               (member source '((or load-file-name buffer-file-name)
                                (or load-file-name byte-compile-current-file)))))))

  (defun qg-graph-load-name (head filename directory)
    (when (qg-graph-relative-path-p filename)
      (let ((parts (qg-graph-path-parts filename (and (eq head 'load-file) directory))))
        (when (consp parts) (string-join parts "/")))))

  (defun qg-graph-load-evidence (head filename directory)
    (when (stringp filename)
      (qg-graph-file-evidence (qg-graph-load-name head filename directory)
                              (eq head 'load) t)))

  (defun qg-graph-load-base (form directory)
    (cond
     ((qg-graph-file-directory-p form) directory)
     ((and (eq (car-safe form) 'expand-file-name)
           (eq (proper-list-p form) 3)
           (qg-graph-file-directory-p (nth 2 form)))
      (let ((path (cadr form)))
        (cond ((qg-graph-relative-path-p path) (qg-graph-path-parts path directory))
              ((and (stringp path) (file-name-absolute-p path)) 'absolute)
              (t 'computed))))
     ((and (stringp form) (file-name-absolute-p form)) 'absolute)
     (t 'computed)))

  (defun qg-graph-load-bases (forms directory)
    (let ((bases (make-hash-table :test 'eq)))
      (dolist (form forms)
        (when (proper-list-p form)
          (pcase (car form)
            ((or 'defconst 'defvar 'defcustom)
             (when (symbolp (cadr form))
               (let ((name (bare-symbol (cadr form))))
                 (puthash name
                          (if (eq (gethash name bases 'absent) 'absent)
                              (qg-graph-load-base (car-safe (cddr form)) directory)
                            'computed)
                          bases))))
            ((or 'setq 'setq-default 'setopt)
             (let ((pairs (cdr form)))
               (while pairs
                 (when (symbolp (car pairs))
                   (puthash (bare-symbol (car pairs)) 'computed bases))
                 (setq pairs (cddr pairs))))))))
      bases))

  (defun qg-graph-base-providers (forms path providers)
    (while (consp forms)
      (let ((form (pop forms)))
        (when (and (eq (car-safe form) 'provide) (memq (proper-list-p form) '(2 3)))
          (let ((row (qg-graph-provide form 1 "" (length form))))
            (when (eq (car row) 'provide)
              (let ((feature (nth 2 row)))
                (cl-pushnew path (gethash feature providers) :test #'equal))))))))

  (defun qg-graph-imported-bases (forms path definitions providers)
    (let ((visible (copy-hash-table (gethash path definitions)))
          (seen (list path)))
      (dolist (form forms)
        (when (and (eq (car-safe form) 'require)
                   (memq (proper-list-p form) '(2 3 4))
                   (null (nth 2 form)))
          (let* ((operand (cadr form))
                 (feature (qg-graph-feature operand))
                 (files (gethash feature providers))
                 (provider (car files)))
            (when (and (not (qg-graph-feature-problem operand feature))
                       (not (cdr files)) provider (not (member provider seen)))
              (push provider seen)
              (maphash
               (lambda (name base)
                 (puthash name (if (eq (gethash name visible 'absent) 'absent) base 'ambiguous)
                          visible))
               (gethash provider definitions))))))
      visible))

  (defun qg-graph-expanded-load (filename bases)
    (let* ((literal (car-safe (cdr filename)))
           (variable (car-safe (cdr-safe (cdr filename))))
           (base (if (and (symbolp variable) (not (memq variable qg-graph-bound-variables)))
                     (gethash (bare-symbol variable) bases 'computed)
                   'computed)))
      (cond
       ((not (and (eq (proper-list-p filename) 3) (stringp literal)))
        "computed expanded load filename")
       ((eq base 'escape) "expanded load base escapes the checkout")
       ((eq base 'absolute) "expanded load base is not checkout-relative")
       ((eq base 'ambiguous) "ambiguous expanded load base")
       ((eq base 'computed) "computed expanded load base")
       ((or (not (qg-graph-relative-path-p literal))
            (member (car (last (split-string literal "/"))) '("" "." "..")))
        "unusable expanded load filename")
       (t
        (let ((parts (qg-graph-path-parts literal base)))
          (cond ((eq parts 'escape) "expanded load filename escapes the checkout")
                (parts parts)
                (t "unusable expanded load filename")))))))

  (defun qg-graph-load (form line head operand role directory bases)
    (let* ((file-call (eq head 'load-file))
           (filename (cadr form))
           (no-suffix (nth 4 form))
           (must-suffix (nth 5 form))
           (parts (cond
                   ((eq (car-safe filename) 'expand-file-name)
                    (qg-graph-expanded-load filename bases))
                   (t nil)))
           (name (if (consp parts) (string-join parts "/")
                   (qg-graph-load-name head filename directory)))
           (lookup (if name
                       (qg-graph-file-evidence name (and (not file-call) (not (eq no-suffix t)))
                                               (or (not (eq must-suffix t))
                                                   (string-suffix-p ".el" name)))
                     (qg-graph-load-evidence head filename directory))))
      (cond ((not (and (memq no-suffix '(nil t)) (memq must-suffix '(nil t))))
             (qg-graph-outside line head operand "load with unsupported arguments" lookup))
            ((not name)
             (qg-graph-outside line head operand
                               (if (stringp parts) parts (format "%s with an unusable filename" head))
                               lookup))
            (t
             (let ((lookup (qg-graph-filename-lookup
                            line head operand (if (stringp filename) filename name) name
                            (not (or file-call no-suffix)) must-suffix)))
               (if (eq role 'deferred) (cons '(deferred . t) lookup) lookup))))))

  (defun qg-graph-unresolved-evidence (form head directory)
    (let ((operand (car-safe (cdr-safe form))))
      (pcase head
        ('require
         (let ((feature (qg-graph-feature operand))
               (filename (car-safe (cdr-safe (cdr-safe form)))))
           (append (qg-graph-feature-evidence feature (qg-graph-feature-problem operand feature))
                   (when (stringp filename)
                     (qg-graph-file-evidence
                      (and (qg-graph-canonical-filename-p filename) filename) t t)))))
        ((or 'load 'load-file) (qg-graph-load-evidence head operand directory)))))

  (defun qg-graph-declaration (form head role directory bases)
    (let* ((line (qg-graph-head-line form))
           (operand (qg-graph-operand (car-safe (cdr form))))
           (arity (proper-list-p form))
           (expanded-load (and (memq head '(load load-file))
                               (eq (car-safe (car-safe (cdr form))) 'expand-file-name)))
           (problem
            (cond
             ((not (or (eq role 'top)
                       (and (eq role 'deferred) (or (eq head 'require) expanded-load))
                       (if (eq head 'provide) (eq role 'provider) (eq role 'dependency))))
              "in an unsupported evaluation context")
             ((not (and arity (<= 2 arity (pcase head
                                           ('load-file 2) ('provide 3) ('require 4) ('load 6)))))
              "with unsupported arguments"))))
      (cond
       (problem (qg-graph-outside line head operand (format "%s %s" head problem)
                                  (qg-graph-unresolved-evidence form head directory)))
       ((eq head 'provide) (qg-graph-provide form line operand arity))
       ((eq head 'require) (qg-graph-require form line operand role))
       (t (qg-graph-load form line head operand role directory bases)))))

  (defun qg-graph-walk-template (form depth visit role)
    (cond
     ((eq (car-safe form) (intern "`"))
      (qg-graph-walk-template (car-safe (cdr form)) (1+ depth) visit role))
     ((memq (car-safe form) (list (intern ",") (intern ",@")))
      (let ((operand (car-safe (cdr form))))
        (if (= depth 1) (funcall visit operand role)
          (qg-graph-walk-template operand (1- depth) visit role))))
     ((consp form)
      (qg-graph-walk-template (car form) depth visit role)
      (qg-graph-walk-template (cdr form) depth visit role))
     ((vectorp form)
      (seq-doseq (part form) (qg-graph-walk-template part depth visit role)))))

  (defun qg-graph-tail (form count)
    (dotimes (_ count)
      (setq form (cdr-safe form)))
    form)

  (defun qg-graph-function-site (kind name position)
    (when (and (symbol-with-pos-p name) (symbol-with-pos-p position)
               (eq (bare-symbol name) (intern-soft name)))
      (list (cons 'kind kind) (cons 'name (symbol-name name))
            (cons 'line (line-number-at-pos (symbol-with-pos-pos position))))))

  (defun qg-graph-call-name (form)
    (let ((head (car form)) (operand (cadr form)))
      (if (memq head '(funcall apply))
          (and (memq (car-safe operand) '(quote function)) (cadr operand))
        head)))

  (defun qg-graph-walk (forms path)
    (let* ((directory (butlast (split-string path "/" t)))
           (qg-graph-bound-variables nil)
           rows locals)
      (cl-labels
          ((body (forms role)
             (while (consp forms) (visit (pop forms) role)))
           (call (form)
             (when (proper-list-p form)
               (let ((name (qg-graph-call-name form)))
                 (unless (and (symbolp name) (memq (bare-symbol name) locals))
                   (push (qg-graph-function-site "call" name (car form)) rows))))
             (body (cdr form) 'calls))
           (visit (form role)
             (let ((deferred (and (memq role '(deferred calls)) role)))
               (pcase (car-safe form)
                 ((and (or 'require 'provide 'load 'load-file) head)
                  (unless (eq role 'calls)
                    (push (qg-graph-declaration
                           form (bare-symbol head) role directory qg-graph-file-load-bases) rows))
                  (body (cdr form) deferred))
                 ((or 'quote 'declare 'declare-function) nil)
                 ((or 'let 'let*)
                  (let ((entries (car-safe (cdr form)))
                        (qg-graph-bound-variables qg-graph-bound-variables)
                        names)
                    (while (consp entries)
                      (let* ((entry (pop entries)) (name (if (consp entry) (car entry) entry)))
                        (visit (car-safe (cdr-safe entry)) deferred)
                        (if (eq (car form) 'let*)
                            (push name qg-graph-bound-variables)
                          (push name names))))
                    (setq qg-graph-bound-variables (append names qg-graph-bound-variables))
                    (body (qg-graph-tail form 2) deferred)))
                 ((or 'defun 'defmacro 'defsubst 'cl-defun 'cl-defmacro 'cl-defsubst)
                  (let ((name (car-safe (cdr form))))
                    (push (qg-graph-function-site "definition" name name) rows))
                  (let* ((arguments (car-safe (qg-graph-tail form 2)))
                         (qg-graph-bound-variables
                          (append (and (proper-list-p arguments) arguments) qg-graph-bound-variables)))
                    (body (qg-graph-tail form 3)
                          (if (and (not (eq role 'calls)) (memq (car form) '(defun defmacro)))
                              'deferred 'calls))))
                 ('lambda
                  (let* ((arguments (car-safe (cdr form)))
                         (qg-graph-bound-variables
                          (append (and (proper-list-p arguments) arguments) qg-graph-bound-variables)))
                    (body (qg-graph-tail form 2) (if (eq role 'calls) role 'deferred))))
                 ('with-eval-after-load
                  (body (qg-graph-tail form 2) (if (eq role 'calls) role 'deferred)))
                 ((or 'cl-flet 'cl-labels 'cl-macrolet)
                  (let ((bindings (car-safe (cdr form))) (locals locals))
                    (while (consp bindings)
                      (let ((name (car-safe (pop bindings))))
                        (when (symbol-with-pos-p name) (push (bare-symbol name) locals))))
                    (let ((bindings (car-safe (cdr form))))
                      (while (consp bindings) (body (qg-graph-tail (pop bindings) 2) 'calls)))
                    (body (qg-graph-tail form 2) 'calls)))
                 ('function
                  (let ((function (car-safe (cdr form))))
                    (when (eq (car-safe function) 'lambda) (visit function deferred))))
                 ('condition-case
                  (visit (car-safe (qg-graph-tail form 2)) deferred)
                  (let ((handlers (qg-graph-tail form 3))
                        (qg-graph-bound-variables (cons (car-safe (cdr form)) qg-graph-bound-variables)))
                    (while (consp handlers) (body (cdr-safe (pop handlers)) deferred))))
                 ('cond
                  (let ((clauses (cdr form)))
                    (while (consp clauses) (body (pop clauses) deferred))))
                 ((or 'pcase 'pcase-exhaustive 'cl-case 'cl-ecase 'cl-typecase)
                  (visit (car-safe (cdr form)) 'calls)
                  (let ((clauses (qg-graph-tail form 2)))
                    (while (consp clauses) (body (cdr-safe (pop clauses)) 'calls))))
                 ('progn (body (cdr form) (if (eq role 'top) 'provider deferred)))
                 ('eval-when-compile (body (cdr form) (if (eq role 'top) 'dependency deferred)))
                 (_ (cond ((eq (car-safe form) (intern "`"))
                           (qg-graph-walk-template (car-safe (cdr form)) 1 #'visit deferred))
                          ((consp form) (call form))))))))
        (body forms 'top))
      (nreverse rows)))

  (defun qg-graph-protocol (row)
    (pcase row
      (`(reader-error ,line ,stage ,description)
       (list (cons 'kind "reader-error") (cons 'line line) (cons 'stage stage)
             (cons 'message (format "%s is outside the extractor" description))))
      (`(provide ,line ,feature t)
       (list (cons 'kind "provider") (cons 'line line) (cons 'feature (symbol-name feature))
             (cons 'feature-key (qg-graph-feature-key feature))))
      (`(provide ,line ,feature nil)
       (list (cons 'kind "binding") (cons 'line line)
             (cons 'feature-key (qg-graph-feature-key feature))))
      (_ row)))

  (let* ((inputs (qg-reader-manifest :object-type 'alist))
         (report (pop command-line-args-left))
         (paths (alist-get 'sources inputs))
         (results (make-hash-table :test 'equal))
         (definitions (make-hash-table :test 'equal))
         (providers (make-hash-table :test 'eq)))
    (dolist (path paths)
      (let ((input (qg-reader-file path)))
        (puthash path input results)
        (when (stringp (car input))
          (let ((forms (cadr input)) (symbols-with-pos-enabled t))
            (puthash path (qg-graph-load-bases forms (butlast (split-string path "/" t))) definitions)
            (qg-graph-base-providers forms path providers)
            (dolist (form forms)
              (when (eq (car-safe form) 'progn)
                (qg-graph-base-providers (cdr form) path providers)))))))
    (dolist (path paths)
      (let* ((input (gethash path results))
             (rows (if (stringp (car input))
                       (qg-reader-at-source
                        (car input)
                        (lambda ()
                          (let ((qg-graph-file-load-bases
                                 (qg-graph-imported-bases (cadr input) path definitions providers)))
                            (qg-graph-walk (cadr input) path))))
                     input)))
        (puthash path (vconcat (delq nil (mapcar #'qg-graph-protocol rows))) results)))
    (let ((coding-system-for-write 'utf-8-unix))
      (with-temp-file report
        (insert (json-encode results))))))
"""


VARIANT_READER = _POSITIONED_READER + READ_MANIFEST + r"""
  (defun qg-variant-form (form head length)
    (and (eq (car-safe form) head) (eq (proper-list-p form) length)))

  (defun qg-variant-atom (form)
    (cond ((stringp form) form)
          ((and (symbolp form) (not (or (memq form '(t nil)) (keywordp form))))
           (symbol-name form))))

  (defun qg-variant-literal (form)
    (cond ((stringp form) form)
          ((qg-variant-form form 'quote 2) (qg-variant-atom (cadr form)))))

  (defun qg-variant-subject-p (form)
    (cond ((symbolp form) (not (or (memq form '(nil t)) (keywordp form))))
          ((consp form) (not (memq (car form) '(quote function \`))))))

  (defun qg-variant-comparison (form)
    (when (and (memq (car-safe form) '(eq eql equal string= string-equal))
               (eq (proper-list-p form) 3))
      (let* ((left (cadr form))
             (right (caddr form))
             (left-value (qg-variant-literal left))
             (right-value (qg-variant-literal right))
             (subject (if left-value right left))
             (value (or left-value right-value))
             (print-symbols-bare t))
        (when (and value (qg-variant-subject-p subject))
          (cons (prin1-to-string subject) value)))))

  (defun qg-variant-add-test (form subjects)
    (when-let ((pair (qg-variant-comparison form)))
      (push (cdr pair) (gethash (car pair) subjects))))

  (defun qg-variant-subject-sets (subjects)
    (let (sets)
      (maphash (lambda (_subject values) (push (vconcat values) sets)) subjects)
      sets))

  (defun qg-variant-cond (clauses)
    (let ((subjects (make-hash-table :test 'equal)))
      (dolist (clause clauses)
        (qg-variant-add-test (car-safe clause) subjects))
      (qg-variant-subject-sets subjects)))

  (defun qg-variant-pcase (pattern)
    (if (eq (car-safe pattern) 'or)
        (mapcan #'qg-variant-pcase (cdr pattern))
      (when-let ((value (qg-variant-literal pattern))) (list value))))

  (defun qg-variant-cl-case (pattern)
    (unless (memq pattern '(t otherwise))
      (delq nil (mapcar #'qg-variant-atom (if (listp pattern) pattern (list pattern))))))

  (defun qg-variant-branch-set (clauses reader)
    (vconcat (mapcan (lambda (clause) (funcall reader (car-safe clause))) clauses)))

  (defun qg-variant-walk (body)
    (let ((subjects (make-hash-table :test 'equal))
          sets)
      (cl-labels
          ((walk-body (parts)
             (while (consp parts) (walk (pop parts))))
           (walk (form)
             (when (consp form)
               (pcase (car form)
                 ((or 'quote '\` 'defun 'defmacro 'cl-defun 'cl-defmacro))
                 ('cond
                  (push (qg-variant-cond (cdr form)) sets)
                  (mapc #'walk-body (cdr form)))
                 ((or 'pcase 'cl-case)
                  (when (qg-variant-subject-p (cadr form))
                    (let ((reader (if (eq (car form) 'pcase) #'qg-variant-pcase #'qg-variant-cl-case)))
                      (push (list (qg-variant-branch-set (cddr form) reader)) sets)))
                  (walk (cadr form))
                  (mapc (lambda (clause) (walk-body (cdr-safe clause))) (cddr form)))
                 ((or 'if 'when)
                  (qg-variant-add-test (cadr form) subjects)
                  (walk-body (cdr form)))
                 (_ (walk-body form))))))
        (walk-body body))
      (vconcat (append (qg-variant-subject-sets subjects) (apply #'append sets)))))

  (defun qg-variant-table (value)
    (when (qg-variant-form value 'quote 2)
      (let ((rows (cadr value)))
        (when (proper-list-p rows)
          (let ((keys (mapcar (lambda (row) (if (consp row) (car row) row)) rows)))
            (when (seq-every-p (lambda (key) (or (stringp key) (symbolp key))) keys)
              (vconcat (delq nil (mapcar #'qg-variant-atom keys)))))))))

  (defun qg-variant-row (form name kind sets)
    (save-excursion
      (goto-char (symbol-with-pos-pos (car form)))
      (backward-up-list)
      (let ((start (line-number-at-pos))
            (end (scan-sexps (point) 1)))
        (vector (symbol-name name) kind start (line-number-at-pos (1- end)) sets))))

  (defun qg-variant-rows (forms)
    (let (rows)
      (dolist (form forms)
        (when (and (proper-list-p form) (symbolp (cadr form)))
          (pcase (car form)
            ((or 'defun 'defmacro 'cl-defun 'cl-defmacro)
             (push (qg-variant-row form (cadr form) "function" (qg-variant-walk (cdddr form))) rows))
            ((or 'defvar 'defconst 'defcustom)
             (when-let ((keys (qg-variant-table (caddr form))))
               (push (qg-variant-row form (cadr form) "table" (vector keys)) rows))))))
      (vconcat (nreverse rows))))

  (defun qg-variant-file (path)
    (let ((input (qg-reader-file path)))
      (if (stringp (car input))
          (qg-reader-at-source
           (car input)
           (lambda ()
             (delay-mode-hooks (emacs-lisp-mode))
             (vector path (qg-variant-rows (cadr input)) nil)))
        (vector path nil (nth 3 (car input))))))

  (let ((rows (mapcar #'qg-variant-file (qg-reader-manifest))))
    (princ (json-encode (vconcat rows)))))
"""


SHAPE_READER = _POSITIONED_READER + READ_MANIFEST + r"""
  (require 'qg-elisp-complexity)
  (require 'qg-elisp-list)
  (require 'qg-elisp-swallowed)

  (defvar qg-shape-functions nil)
  (defvar qg-shape-calls nil)
  (defvar qg-shape-values nil)
  (defvar qg-shape-references nil)

  (defun qg-shape-constant-p (form)
    (or (numberp form) (stringp form) (vectorp form) (keywordp form)
        (memq form '(t nil)) (eq (car-safe form) 'quote)))

  (defun qg-shape-tokens (form)
    (cond
     ((consp form)
      (let (tokens)
        (while (consp form)
          (push (qg-shape-tokens (pop form)) tokens))
        (append '("(") (apply #'append (nreverse tokens))
                (when form (cons "." (qg-shape-tokens form))) (list ")"))))
     ((stringp form) (list "S"))
     ((numberp form) (list "N"))
     ((vectorp form)
      (append '("[") (mapcan #'qg-shape-tokens (append form nil)) (list "]")))
     ((and (symbolp form) (or (special-form-p form) (qg-elisp-complexity--rule form)))
      (list (symbol-name form)))
     (t (list "ID"))))

  (defun qg-shape-parameters (args)
    (when (proper-list-p args)
      (let ((names (mapcar (lambda (arg) (or (car-safe arg) arg))
                           (seq-remove (lambda (arg)
                                         (and (symbolp arg) (string-prefix-p "&" (symbol-name arg))))
                                       args))))
        (when (cl-every #'symbolp names) names))))

  (defun qg-shape-forwarding (call parameters)
    (when (and parameters (consp call) (proper-list-p call))
      (let* ((head (car call))
             (args (cdr call))
             (named (seq-remove #'qg-shape-constant-p args)))
        (when (and (symbolp head) (not (special-form-p head)) (not (memq head parameters))
                   (cl-every #'symbolp named)
                   (equal (sort (mapcar #'symbol-name named) #'string<)
                          (sort (mapcar #'symbol-name parameters) #'string<)))
          (vector (symbol-name head) (vconcat (mapcar #'symbol-name named))
                  (- (length args) (length named)))))))

  (defun qg-shape-definition (form head enclosing)
    (save-excursion
      (goto-char (symbol-with-pos-pos head))
      (backward-up-list)
      (let* ((end (scan-sexps (point) 1))
             (report (progn
                       (goto-char end)
                       (qg-elisp-complexity--definition nil form end)))
             (name (alist-get 'name report))
             (body (cdddr form))
             (print-symbols-bare t)
             (statements (if (stringp (car body)) (cdr body) body)))
        (push (vector name (alist-get 'line report) (alist-get 'end_line report) (alist-get 'cc report)
                      (prin1-to-string form) (vconcat (mapcan #'qg-shape-tokens statements))
                      (when (= (length statements) 1)
                        (qg-shape-forwarding (car statements) (qg-shape-parameters (nth 2 form)))))
              qg-shape-functions)
        (mapc (lambda (item) (qg-shape-walk item (cons name enclosing))) body))))

  (defun qg-shape-call (form head enclosing)
    (let* ((operand (cadr form))
           (target (if (and (memq head '(funcall apply))
                            (memq (car-safe operand) '(quote function))
                            (symbolp (cadr operand)))
                       (cadr operand)
                     head)))
      (when (symbol-with-pos-p head)
        (unless (eq target head)
          (qg-shape-record-reference head enclosing "function" t))
        (push (vector (symbol-name target) (line-number-at-pos (symbol-with-pos-pos head))
                      (vconcat enclosing) t)
              qg-shape-calls))))

  (defun qg-shape-children (form head)
    (pcase head
      ('cond (apply #'append (cdr form)))
      (_ (if (qg-elisp-swallowed-body-reader head)
             (qg-elisp-swallowed-children form head)
           (if (consp head) form (cdr form))))))

  (defun qg-shape-record-reference (symbol enclosing namespace &optional direct)
    (when (symbol-with-pos-p symbol)
      (push (vector (symbol-name symbol)
                    (line-number-at-pos (symbol-with-pos-pos symbol))
                    (vconcat enclosing) namespace (if direct t :json-false))
            qg-shape-references)))

  (defun qg-shape-quoted (form enclosing &optional direct)
    (cond ((symbol-with-pos-p form) (qg-shape-record-reference form enclosing "both" direct))
          ((consp form) (qg-shape-quoted (car form) enclosing)
           (qg-shape-quoted (cdr form) enclosing))
          ((vectorp form) (mapc (lambda (item) (qg-shape-quoted item enclosing))
                                 (append form nil)))))

  (defun qg-shape-template (form enclosing depth)
    (cond ((symbol-with-pos-p form) (qg-shape-record-reference form enclosing "both"))
          ((consp form)
           (cond ((eq (car-safe form) '\`)
                  (qg-shape-template (cadr form) enclosing (1+ depth)))
                 ((and (symbolp (car-safe form))
                       (member (symbol-name (car-safe form)) '("," ",@")))
                  (if (= depth 1) (qg-shape-walk (cadr form) enclosing)
                    (qg-shape-template (cadr form) enclosing (1- depth))))
                 (t (qg-shape-template (car form) enclosing depth)
                    (qg-shape-template (cdr form) enclosing depth))))
          ((vectorp form) (mapc (lambda (item) (qg-shape-template item enclosing depth))
                                 (append form nil)))))

  (defun qg-shape-function-operand (form enclosing &optional direct)
    (if (symbol-with-pos-p (cadr form))
        (qg-shape-record-reference (cadr form) enclosing "function" direct)
      (qg-shape-walk (cadr form) enclosing)))

  (defun qg-shape-record-value (name)
    (when (symbol-with-pos-p name)
      (push (vector (symbol-name name) (line-number-at-pos (symbol-with-pos-pos name)))
            qg-shape-values)))

  (defun qg-shape-value-definition (form enclosing)
    (when (cddr form)
      (qg-shape-record-value (cadr form))
      (qg-shape-walk (caddr form) enclosing)))

  (defun qg-shape-type-definition (form enclosing)
    (let* ((declaration (cadr form))
           (name (if (consp declaration) (car declaration) declaration)))
      (qg-shape-record-value name)
      (if (eq (car form) 'defclass)
          (mapc (lambda (type) (qg-shape-walk type enclosing)) (caddr form))
        (let ((parent (cadr (assq :include (seq-filter #'consp (cdr-safe declaration))))))
          (qg-shape-walk parent enclosing)))))

  (defun qg-shape-invocation-children (form head enclosing)
    (let ((operand (cadr form)))
      (if (and (memq head '(funcall apply))
               (memq (car-safe operand) '(quote function))
               (symbol-with-pos-p (cadr operand)))
          (progn
            (if (eq (car operand) 'quote)
                (qg-shape-quoted (cadr operand) enclosing t)
              (qg-shape-function-operand operand enclosing t))
            (mapc (lambda (item) (qg-shape-walk item enclosing)) (cddr form)))
        (mapc (lambda (item) (qg-shape-walk item enclosing)) (qg-shape-children form head)))))

  (defun qg-shape-pattern (form enclosing)
    (cond ((consp form)
           (cond ((eq (car form) 'quote) (qg-shape-quoted (cadr form) enclosing))
                 ((eq (car form) 'pred) (qg-shape-function-operand form enclosing))
                 ((eq (car form) 'guard) (qg-shape-walk (cadr form) enclosing))
                 ((and (symbolp (car-safe form))
                       (member (symbol-name (car form)) '("," ",@")))
                  (qg-shape-pattern (cadr form) enclosing))
                 ((eq (car-safe form) (intern "`")) (qg-shape-pattern (cadr form) enclosing))
                 (t (qg-shape-pattern (car form) enclosing)
                    (qg-shape-pattern (cdr form) enclosing))))
          ((vectorp form) (mapc (lambda (item) (qg-shape-pattern item enclosing))
                                (append form nil)))))

  (defun qg-shape-walk (form enclosing)
    (cond
     ((symbol-with-pos-p form) (qg-shape-record-reference form enclosing "value"))
     ((and (consp form) (proper-list-p form))
      (let ((head (car form)))
        (cond
         ((memq head '(defun cl-defun defmacro)) (qg-shape-definition form head enclosing))
         ((memq head '(defvar defconst defcustom)) (qg-shape-value-definition form enclosing))
         ((memq head '(cl-defstruct defclass)) (qg-shape-type-definition form enclosing))
         ((eq head 'ert-deftest)
          (mapc (lambda (item) (qg-shape-walk item enclosing)) (cdddr form)))
         ((eq head 'quote) (qg-shape-quoted (cadr form) enclosing))
         ((eq head '\`) (qg-shape-template (cadr form) enclosing 1))
         ((eq head 'function) (qg-shape-function-operand form enclosing))
         ((eq head 'lambda)
          (qg-shape-call form head enclosing)
          (mapc (lambda (item) (qg-shape-walk item enclosing)) (cddr form)))
         ((memq head '(setq setq-default setopt))
          (qg-shape-call form head enclosing)
          (let ((pairs (cddr form)))
            (while pairs
              (qg-shape-walk (car pairs) enclosing)
              (setq pairs (cddr pairs)))))
         ((memq head '(pcase pcase-exhaustive cl-case cl-ecase cl-typecase))
          (qg-shape-call form head enclosing)
          (qg-shape-walk (cadr form) enclosing)
          (dolist (clause (cddr form))
            (pcase head
              ('cl-typecase (qg-shape-walk (car-safe clause) enclosing))
              ((or 'cl-case 'cl-ecase) (qg-shape-quoted (car-safe clause) enclosing))
              (_ (qg-shape-pattern (car-safe clause) enclosing)))
            (mapc (lambda (item) (qg-shape-walk item enclosing)) (cdr-safe clause))))
         (t (qg-shape-call form head enclosing)
            (qg-shape-invocation-children form head enclosing)))))
     ((vectorp form) (qg-shape-quoted form enclosing))))

  (defun qg-shape-strings ()
    (save-excursion
      (goto-char (point-min))
      (let (sites)
        (while (search-forward "\"" nil t)
          (let* ((start (1- (point)))
                 (state (save-excursion (syntax-ppss))))
            (when (and (nth 3 state) (eq (nth 8 state) start))
              (goto-char start)
              (push (vector (read (current-buffer)) (line-number-at-pos start)) sites))))
        (vconcat (nreverse sites)))))

  (defun qg-shape-file (entry)
    (condition-case failure
        (let* ((path (car entry))
               (source (cadr entry))
               (input (qg-reader-file source)))
          (if (stringp (car input))
              (qg-reader-at-source
               (car input)
               (lambda ()
                 (delay-mode-hooks (emacs-lisp-mode))
                 (let ((qg-shape-functions nil)
                       (qg-shape-calls nil)
                       (qg-shape-values nil)
                       (qg-shape-references nil))
                   (mapc (lambda (item) (qg-shape-walk item nil)) (cadr input))
                   (vector path (vconcat (nreverse qg-shape-functions))
                           (vconcat (nreverse qg-shape-calls))
                           (vconcat (nreverse qg-shape-values)) nil
                           (vconcat (nreverse qg-shape-references))
                           (qg-shape-strings)))))
            (vector path nil nil nil (nth 3 (car input)) [] [])))
      (error (vector (car entry) nil nil nil (error-message-string failure) [] []))))

  (let* ((manifest (qg-reader-manifest))
         (qg-elisp-complexity--rules
          (mapcar (lambda (rule) (cons (intern (car rule)) (mapcar #'intern (cadr rule))))
                  (gethash "rules" manifest))))
    (princ (json-encode (vconcat (mapcar #'qg-shape-file (gethash "sources" manifest)))))))
"""


API_READER = _POSITIONED_READER + READ_MANIFEST + r"""
  (defvar qg-api-rows nil)
  (defun qg-api-entry-name (form)
    (cond ((symbol-with-pos-p form) (symbol-name form))
          ((and (consp form) (memq (car form) '(quote function)))
           (qg-api-entry-name (cadr form)))))

  (defun qg-api-entry (form)
    (let* ((head (car form))
           (positions (pcase head
                        ('add-hook '(2))
                        ('advice-add '(3))
                        ('autoload '(1))
                        ('define-key '(1 3))
                        ((or 'global-set-key 'local-set-key) '(2))))
           (line (and (symbol-with-pos-p head)
                      (line-number-at-pos (symbol-with-pos-pos head)))))
      (dolist (position positions)
        (let ((name (and (<= position (length form))
                         (qg-api-entry-name (nth position form)))))
          (when (and line name)
            (push (vector "entry" line name nil nil) qg-api-rows))))))

  (defun qg-api-autoloaded (head)
    (and (symbol-with-pos-p head)
         (save-excursion
           (goto-char (symbol-with-pos-pos head))
           (and (zerop (forward-line -1))
                (looking-at-p ";;;###autoload[ \t]*$")))))

  (defun qg-api-command-p (body)
    (when (stringp (car body)) (setq body (cdr body)))
    (while (eq (car-safe (car body)) 'declare) (setq body (cdr body)))
    (eq (car-safe (car body)) 'interactive))

  (defun qg-api-exempt (head name form)
    (or (memq head '(define-minor-mode define-global-minor-mode define-derived-mode
                      defvar-keymap))
        (qg-api-autoloaded head)
        (and (memq head '(defun defmacro defsubst cl-defun cl-defmacro
                           cl-defgeneric cl-defmethod))
             (qg-api-command-p (nthcdr 3 form)))
        (and (memq head '(defvar defconst defcustom))
             (string-match-p "-\\(hook\\|functions\\|map\\)\\'" name))))

  (defun qg-api-definition (form)
    (let* ((head (car form))
           (name (cadr form))
           (position
            (cond ((memq head '(defun defmacro defsubst cl-defun cl-defmacro
                                 cl-defgeneric cl-defmethod defvar defconst defcustom defgroup)) 3)
                  ((memq head '(defface define-minor-mode define-global-minor-mode
                                 define-derived-mode defvar-keymap)) 2)))
           (doc (and position (nth position form))))
      (when (and position (symbol-with-pos-p name))
        (push (vector "definition" (line-number-at-pos (symbol-with-pos-pos name))
                      (symbol-name name) (and (stringp doc) doc)
                      (and (qg-api-exempt head (symbol-name name) form) t))
              qg-api-rows))))

  (defun qg-api-walk (form &optional quoted)
    (cond
     ((consp form)
      (when (and (proper-list-p form) (not quoted))
        (qg-api-definition form)
        (qg-api-entry form))
      (let ((nested (or quoted (memq (car form) '(quote function)))))
        (qg-api-walk (car form) nested)
        (qg-api-walk (cdr form) nested)))
     ((vectorp form) (mapc #'qg-api-walk form))
     ((and (symbol-with-pos-p form)
           (not (string-match-p "\\`[:&]" (symbol-name form)))
           (not (memq form '(nil t))))
      (push (vector "reference" (line-number-at-pos (symbol-with-pos-pos form))
                    (symbol-name form) nil nil)
            qg-api-rows))))

  (defun qg-api-file (path)
    (let ((input (qg-reader-file path)))
      (if (stringp (car input))
          (qg-reader-at-source
           (car input)
           (lambda ()
             (let (qg-api-rows)
               (mapc #'qg-api-walk (cadr input))
               (vector path (vconcat qg-api-rows) nil))))
        (vector path nil (nth 3 (car input))))))

  (princ (json-encode (vconcat (mapcar #'qg-api-file (qg-reader-manifest))))))
"""


MUTATION_READER = r"""
(progn
  (require 'qg-elisp-mutation)
  (defvar qg-mutation-name (pop command-line-args-left))
  (defvar qg-mutation-line (string-to-number (pop command-line-args-left)))
  (defvar qg-mutation-report nil)

  (advice-add 'qg-shape-definition :before
    (lambda (form head _enclosing)
      (save-excursion
        (goto-char (symbol-with-pos-pos head))
        (backward-up-list)
        (when (and (equal (symbol-name (cadr form)) qg-mutation-name)
                   (= (line-number-at-pos) qg-mutation-line))
          (setq qg-mutation-report (vconcat (qg-elisp-mutation--definition head)))))))

  (let ((standard-output #'ignore))
""" + SHAPE_READER + r"""
  )
  (princ (json-encode qg-mutation-report)))
"""
