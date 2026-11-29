"""Build invocations of trusted helpers in a clean batch Emacs."""
from pathlib import Path


def batch_command(
    emacs: str, helper: Path | None, form: str, load_path: tuple[str, ...] = (),
) -> list[str]:
    """Invoke a trusted Lisp helper in a clean batch Emacs."""
    directories = [item for directory in load_path for item in ("-L", directory)]
    load = [] if helper is None else ["-l", str(helper)]
    return [emacs, "-Q", "--batch", *directories, *load, "--eval", form]


MODULE_GRAPH_READER = r"""
(progn
  (require 'cl-lib)
  (require 'json)
  (require 'seq)
  (require 'subr-x)

  (defun qg-graph-quoted-symbol-p (form)
    (and (eq (proper-list-p form) 2)
         (eq (car form) 'quote)
         (symbolp (cadr form))))

  (defun qg-graph-outside (line head operand reason &optional conjunction)
    (list (cons 'kind "outside") (cons 'line line)
          (cons 'form (symbol-name head)) (cons 'operand operand) (cons 'reason reason)
          (cons 'message (format "%s%s is outside the extractor" reason
                                 (if conjunction " and" "")))))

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
                                      problem))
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

  (defun qg-graph-load-name (filename prefix)
    (when (and (stringp filename) (not (string-empty-p filename))
               (not (string-prefix-p "/" filename))
               (not (string-prefix-p "~" filename))
               (not (string-match-p "[$:[:cntrl:]]" filename))
               (not (string-search "\\" filename)))
      (catch 'escape
        (let ((parts (reverse prefix)))
          (dolist (part (split-string filename "/" t))
            (cond ((equal part "."))
                  ((equal part "..") (unless (pop parts) (throw 'escape nil)))
                  (t (push part parts))))
          (when parts (mapconcat #'identity (nreverse parts) "/"))))))

  (defun qg-graph-load (form line head operand path)
    (let* ((file-call (eq head 'load-file))
           (filename (cadr form))
           (no-suffix (nth 4 form))
           (must-suffix (nth 5 form))
           (prefix (and file-call (butlast (split-string path "/" t))))
           (name (qg-graph-load-name filename prefix)))
      (cond ((not (and (memq no-suffix '(nil t)) (memq must-suffix '(nil t))))
             (qg-graph-outside line head operand "load with unsupported arguments"))
            ((not name)
             (qg-graph-outside line head operand (format "%s with an unusable filename" head)))
            (t (qg-graph-filename-lookup
                line head operand filename name (not (or file-call no-suffix)) must-suffix)))))

  (defun qg-graph-declaration (form head role path)
    (let* ((line (qg-graph-head-line form))
           (operand (qg-graph-operand (car-safe (cdr form))))
           (arity (proper-list-p form)))
      (cond
       ((not (or (eq role 'top)
                 (and (eq role 'deferred) (eq head 'require))
                 (if (eq head 'provide) (eq role 'provider) (eq role 'dependency))))
        (qg-graph-outside line head operand (format "%s in an unsupported evaluation context" head)))
       ((not (and arity (<= 2 arity (pcase head
                                     ('load-file 2) ('provide 3) ('require 4) ('load 6)))))
        (qg-graph-outside line head operand (format "%s with unsupported arguments" head)))
       ((eq head 'provide) (qg-graph-provide form line operand arity))
       ((eq head 'require) (qg-graph-require form line operand role))
       (t (qg-graph-load form line head operand path)))))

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

  (defun qg-graph-walk (forms path)
    (let (rows)
      (cl-labels
          ((body (forms role)
             (while (consp forms) (visit (pop forms) role)))
           (visit (form role)
             (let ((deferred (and (eq role 'deferred) role)))
               (pcase (car-safe form)
                 ((and (or 'require 'provide 'load 'load-file) head)
                  (push (qg-graph-declaration form (bare-symbol head) role path) rows)
                  (body (cdr form) deferred))
                 ((or 'let 'let*)
                  (let ((bindings (car-safe (cdr form))))
                    (while (consp bindings)
                      (let ((binding (pop bindings)))
                        (visit (car-safe (cdr-safe binding)) deferred))))
                  (body (qg-graph-tail form 2) deferred))
                 ((or 'defun 'defmacro) (body (qg-graph-tail form 3) 'deferred))
                 ((or 'lambda 'with-eval-after-load) (body (qg-graph-tail form 2) 'deferred))
                 ('function
                  (let ((function (car-safe (cdr form))))
                    (when (eq (car-safe function) 'lambda) (visit function deferred))))
                 ('condition-case
                  (visit (car-safe (qg-graph-tail form 2)) deferred)
                  (let ((handlers (qg-graph-tail form 3)))
                    (while (consp handlers) (body (cdr-safe (pop handlers)) deferred))))
                 ('cond
                  (let ((clauses (cdr form)))
                    (while (consp clauses) (body (pop clauses) deferred))))
                 ('progn (body (cdr form) (if (eq role 'top) 'provider deferred)))
                 ('eval-when-compile (body (cdr form) (if (eq role 'top) 'dependency deferred)))
                 (_ (when (eq (car-safe form) (intern "`"))
                      (qg-graph-walk-template (car-safe (cdr form)) 1 #'visit deferred)))))))
        (body forms 'top))
      (nreverse rows)))

  (defun qg-graph-file (path)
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

  (defun qg-graph-at-source (content function)
    ;; Use the decoded text for positioned heads after the reader handler has exited.
    (with-temp-buffer
      (insert content)
      (let ((symbols-with-pos-enabled t))
        (funcall function))))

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

  (let* ((manifest (pop command-line-args-left))
         (report (pop command-line-args-left))
         (inputs (with-temp-buffer
                   (insert-file-contents manifest)
                   (json-parse-buffer :object-type 'alist :array-type 'list)))
         (paths (alist-get 'sources inputs))
         (results (make-hash-table :test 'equal)))
    (dolist (path paths)
      (puthash path (qg-graph-file path) results))
    (dolist (path paths)
      (let* ((input (gethash path results))
             (rows (if (stringp (car input))
                       (qg-graph-at-source
                        (car input)
                        (lambda () (qg-graph-walk (cadr input) path)))
                     input)))
        (puthash path (vconcat (delq nil (mapcar #'qg-graph-protocol rows))) results)))
    (let ((coding-system-for-write 'utf-8-unix))
      (with-temp-file report
        (insert (json-encode results))))))
"""
