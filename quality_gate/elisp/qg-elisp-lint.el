;;; qg-elisp-lint.el --- Batch byte compilation and checkdoc  -*- lexical-binding: t; -*-

;;; Commentary:

;;; Code:

(require 'bytecomp)
(require 'checkdoc)
(require 'json)
(require 'seq)

(defun qg-elisp-lint--write (result mode files failed issues)
  "Write RESULT for lint MODE, FILES, FAILED files and ISSUES as JSON."
  (let ((create-lockfiles nil))
    (with-temp-file result
      (insert (json-encode `((emacs_version . ,emacs-version)
                             (mode . ,mode)
                             (files . ,(vconcat files))
                             (failed . ,(vconcat failed))
                             (issues . ,(vconcat issues))))))))

(defun qg-elisp-lint--reset-options (&rest _args)
  "Restore warning checks after file-local variables have run."
  (setq-local no-byte-compile nil
              byte-compile-warnings t
              byte-compile-error-on-warn t))

(defun qg-elisp-lint--enabled (original warning &optional symbol)
  "Ask ORIGINAL about WARNING and SYMBOL outside the suppression list."
  (let ((byte-compile--suppressed-warnings nil))
    (funcall original warning symbol)))

(defun qg-elisp-lint--body (form)
  "Compile the body of FORM with warnings enabled."
  (byte-compile-form (cons 'progn (cdr form))))

(defun qg-elisp-lint--compile (files output result &optional honor-suppressions)
  "Compile FILES into OUTPUT, honoring HONOR-SUPPRESSIONS, and write RESULT."
  (let* ((byte-compile-error-on-warn t)
         (enable-dir-local-variables nil)
         (create-lockfiles nil)
         (byte-compile-dest-file-function
          (lambda (file)
            (expand-file-name (concat (file-name-nondirectory file) "c") output)))
         (failed nil))
    (unless honor-suppressions
      (advice-add 'hack-local-variables :after #'qg-elisp-lint--reset-options)
      (advice-add 'byte-compile-warning-enabled-p :around #'qg-elisp-lint--enabled)
      (advice-add 'byte-compile-no-warnings :override #'qg-elisp-lint--body))
    (unwind-protect
        (setq failed
              (seq-remove
               (lambda (file)
                 (condition-case failure
                     (eq (byte-compile-file file) t)
                   (error (message "%s: %s" file (error-message-string failure)) nil)))
               files))
      (unless honor-suppressions
        (advice-remove 'byte-compile-no-warnings #'qg-elisp-lint--body)
        (advice-remove 'byte-compile-warning-enabled-p #'qg-elisp-lint--enabled)
        (advice-remove 'hack-local-variables #'qg-elisp-lint--reset-options)))
    (qg-elisp-lint--write result "compile" files failed nil)))

(defun qg-elisp-lint--checkdoc (files result)
  "Run checkdoc on FILES and write RESULT with every issue.
The gate calls this in batch Emacs and reads RESULT as JSON."
  (let ((create-lockfiles nil)
        (enable-dir-local-variables nil)
        (issues nil)
        (current-file nil))
    (let ((collect (lambda (position text)
                     (push `((file . ,current-file)
                             (line . ,(line-number-at-pos (or position (point-min))))
                             (message . ,text))
                           issues))))
      (advice-add 'checkdoc-error :before collect)
      (unwind-protect
          (dolist (file files)
            (setq current-file file)
            (checkdoc-file file))
        (advice-remove 'checkdoc-error collect)))
    (qg-elisp-lint--write result "checkdoc" files nil (nreverse issues))))

(provide 'qg-elisp-lint)
;;; qg-elisp-lint.el ends here
