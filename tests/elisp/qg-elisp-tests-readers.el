;;; qg-elisp-tests-readers.el --- ERT tests for readers  -*- lexical-binding: t; -*-

;;; Commentary:
;;; Code:

(eval-and-compile
  (load (concat (file-name-directory (or load-file-name byte-compile-current-file))
                "support/qg-elisp-tests.el")
        nil t))
(require 'qg-elisp-tests-support)
(require 'qg-variant)
(require 'qg-names)
(require 'qg-definitions)
(require 'qg-api)
(require 'qg-elisp-comments)
(require 'qg-elisp-variant)

(ert-deftest qg-elisp-tests-names-reader ()
  "Read every naming form family and assert representative binding rows."
  (qg-elisp-tests--current
  (should (require 'qg-names nil t))
  (let* ((directory (qg-elisp-tests--temporary-directory))
         (source (qg-elisp-tests--write directory "sample.el" qg-elisp-tests--binding-source)))
    (unwind-protect
        (let* ((report (qg-elisp-tests--batch-report (list source) #'qg-names--main))
               (rows (qg-elisp-tests--batch-rows report))
               (names (mapcar (lambda (row) (aref row 1)) rows)))
          (should (member "sample-fn" names))
          (should (member "sample-class" names))
          (should (member "sample-alias" names))
          (should (member "sample-place" names))
          (should (member "one" names))
          (should (member "item" names))
          (should (member "failure" names))
          (should (member "local" names))
          (should (member "value" names))
          (should-not (qg-names--row 'sample-nil nil))
          (should (qg-names--form '(progn (defun sample-inner () nil)))))
      (qg-elisp-tests--delete directory)))))

(ert-deftest qg-elisp-tests-definitions-api-and-variant-readers ()
  "Read definition, interface and variant rows for the shared source."
  (qg-elisp-tests--current
  (should (require 'qg-definitions nil t))
  (should (require 'qg-api nil t))
  (should (require 'qg-variant nil t))
  (let* ((directory (qg-elisp-tests--temporary-directory))
         (source (qg-elisp-tests--write directory "sample.el" qg-elisp-tests--binding-source)))
    (unwind-protect
        (let* ((definitions (qg-elisp-tests--batch-rows
                             (qg-elisp-tests--batch-report (list source) #'qg-definitions--main)))
               (api (qg-elisp-tests--batch-rows
                     (qg-elisp-tests--batch-report (list source) #'qg-api--main)))
               (variant-fixed
                '((arg0 "provider") (arg1 "target") (keywords "process") (data "message")))
               (variant
                (progn
                  (setq qg-elisp-variant--fixed-positions variant-fixed)
                  (let ((report (qg-elisp-tests--batch-report (list source) #'qg-variant--main)))
                    (let ((rows (qg-elisp-tests--batch-rows report)))
                      (setq qg-elisp-variant--fixed-positions nil)
                      rows)))))
          (should (equal (mapcar (lambda (row) (aref row 0)) definitions)
                         '("sample-const" "sample-custom" "sample-value"
                           "sample-fn" "sample-macro")))
          (should (member "definition" (mapcar (lambda (row) (aref row 0)) api)))
          (should (member "launch" (mapcar (lambda (row) (aref row 0)) api)))
          (should (member "quoted" (mapcar (lambda (row) (aref row 0)) api)))
          (should (member "reference" (mapcar (lambda (row) (aref row 0)) api)))
          (should (member "sample-fn" (mapcar (lambda (row) (aref row 0)) variant)))
          (should (qg-api--words '("one" 2 "two")))
          (should (qg-api--list '(list 1 2)))
          (should (qg-api--list '(quote (1 2))))
          (should (qg-api--list 37))
          (should (equal (qg-api--doc-position 'define-minor-mode '(define-minor-mode sample)) 2))
          (should (equal (qg-api--doc-position 'defun '(defun sample () nil)) 3))
          (should (equal (qg-api--doc-position 'defcustom '(defcustom sample 1)) 3))
          (should (equal (qg-api--doc-position 'defvar '(defvar sample 1)) 3))
          (should-not (qg-api--doc-position 'defvar '(defvar sample)))
          (should-not (qg-api--doc-position 'unknown '(unknown sample)))
          (should (qg-variant-table '(quote ((alpha . 1) (beta . 2)))))
          (should-not (qg-variant-table 37)))
      (qg-elisp-tests--delete directory)))))

(ert-deftest qg-elisp-tests-comments-reader ()
  "Scan comments, character literals and reader failures in Emacs Lisp."
  (qg-elisp-tests--current
  (should (require 'qg-elisp-comments nil t))
  (let* ((directory (qg-elisp-tests--temporary-directory))
         (source (qg-elisp-tests--write
                  directory "sample.el"
                  ";;; sample.el --- Fixture  -*- lexical-binding: t; -*-
;;; Commentary:
;;; A section marker comment.
;;; Code:

;; a plain comment with ? and ;
(defun sample () \"Text ; inside a string, ? too\" ?a ?b)
"))
         (missing (expand-file-name "missing.el" directory)))
    (unwind-protect
        (let* ((report (qg-elisp-tests--batch-report (list source missing) #'qg-elisp-comments--main))
               (rows (aref (aref (aref report 0) 1) 0))
               (second-row (aref report 1)))
          (should (member ";; a plain comment with ? and ;"
                          (mapcar (lambda (row) (aref row 1)) (append rows nil))))
          (should (stringp (aref second-row 2)))
          (with-temp-buffer
            (insert "#!/usr/bin/env emacs\n")
            (delay-mode-hooks (emacs-lisp-mode))
            (goto-char (point-min))
            (let ((buffer-file-coding-system 'utf-8-unix))
              (should (equal (qg-elisp-comments--shebang) "#!/usr/bin/env emacs"))
              (should (equal (qg-elisp-comments--first-code) 3))))
          (should (qg-elisp-comments--character-p (point-min))))
      (qg-elisp-tests--delete directory)))))
(provide 'qg-elisp-tests-readers)
;;; qg-elisp-tests-readers.el ends here
