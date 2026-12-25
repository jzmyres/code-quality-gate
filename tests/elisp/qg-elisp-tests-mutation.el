;;; qg-elisp-tests-mutation.el --- ERT tests for mutation  -*- lexical-binding: t; -*-

;;; Commentary:
;;; Code:

(eval-and-compile
  (load (concat (file-name-directory (or load-file-name byte-compile-current-file))
                "support/qg-elisp-tests.el")
        nil t))
(require 'qg-elisp-tests-support)
(require 'qg-elisp-mutation)

(ert-deftest qg-elisp-mutation-spells-operators-with-original-spans ()
  (let ((edits (qg-elisp-tests--mutation-edits
                #'qg-elisp-mutation--definition
                "(defun example (item)\n"
                "  \"Café.\"\n"
                "  (let ((value -2))\n"
                "    (list (< item value) (<= item value) (> item value) (>= item value)\n"
                "          (= item value) (/= item value) (eq item value) (not (eq item value))\n"
                "          (and item value) (or item value) (not item) '(not 7))\n"
                "    (if item t nil)))\n")))
    (should (equal
             (qg-elisp-tests--mutation-replacements edits)
             '(("n+1" "-1") ("<=" "<=") ("<" "<") (">=" ">=") (">" ">")
               ("/=" "/=") ("=" "=") ("not eq" "(not (eq item value))") ("eq" "(eq item value)")
               ("or" "or") ("and" "and") ("drop not" "item") ("nil" "nil") ("t" "t"))))
    (should (equal (cadr edits) [3 15 3 17 "n+1" "-1"]))))

(ert-deftest qg-elisp-mutation-marks-the-first-evaluated-form ()
  (pcase-dolist (`(,entry . ,source)
                 '(([1 16 1 24 "reach" "\"result\""] . "(defun plain () \"result\")")
                   ([1 17 1 18 "reach" ")"] . "(defun nothing ())")
                   ([3 2 3 6 "reach" "'ran"]
                    . "(defun command ()\n  \"Café.\" (declare (pure t)) (interactive)\n  'ran)")))
    (should (equal (car (qg-elisp-tests--mutation-edits #'qg-elisp-mutation--definition source))
                   entry))))

(ert-deftest qg-elisp-mutation-walks-executable-forms-and-returned-values ()
  (let ((edits (qg-elisp-tests--mutation-edits
                #'qg-elisp-mutation--definition
                "(defun example (name)\n"
                "  (identity 4)\n"
                "  (setq other t temp 8)\n"
                "  (when name nil)\n"
                "  (unless name (not (not name)))\n"
                "  (function (lambda () 9))\n"
                "  (defun nested () 10)\n"
                "  (let* ((saved 6))\n"
                "    (progn (list nil) (cond (name (setq other nil temp t)) (t name)))))\n")))
    (should (equal (qg-elisp-tests--mutation-replacements edits)
                   '(("n+1" "5") ("n+1" "9") ("drop not" "(not name)")
                     ("drop not" "name") ("n+1" "7") ("nil" "nil"))))))

(ert-deftest qg-elisp-mutation-does-not-treat-atoms-and-improper-lists-as-calls ()
  (let ((edits (qg-elisp-tests--mutation-edits
                #'qg-elisp-mutation--definition
                "(defun example ()\n"
                "  (let ((plain) spread) (a . b))\n"
                "  (not (eq 2 3))\n"
                "  ())\n")))
    (should (equal (qg-elisp-tests--mutation-replacements edits)
                   '(("eq" "(eq 2 3)") ("n+1" "3") ("n+1" "4"))))))

(ert-deftest qg-elisp-tests-mutation-boolean ()
  "Flip literal booleans and leave an empty list and a quoted form alone."
  (with-temp-buffer
    (insert "t nil () (quote t)")
    (should (equal (qg-elisp-mutation--boolean '(t 1 2))
                   '([1 0 1 1 "nil" "nil"])))
    (should (equal (qg-elisp-mutation--boolean '(nil 3 6))
                   '([1 2 1 5 "t" "t"])))
    (should-not (qg-elisp-mutation--boolean '(nil 7 9)))
    (should-not (qg-elisp-mutation--boolean '((quote t) 10 19)))))

(ert-deftest qg-elisp-tests-mutation-reader ()
  "Generate mutation spans for a selected definition in a manifest."
  (qg-elisp-tests--current
  (should (fboundp 'qg-elisp-mutation--main))
  (let* ((directory (qg-elisp-tests--temporary-directory))
         (source (qg-elisp-tests--write directory "shape.el" qg-elisp-tests--shape-source))
         (manifest (qg-elisp-tests--shape-manifest directory (list source)))
         (line (with-temp-buffer
                 (insert qg-elisp-tests--shape-source)
                 (goto-char (point-min))
                 (search-forward "(defun shape-target")
                 (line-number-at-pos))))
    (unwind-protect
        (let* ((command-line-args-left (list "shape-target" (number-to-string line) manifest))
               (rows (json-parse-string (with-output-to-string
                                          (qg-elisp-mutation--main))
                                        :null-object nil :array-type 'list)))
          (should (consp rows))
          (should (equal (nth 4 (car rows)) "reach")))
      (qg-elisp-tests--delete directory)))))
(provide 'qg-elisp-tests-mutation)
;;; qg-elisp-tests-mutation.el ends here
