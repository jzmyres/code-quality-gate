;;; qg-elisp-tests-shape.el --- ERT tests for shape  -*- lexical-binding: t; -*-

;;; Commentary:
;;; Code:

(eval-and-compile
  (load (concat (file-name-directory (or load-file-name byte-compile-current-file))
                "support/qg-elisp-tests.el")
        nil t))
(require 'qg-elisp-tests-support)
(require 'qg-elisp-generality)
(require 'qg-shape)

(ert-deftest qg-elisp-shape-visits-symbols-in-data ()
  (let* ((symbols-with-pos-enabled t)
         (form (read-positioning-symbols
                (concat "[(defun owner () '(key . callback)) callback \"callback\" "
                        "#s(fixture callback) #s(hash-table data (key callback))]")))
         (definitions (make-hash-table :test 'eq))
         sites)
    (puthash (aref form 0) "owner" definitions)
    (qg-elisp-generality--map-symbols
     form definitions
     (lambda (symbol enclosing)
       (when (eq symbol 'callback)
         (push enclosing sites))))
    (should (equal (nreverse sites) '(("owner") nil nil nil)))))

(ert-deftest qg-elisp-tests-shape-reader ()
  "Read function shapes, forwarders, references and string literals."
  (qg-elisp-tests--current
  (should (require 'qg-shape nil t))
  (let* ((directory (qg-elisp-tests--temporary-directory))
         (source (qg-elisp-tests--write directory "shape.el" qg-elisp-tests--shape-source)))
    (unwind-protect
        (let* ((manifest (qg-elisp-tests--shape-manifest directory (list source)))
               (command-line-args-left (list manifest))
               (default-directory (file-name-as-directory directory))
               (report (json-parse-string (with-output-to-string (qg-shape-main))
                                          :null-object nil :array-type 'list))
               (first (car (nth 1 (car report))))
               (returns (append (nth 5 first) nil)))
          (should (equal (nth 0 first) "shape-sample"))
          (should (equal (nth 0 (cadr (nth 1 (car report)))) "shape-target"))
          (should returns)
          (should (qg-shape--tokens '(if x (list "a" 1 [2]) nil)))
          (should (qg-shape--constant-p '(quote x)))
          (should (qg-shape--constant-p :kw))
          (should-not (qg-shape--constant-p 'word))
          (should (qg-elisp-tests--shape-references
                   "(pred shape-target) (template ,b ,@c)"))
          (should (qg-elisp-tests--shape-references "[a] [a]")))
      (qg-elisp-tests--delete directory)))))
(provide 'qg-elisp-tests-shape)
;;; qg-elisp-tests-shape.el ends here
