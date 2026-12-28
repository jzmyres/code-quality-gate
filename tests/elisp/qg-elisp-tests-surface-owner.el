;;; qg-elisp-tests-surface-owner.el --- ERT tests for surface-owner  -*- lexical-binding: t; -*-

;;; Commentary:
;;; Code:

(eval-and-compile
  (load (concat (file-name-directory (or load-file-name byte-compile-current-file))
                "support/qg-elisp-tests.el")
        nil t))
(require 'qg-elisp-tests-support)
(require 'qg-elisp-surface-owner)

(ert-deftest qg-elisp-surface-owner-locates-literal-operands ()
  "Report the literal operands of commands, file operations and alists."
  (require 'qg-elisp-surface-owner)
  (let ((source (make-temp-file "qg-surfaces-"))
        (manifest (make-temp-file "qg-surfaces-manifest-")))
    (unwind-protect
        (progn
          (with-temp-file source
            (insert "(call-process \"cat\" nil nil nil \"argument\")\n"
                    "(process-file \"tar\")\n"
                    "(start-process \"process\" nil \"git\")\n"
                    "(make-process :name \"worker\" :command '(\n"
                    "  \"make\" \"argument\"))\n"
                    "(let* ((path (expand-file-name \"cache.json\" root))\n"
                    "       (alias path))\n"
                    "  (find-file-noselect alias))\n"
                    "(write-region start end \"report.json\")\n"
                    "(list (cons 'schema \"response/2\"))\n"
                    "'((version . \"response/3\"))\n"
                    "(message \"cat\")\n"
                    "'(call-process \"quoted\")\n"
                    "(expand-file-name \"unused.json\" root)\n"
                    "(make-process :name \"worker\" :command (list \"cp\" dynamic-argument))\n"
                    "(let ((path \"input.txt\")) (insert-file-contents path))\n"
                    "(list (list :version \"response/4\"))\n"
                    "`((schema . \"response/5\"))\n"
                    "(make-process :name \"worker\" :command \"solo\")\n"
                    "(make-process :name \"worker\" :command (list \"list-tool\" \"argument\"))\n"
                    "(make-process :command '(\"unnamed\"))\n"))
          (with-temp-file manifest
            (insert (json-encode (vector source))))
          (let* ((command-line-args-left (list manifest))
                 (report (json-parse-string (with-output-to-string (qg-elisp-surface-owner--main))
                                            :null-object nil))
                 (rows [[1 "command" "cat" ["cat" "argument"]]
                        [2 "command" "tar" ["tar"]]
                        [3 "command" "git" ["git"]]
                        [5 "command" "make" ["make" "argument"]]
                        [8 "file read" ["join" ["unknown"] ["lit" "cache.json"]]]
                        [6 "state path" "cache.json" nil]
                        [9 "state path" "report.json" nil]
                        [10 "data format" "response/2" nil]
                        [11 "data format" "response/3" nil]
                        [15 "command" "cp" nil]
                        [16 "file read" ["lit" "input.txt"]]
                        [16 "state path" "input.txt" nil]
                        [17 "data format" "response/4" nil]
                        [18 "data format" "response/5" nil]
                        [20 "command" "list-tool" ["list-tool" "argument"]]]))
            (should (equal report (vector (vector source rows nil))))))
      (delete-file source)
      (delete-file manifest))))

(ert-deftest qg-elisp-surface-owner-resolves-literal-data ()
  "Report every program that literal data may supply to a launch, or an unknown one."
  (require 'qg-elisp-surface-owner)
  (let ((source (make-temp-file "qg-surfaces-launch-"))
        (manifest (make-temp-file "qg-surfaces-launch-manifest-")))
    (unwind-protect
        (pcase-dolist (`(,form . ,programs) qg-elisp-tests--launches)
          (with-temp-file source
            (insert "(defconst table '((\"build\" . (\"claude\" \"-p\")) (\"review\" . (\"codex\" \"-x\"))))\n"
                    "(defvar single \"single\")\n(defvar twice \"a\")\n(defvar twice \"b\")\n"
                    "(defvar changed \"git\")\n(defvar pushed \"git\")\n(defvar added \"git\")\n"
                    "(defun change () (setq changed role) (push role pushed) (add-to-list 'added role))\n"
                    form "\n"))
          (with-temp-file manifest
            (insert (json-encode (vector source))))
          (let* ((command-line-args-left (list manifest))
                 (report (json-parse-string (with-output-to-string (qg-elisp-surface-owner--main))
                                            :null-object nil))
                 (rows (append (aref (aref report 0) 1) nil)))
            (ert-info (form :prefix "Form: ")
              (should-not (aref (aref report 0) 2))
              (should (equal (sort (mapcar (lambda (row) (aref row 2)) rows) #'string<) programs))
              (should (seq-every-p (lambda (row) (equal (aref row 1) "command")) rows)))))
      (delete-file source)
      (delete-file manifest))))

(ert-deftest qg-elisp-tests-surface-owner-lists ()
  "Return each list in a nested form in source order."
  (require 'qg-elisp-surface-owner)
  (should (equal (qg-elisp-surface-owner--lists '((a) b (c (d))))
                 '(((a) b (c (d))) (a) (c (d)) (d))))
  (should (equal (qg-elisp-surface-owner--lists '(a (b c) ((d))))
                 '((a (b c) ((d))) (b c) ((d)) (d))))
  (should-not (qg-elisp-surface-owner--lists 'atom)))

(ert-deftest qg-elisp-tests-surface-owner-computed-head ()
  "Walk the body of a form whose head is a lambda expression."
  (require 'qg-elisp-surface-owner)
  (let ((source (make-temp-file "qg-surfaces-computed-"))
        (manifest (make-temp-file "qg-surfaces-computed-manifest-")))
    (unwind-protect
        (progn
          (with-temp-file source
            (insert "((lambda (value) (call-process value)) \"argument\")\n"))
          (with-temp-file manifest
            (insert (json-encode (vector source))))
          (let* ((command-line-args-left (list manifest))
                 (report (json-parse-string (with-output-to-string (qg-elisp-surface-owner--main))
                                            :null-object nil)))
            (should-not (aref (aref report 0) 2))
            (should (equal (mapcar (lambda (row) (list (aref row 1) (aref row 2)))
                                   (append (aref (aref report 0) 1) nil))
                           '(("command" nil))))))
      (delete-file source)
      (delete-file manifest))))
(ert-deftest qg-elisp-surface-owner-follows-long-indirect-launch ()
  "Locate a launch after a sequence of indirect calls."
  (let ((source (make-temp-file "qg-indirect-")))
    (unwind-protect
        (progn
          (with-temp-file source
            (insert "(funcall " (apply #'concat (make-list 500 "#'funcall "))
                    "#'call-process \"tool\")"))
          (should (equal (qg-elisp-tests--batch-report
                          (list source) #'qg-elisp-surface-owner--main)
                         (vector (vector source [[1 "command" "tool" ["tool"]]] nil)))))
      (delete-file source))))

(ert-deftest qg-elisp-surface-owner-reads-expressions ()
  "Report file-read path expressions for literal, joined, local and computed reads."
  (let ((source (make-temp-file "qg-reads-")))
    (unwind-protect
        (progn
          (with-temp-file source
            (insert "(insert-file-contents \"prompts/a.md\")\n"
                    "(find-file-noselect (expand-file-name \"b.md\" \"prompts\"))\n"
                    "(let ((dir (file-name-directory (or load-file-name buffer-file-name))))\n"
                    "  (insert-file-contents-literally (file-name-concat dir \"c.md\")))\n"
                    "(let ((p (concat \"prompts/\" \"d.md\"))) (insert-file-contents p))\n"
                    "(defun load (root name)\n"
                    "  (insert-file-contents (expand-file-name name (expand-file-name \"prompts\" root)))\n"
                    "  (insert-file-contents (expand-file-name \"single.md\")))\n"
                    "(write-region \"x\" nil \"out.md\")\n"
                    "(insert-file-contents (concat (symbol-name 'x) \".md\"))\n"
                    "(let ((cyc cyc)) (insert-file-contents cyc))\n"
                    "(insert-file-contents (car '(\"e.md\" \"f.md\")))\n"))
          (should (equal
                   (seq-filter
                    (lambda (row) (equal (aref row 1) "file read"))
                    (aref (aref (qg-elisp-tests--batch-report
                                 (list source) #'qg-elisp-surface-owner--main)
                                0)
                          1))
                   '([1 "file read" ["lit" "prompts/a.md"]]
                     [2 "file read" ["join" ["lit" "prompts"] ["lit" "b.md"]]]
                     [4 "file read" ["join" ["dirname" ["file"]] ["lit" "c.md"]]]
                     [5 "file read" ["concat" ["lit" "prompts/"] ["lit" "d.md"]]]
                     [7 "file read" ["join" ["join" ["unknown"] ["lit" "prompts"]] ["unknown"]]]
                     [8 "file read" ["lit" "single.md"]]
                     [10 "file read" ["concat" ["unknown"] ["lit" ".md"]]]
                     [11 "file read" ["unknown"]]
                     [12 "file read" ["lit" "e.md"]]))))
      (delete-file source))))

(provide 'qg-elisp-tests-surface-owner)
;;; qg-elisp-tests-surface-owner.el ends here
