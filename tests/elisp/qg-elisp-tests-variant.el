;;; qg-elisp-tests-variant.el --- ERT tests for variant  -*- lexical-binding: t; -*-

;;; Commentary:
;;; Code:

(eval-and-compile
  (load (concat (file-name-directory (or load-file-name byte-compile-current-file))
                "support/qg-elisp-tests.el")
        nil t))
(require 'qg-elisp-tests-support)
(require 'qg-variant)
(require 'qg-elisp-variant)

(ert-deftest qg-elisp-tests-variant-reads-quoted-forms-in-templates ()
  "Read the unquotes of a template past the quoted forms beside them."
  (should (require 'qg-elisp-variant nil t))
  (qg-elisp-tests--with-positioned
   "(send `(a 'b #'c ,(send \"alpha\") . d))"
   (qg-elisp-tests--variant-stubs
     (should (equal (qg-elisp-tests--outcome #'qg-elisp-variant--top source)
                    '([1 "alpha" "send"]))))))

(ert-deftest qg-elisp-variant-locates-vocabulary-literals ()
  "Locate operands in positioned forms and exclude the declaring expression and docstring."
  (should (require 'qg-elisp-variant nil t))
  (with-temp-buffer
    (set-syntax-table emacs-lisp-mode-syntax-table)
    (insert "(defconst variants '(\n"
            "  (\"alpha\" . \"alpha\") (\"beta\" . 2)))\n"
            "(defcustom preferred\n"
            "  \"alpha\" \"Supplier to use.\")\n"
            "(cl-defun dispatch (&optional (kind \"alpha\"))\n"
            "  \"alpha\"\n"
            "  (let ((mode \"alpha\"))\n"
            "    (cond ((equal kind\n"
            "                  \"alpha\") (send \"alpha\"))))\n"
            "  (cl-case kind ((\"alpha\" \"beta\") (send \"tail\")))\n"
            "  (pcase kind ((or \"alpha\" \"beta\") (list '((\"alpha\" . 1)))))\n"
            "  (condition-case nil (send \"payload\") (error (send \"recovery\")))\n"
            "  (funcall #'(lambda () (send \"scoped\")))\n"
            "  \`((\"alpha\" . ,(send \"quasi\")))\n"
            "  (assq kind variants)\n"
            "  ((lambda () (send \"inline\"))))\n")
    (goto-char (point-min))
    (let (forms)
      (dotimes (_ 3)
        (push (read (current-buffer)) forms))
      (qg-elisp-tests--variant-stubs
        (should (equal (qg-elisp-variant--rows #'ignore (nreverse forms))
                       [[4 "alpha" nil] [5 "alpha" nil] [9 "alpha" "equal"] [9 "alpha" "send"]
                        [10 "alpha" nil] [10 "beta" nil] [10 "tail" "send"] [11 "alpha" nil]
                        [11 "beta" nil] [11 "alpha" nil] [12 "payload" "send"] [12 "recovery" "send"]
                        [13 "scoped" "send"] [14 "alpha" nil] [14 "quasi" "send"] [16 "inline" "send"]
                        ["dispatch" ["kind" "variants"]]]))))))

(ert-deftest qg-elisp-variant-reads-fixed-positions-and-calls ()
  "Skip fixed-position labels and read the literals of call operands."
  (should (require 'qg-elisp-variant nil t))
  (with-temp-buffer
    (set-syntax-table emacs-lisp-mode-syntax-table)
    (insert "(message \"alpha %s\" computed-value)\n"
            "(message (list \"beta\" computed-value))\n"
            "(message `(\"gamma\" ,(send \"delta\")))\n"
            "(make-process :name \"worker\" :command (list \"prog\" \"alpha\"))\n"
            "(let ((tabulated-list-format (vector [\"Name\" 10 t] [\"Size\" 8 t]))\n"
            "      (tabulated-list-sort-key (cons \"epsilon\" nil)))\n"
            "  nil)\n"
            "(setq first-name \"zeta\" second-name \"eta\")\n"
            "(member kind '(\"alpha\" \"beta\"))\n")
    (goto-char (point-min))
    (let (forms)
      (while (progn (forward-comment (point-max)) (not (eobp)))
        (push (read (current-buffer)) forms))
      (qg-elisp-tests--variant-stubs
        (let ((qg-elisp-variant--fixed-positions
               '((arg0 require featurep provide executable-find
                       call-process process-file)
                 (arg1 declare-function)
                 (arg2 start-process start-file-process call-process-region)
                 (data message error user-error format warn)
                 (signal-data signal)
                 (keywords make-process make-network-process start-process)
                 (argv make-process)
                 (columns tabulated-list-format)
                 (sort-key tabulated-list-sort-key))))
          (should (equal (qg-elisp-variant--rows #'ignore (nreverse forms))
                         [[3 "delta" "send"] [4 "alpha" "list"]
                          [9 "alpha" nil] [9 "beta" nil]])))))))

(ert-deftest qg-elisp-tests-variant-fixed-operand-p ()
  "Recognize operand positions and keyword-bounded fixed operands."
  (let ((qg-elisp-variant--fixed-positions
         '((arg0 provider) (arg1 target) (keywords process))))
    (should (qg-elisp-variant--fixed-operand-p 'provider 0 nil))
    (should-not (qg-elisp-variant--fixed-operand-p 'provider 1 nil))
    (should (qg-elisp-variant--fixed-operand-p 'process 0 :command))
    (should-not (qg-elisp-variant--fixed-operand-p 'process 0 'plain))))

(ert-deftest qg-elisp-tests-variant-pattern ()
  "Read literal patterns for pattern styles and predicates."
  (should (require 'qg-elisp-variant nil t))
  (qg-elisp-tests--with-positioned
   "(or \"alpha\" \"beta\")"
   (qg-elisp-tests--variant-stubs
     (should (equal (qg-elisp-variant--pattern source 'pcase)
                    '([1 "alpha" nil] [1 "beta" nil])))))
  (qg-elisp-tests--with-positioned
   "(ready \"alpha\" (find))"
   (qg-elisp-tests--variant-stubs
     (should (equal (qg-elisp-variant--pattern source nil)
                    '([1 "alpha" nil]))))))

(ert-deftest qg-elisp-tests-variant-top ()
  "Filter declared table keys from top-level rows and keep other literals."
  (should (require 'qg-elisp-variant nil t))
  (qg-elisp-tests--with-positioned
   "(defconst table (quote ((\"alpha\" . 1) (\"x\" . 2) (\"beta\" . 3))))"
   (qg-elisp-tests--variant-stubs
     (should (equal (qg-elisp-variant--top source)
                    '([1 "x" nil])))))
  (qg-elisp-tests--with-positioned
   "(send \"alpha\")"
   (qg-elisp-tests--variant-stubs
     (should (equal (qg-elisp-variant--top source)
                    '([1 "alpha" "send"]))))))

(ert-deftest qg-elisp-tests-variant-shape-reader ()
  "Read vocabulary owners, uses and table literals from variant forms."
  (qg-elisp-tests--current
  (should (require 'qg-variant nil t))
  (let* ((directory (qg-elisp-tests--temporary-directory))
         (source (qg-elisp-tests--write directory "variant.el" qg-elisp-tests--variant-source))
         (qg-elisp-variant--fixed-positions nil))
    (unwind-protect
        (let* ((report (qg-elisp-tests--batch-report (list source) #'qg-variant--main))
               (rows (qg-elisp-tests--batch-rows report))
               (first (car rows))
               (owners (append (aref first 4) nil)))
          (should (equal (aref first 0) "variant-sample"))
          (should (equal (aref first 1) "function"))
          (should (member "variant-table" (mapcar (lambda (row) (aref row 0)) rows)))
          (should (member "variant-custom" (mapcar (lambda (row) (aref row 0)) rows)))
          (should owners))
      (qg-elisp-tests--delete directory)))))
(ert-deftest qg-elisp-tests-variant-table-facts ()
  "Read variant table entries, references and lookup calls through special forms."
  (condition-case error
      (progn
        (should (require 'qg-variant nil t))
        (qg-elisp-tests--with-positioned
         "(defconst table '((a . first) (b second (ignored))))"
         (let ((entry (qg-variant--table-entry '(a . first)))
               (entries (qg-variant--table-entries (cadr (caddr (car source))))))
           (should (equal (aref entry 0) "a"))
           (should (equal (aref entry 1) ["first"]))
           (should (equal (length entries) 1))
           (should (qg-variant--lookup-form-p '(assq kind table)))
           (should (qg-variant--lookup-symbol '(assq kind table) (list 'table)))
           (should-not (qg-variant--lookup-symbol '(assq kind other) (list 'table)))))
        (qg-elisp-tests--with-positioned
         "(progn (defun caller (kind value)
                  (let ((handler (cdr (assq kind table))))
                    (setq alias handler)
                    (funcall handler value)
                    (apply (cdr (assq kind table)) value)
                    (lambda (item) (first item))))
                '(first (second))
                (first . tail))"
         (let* ((form (car source))
                (rows (append (qg-variant-rows (list form)) nil))
                (state (list nil))
                (aliases (make-hash-table :test 'eq)))
           (should (> (length rows) 4))
           (should (seq-some (lambda (row) (equal (aref row 0) "variant-reference")) rows))
           (qg-variant--walk-lookups form (list 'table) aliases state)
           (should (seq-some (lambda (row) (equal (aref row 0) "variant-lookup")) (car state))))
         (should-not (qg-variant--lookup-table '(other kind) (list 'table)))
         (should-not (qg-variant--lookup-table ''table (list 'table))))
        (should (equal (qg-variant--binding-table '(alias (assq kind table)) (list 'table)) 'table))
        (should-not (qg-variant--binding-table 'alias (list 'table)))
        (should (equal (qg-variant--call-table '(assq kind table) (list 'table)
                                               (make-hash-table :test 'eq))
                       'table))
        (let ((aliases (make-hash-table :test 'eq)))
          (puthash 'alias 'table aliases)
          (should (equal (qg-variant--call-table 'alias (list 'table) aliases) 'table))
          (should-not (qg-variant--call-table 'other (list 'table) aliases)))
        (should (eq (qg-variant--lookup-handler 'funcall) #'qg-variant--lookup-call))
        (should (eq (qg-variant--lookup-handler 'let) #'qg-variant--lookup-binding))
        (let ((state (list nil)) (aliases (make-hash-table :test 'eq)))
          (qg-variant--walk-lookup-cons
           '(funcall (cdr (assq kind table)) value) (list 'table) aliases state)
          (should (equal (aref (car (car state)) 0) "variant-lookup")))
        (with-temp-buffer
          (set-syntax-table emacs-lisp-mode-syntax-table)
          (insert "(defconst app-table '((first . app-first) (second . app-second)))")
          (goto-char (point-min))
          (let* ((symbols-with-pos-enabled t)
                 (form (read-positioning-symbols (current-buffer)))
                 (rows (append (qg-variant-rows (list form)) nil)))
            (should (seq-some
                     (lambda (row) (equal (aref row 0) "variant-table"))
                     rows)))))
    (error (should (equal (error-message-string error) "")))))

(provide 'qg-elisp-tests-variant)
;;; qg-elisp-tests-variant.el ends here
