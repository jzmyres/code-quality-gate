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

(ert-deftest qg-elisp-tests-variant-entries ()
  "Read the functions of table rows and the field that a call reads."
  (qg-elisp-tests--current
   (let* ((directory (qg-elisp-tests--temporary-directory))
          (source (qg-elisp-tests--write
                   directory "entries.el"
                   (concat "(defvar unset)\n(defconst texts '((red . \"r\")))\n"
                           "(defconst rows '((red . paint) (blue mix) (3 . skip) (green \"g\" 1)\n"
                           " (gray \"x\" (a b) :on (\"f\" . fade) :off nil)))\n"
                           "(defun start (key)\n"
                           "  (funcall (cdr (plist-get (cdr (assq key rows)) :on))))\n")))
          (qg-elisp-variant--fixed-positions nil))
     (unwind-protect
         (let ((rows (append (qg-elisp-tests--batch-rows
                              (qg-elisp-tests--batch-report (list source) #'qg-variant--main))
                             nil)))
           (should (member ["rows" 3 4 [[nil "red" "paint"] [nil "blue" "mix"]
                                        [":on" "gray" "fade"]]]
                           rows))
           (should-not (seq-find (lambda (row) (and (= (length row) 4) (equal (aref row 0) "texts")))
                                 rows))
           (should (member ["rows" ":on"] rows)))
       (qg-elisp-tests--delete directory)))))

(ert-deftest qg-elisp-tests-variant-call-targets ()
  "Distinguish called entries from arguments and shadowed aliases."
  (with-temp-buffer
    (set-syntax-table emacs-lisp-mode-syntax-table)
    (insert "(defun run (key)\n"
            "  (let* ((item (cdr (assq key handlers))) (next item))\n"
            "    (apply next nil)\n"
            "    (let ((item nil)) (funcall item))\n"
            "    (setq item (alist-get key actions))\n"
            "    (funcall item)\n"
            "    (setq item nil) (funcall item)\n"
            "    (funcall (register (gethash key callbacks)))\n"
            "    (funcall #'finish) (apply 'close nil)))")
    (goto-char (point-min))
    (let* ((symbols-with-pos-enabled t)
           (form (read-positioning-symbols (current-buffer)))
           (rows (append (qg-variant-rows (list form)) nil)))
      (should (equal (seq-filter (lambda (row) (and (= (length row) 2) (not (vectorp (aref row 1)))))
                                 rows)
                     '(["handlers" nil] ["actions" nil])))
      (should (member [9 "finish" "run" t] rows))
      (should (member [9 "close" "run" t] rows)))))

(ert-deftest qg-elisp-tests-variant-selection ()
  "Record dynamic lookup and membership selections while ignoring literal keys."
  (with-temp-buffer
    (set-syntax-table emacs-lisp-mode-syntax-table)
    (insert "(defun helper (key tbl &optional extra) (or extra (cdr (assq key tbl))))\n"
            "(defun outer (key tbl) (helper key tbl))\n"
            "(defun f (kind modes)\n"
            "  (assq kind table) (memq kind items) (plist-get props kind)\n"
            "  (let ((tbl aliased-table)) (cdr (assq kind tbl)))\n"
            "  (let ((a chained-table)) (let ((b a)) (cdr (assq kind b))))\n"
            "  (let ((shadow-global nil)) (cdr (assq kind shadow-global)))\n"
            "  (let ((shadow-local '((a . 1)))) (cdr (assq kind shadow-local)))\n"
            "  (let ((shadow-chain nil)) (let ((b shadow-chain)) (cdr (assq kind b))))\n"
            "  (helper kind passed) (outer kind nested)\n"
            "  (assq 'alpha ignored) (assq '(alpha) quoted-ignored) (assq kind modes)\n"
            "  (funcall (lambda (shadowed) (assq kind shadowed)) nil))\n")
    (goto-char (point-min))
    (let ((symbols-with-pos-enabled t) forms)
      (while (progn (skip-chars-forward " \t\n") (not (eobp)))
        (push (read-positioning-symbols (current-buffer)) forms))
      (let ((rows (append (qg-variant-rows (nreverse forms)) nil)))
        (dolist (name '("table" "items" "props" "aliased-table" "chained-table" "passed" "nested"))
          (should (member (vector "select" name t) rows)))
        (dolist (name '("ignored" "quoted-ignored" "modes" "shadowed"
                        "shadow-global" "shadow-local" "shadow-chain"))
          (should-not (member (vector "select" name t) rows)))))))

(provide 'qg-elisp-tests-variant)
;;; qg-elisp-tests-variant.el ends here
