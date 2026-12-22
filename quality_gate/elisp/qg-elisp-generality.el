;;; qg-elisp-generality.el --- Read definitions and their uses  -*- lexical-binding: t; -*-
;;; Commentary:
;;; Code:

(require 'cl-lib)
(require 'json)
(require 'qg-elisp-complexity)
(require 'qg-elisp-list)

(defvar qg-elisp-generality--locals nil
  "Bindings visible to the reader in the current Lisp body.")

(defvar qg-elisp-generality--definitions nil
  "Definition forms and their function names in the current file.")

(defvar qg-elisp-generality--call-heads nil
  "Positions of evaluated form heads in the current file.")

(defun qg-elisp-generality--container-elements (form)
  "Return the elements of a vector, record or hash table FORM."
  (cond
   ((vectorp form) (append form nil))
   ((recordp form) (cl-loop for index below (length form) collect (aref form index)))
   ((hash-table-p form) (append (hash-table-keys form) (hash-table-values form)))))

(defun qg-elisp-generality--source-symbol-p (form unpositioned)
  "Identify a source symbol in FORM, allowing bare symbols if UNPOSITIONED."
  (or (symbol-with-pos-p form) (and unpositioned form (symbolp form))))

(defun qg-elisp-generality--map-symbols (form definitions visit &optional enclosing unpositioned)
  "Visit source symbols in FORM, including symbols in data.
DEFINITIONS maps definition forms to names.  Call VISIT with each symbol
and its ENCLOSING definition names.  UNPOSITIONED allows for containers
whose read syntax strips symbol positions."
  (let* ((name (gethash form definitions))
         (enclosing (if name (cons name enclosing) enclosing)))
    (while (consp form)
      (qg-elisp-generality--map-symbols (pop form) definitions visit enclosing unpositioned))
    (if (qg-elisp-generality--source-symbol-p form unpositioned)
        (funcall visit form enclosing)
      (let ((unpositioned (if (vectorp form) unpositioned t)))
        (dolist (element (qg-elisp-generality--container-elements form))
          (qg-elisp-generality--map-symbols element definitions visit enclosing unpositioned))))))

(defun qg-elisp-generality--symbol (item)
  "Return the bare symbol for ITEM when it is a symbol."
  (and (symbolp item) (bare-symbol item)))

(defun qg-elisp-generality--target (form)
  "Return the literal function or variable name in FORM."
  (when (memq (car-safe form) '(quote function))
    (qg-elisp-generality--symbol (cadr form))))

(defun qg-elisp-generality--self-evaluating-p (form)
  "Return non-nil when FORM denotes itself."
  (or (numberp form) (stringp form) (vectorp form)
      (memq form '(nil t)) (keywordp (qg-elisp-generality--symbol form))))

(defun qg-elisp-generality--literal (form)
  "Return a printable literal value for FORM, or nil for a computed value."
  (let ((print-symbols-bare t)
        (print-escape-newlines t))
    (cond
     ((eq (car-safe form) 'quote) (prin1-to-string (cadr form)))
     ((qg-elisp-generality--self-evaluating-p form) (prin1-to-string form)))))

(defun qg-elisp-generality--row (head kind &rest fields)
  "Locate a KIND of use at HEAD and append its FIELDS."
  (apply #'vector (line-number-at-pos (symbol-with-pos-pos head)) kind fields))

(defun qg-elisp-generality--parameter (arg mode)
  "Describe the name and lambda-list MODE of ARG."
  (let ((name (if (consp arg) (car arg) arg)))
    (cond
     ((and (eq mode '&key) (consp name))
      (vector (symbol-name (cadr name)) "&key" (symbol-name (car name))))
     ((qg-elisp-generality--symbol name) (vector (symbol-name name) (symbol-name mode))))))

(defun qg-elisp-generality--table (form)
  "Classify a single-entry alist or plist literal in FORM."
  (when (eq (car-safe form) 'quote)
    (pcase (cadr form)
      (`(,(pred consp)) "alist")
      (`(,(pred symbolp) ,_) "plist"))))

(defun qg-elisp-generality--binding (head name value)
  "Record binding NAME and the candidate lookup table in VALUE at HEAD."
  (when (qg-elisp-generality--symbol name)
    (list (qg-elisp-generality--row head "binding" (symbol-name name) (qg-elisp-generality--table value)))))

(defun qg-elisp-generality--write (head name value)
  "Record assignment of VALUE to NAME at HEAD."
  (when (qg-elisp-generality--symbol name)
    (cons (qg-elisp-generality--row head "write" (symbol-name name) (qg-elisp-generality--literal value))
          (qg-elisp-generality--binding head name value))))

(defun qg-elisp-generality--references (form)
  "Find literal function references nested in a computed FORM."
  (cond
   ((qg-elisp-generality--target form) (list (symbol-name (qg-elisp-generality--target form))))
   ((consp form)
    (nconc (qg-elisp-generality--references (car form)) (qg-elisp-generality--references (cdr form))))))

(defun qg-elisp-generality--apply-arguments (operands)
  "Return OPERANDS with their final literal list spliced, or `:dynamic'."
  (let* ((tail (car (last operands)))
         (fixed (butlast operands)))
    (qg-elisp-list-read
     tail
     (lambda (values)
       (if (proper-list-p values)
           (append fixed (mapcar (lambda (value) (list 'quote value)) values))
         :dynamic))
     (lambda (values) (append fixed values))
     (lambda (value) (if (null value) fixed :dynamic)))))

(defun qg-elisp-generality--invoke (head form)
  "Describe a higher-order call in FORM at HEAD."
  (let* ((target (cadr form))
         (name (qg-elisp-generality--target target))
         (operands (cddr form))
         (arguments (if (eq head (cadr qg-elisp-complexity-indirect-call-forms))
                        (qg-elisp-generality--apply-arguments operands)
                      operands)))
    (list (cond
           ((not name)
            (let* ((binding (assq (qg-elisp-generality--symbol target)
                                  qg-elisp-generality--locals))
                   (references (qg-elisp-generality--references
                                (if binding (cadr binding) target))))
              (qg-elisp-generality--row head "computed" (vconcat references))))
           ((eq arguments :dynamic) (qg-elisp-generality--row head "unpacked" (symbol-name name)))
           (t (qg-elisp-generality--call head name arguments))))))

(defun qg-elisp-generality--call (head name operands)
  "Describe a call to NAME with OPERANDS at HEAD."
  (qg-elisp-generality--row
   head "call" (symbol-name name)
   (vconcat (mapcar #'qg-elisp-generality--literal operands))
   (vconcat (mapcar (lambda (operand)
                      (let ((symbol (qg-elisp-generality--symbol operand)))
                        (and (keywordp symbol) (symbol-name symbol))))
                    operands))))

(defun qg-elisp-generality--local-table (binding kind)
  "Record a local BINDING holding a one-entry table of KIND."
  (when (equal kind (qg-elisp-generality--table (cadr binding)))
    (let ((name (caddr binding)))
      (list (qg-elisp-generality--row name "literal_lookup" (symbol-name name))))))

(defconst qg-elisp-generality--lookups
  '((assq 2 "alist") (assoc 2 "alist") (assq-default 2 "alist")
    (alist-get 2 "alist") (rassq 2 "alist") (rassoc 2 "alist")
    (plist-get 1 "plist") (plist-member 1 "plist") (lax-plist-get 1 "plist"))
  "Lookup forms with their table operand and table kind.")

(defconst qg-elisp-generality--function-kind 'function
  "Symbol for the function definition event and function quote form.")

(defun qg-elisp-generality-function (head form)
  "Record the signature of function FORM at HEAD."
  (list (qg-elisp-generality--row
         head (symbol-name qg-elisp-generality--function-kind)
         (symbol-name (cadr form))
         (let ((mode 'required) rows)
           (dolist (arg (nreverse (qg-elisp-list-elements (nth 2 form))))
             (let ((symbol (qg-elisp-generality--symbol arg)))
               (if (and symbol (string-prefix-p "&" (symbol-name symbol)))
                   (setq mode symbol)
                 (push (qg-elisp-generality--parameter arg mode) rows)
                 (when (memq mode '(&rest &body))
                   (setq mode '&aux)))))
           (vconcat (nreverse rows))))))

(defun qg-elisp-generality-custom (head form)
  "Record the customization variable in FORM at HEAD."
  (list (qg-elisp-generality--row head "custom" (symbol-name (cadr form))
                          (qg-elisp-generality--literal (nth 2 form)))))

(defun qg-elisp-generality-variable (head form)
  "Record the variable initialized by FORM at HEAD."
  (when (qg-elisp-list-definition head form)
    (qg-elisp-generality--binding head (cadr form) (nth 2 form))))

(defun qg-elisp-generality--assign (head form)
  "Record assignments in FORM at HEAD."
  (let ((pairs (cdr form)) rows)
    (while (consp pairs)
      (let ((name (pop pairs)) (value (pop pairs)))
        (setq rows (nconc (qg-elisp-generality--write head name value) rows))))
    rows))

(defun qg-elisp-generality--set (head form)
  "Record a quoted variable assignment in FORM at HEAD."
  (qg-elisp-generality--write head (qg-elisp-generality--target (cadr form)) (nth 2 form)))

(defun qg-elisp-generality--settings (head form)
  "Record Custom settings in FORM at HEAD."
  (cl-loop for setting in (cdr form)
           for spec = (and (eq (car-safe setting) 'quote) (cadr setting))
           when (consp spec)
           append (qg-elisp-generality--write head (car spec) (cadr spec))))

(defun qg-elisp-generality-class (head form)
  "Record the class and its declared bases in FORM at HEAD."
  (let ((name (symbol-name (cadr form))))
    (list (qg-elisp-generality--row head "abstraction" "class" name)
          (qg-elisp-generality--row head "subclass" name
                            (vconcat (mapcar #'symbol-name (nth 2 form)))))))

(defun qg-elisp-generality-generic (head form)
  "Record a generic function and inline methods in FORM at HEAD."
  (let ((name (symbol-name (cadr form))))
    (append (qg-elisp-generality-function head form)
            (list (qg-elisp-generality--row head "abstraction" "generic" name))
            (cl-loop for option in (nthcdr 3 form)
                     when (eq (car-safe option) :method)
                     collect (qg-elisp-generality--method-row head name (cdr option))))))

(defun qg-elisp-generality--method-row (head name tail)
  "Record a method for NAME with its qualifiers and specializers in TAIL at HEAD."
  (let ((print-symbols-bare t)
        qualifiers)
    (while (keywordp (qg-elisp-generality--symbol (car tail)))
      (push (pop tail) qualifiers))
    (qg-elisp-generality--row head "method" name
                       (prin1-to-string (cons qualifiers (mapcar #'cdr-safe (car tail)))))))

(defun qg-elisp-generality-method (head form)
  "Record the generic implementation in FORM at HEAD."
  (list (qg-elisp-generality--method-row head (symbol-name (cadr form)) (cddr form))))

(defconst qg-elisp-generality--readers
  (append
   '((setq . qg-elisp-generality--assign) (setq-default . qg-elisp-generality--assign)
     (setq-local . qg-elisp-generality--assign)
     (setopt . qg-elisp-generality--assign)
     (set . qg-elisp-generality--set) (set-default . qg-elisp-generality--set)
     (set-default-toplevel-value . qg-elisp-generality--set) (set-variable . qg-elisp-generality--set)
     (customize-set-variable . qg-elisp-generality--set) (customize-save-variable . qg-elisp-generality--set)
     (custom-set-variables . qg-elisp-generality--settings))
   (mapcar (lambda (head) (cons head #'qg-elisp-generality--invoke))
           qg-elisp-complexity-indirect-call-forms))
  "Reader functions for assignments and higher-order calls.")

(defun qg-elisp-generality--use (head form)
  "Record an ordinary call FORM and any table lookup at HEAD."
  (let ((lookup (assq head qg-elisp-generality--lookups)))
    (cons (qg-elisp-generality--call head (bare-symbol head) (cdr form))
          (when lookup
            (let* ((index (nth 1 lookup))
                   (kind (nth 2 lookup))
                   (operand (nth index form))
                   (name (qg-elisp-generality--symbol operand))
                   (binding (assq name qg-elisp-generality--locals)))
              (cond
               (binding (qg-elisp-generality--local-table binding kind))
               (name (list (qg-elisp-generality--row
                            head "lookup" (symbol-name name) kind)))
               ((equal kind (qg-elisp-generality--table operand))
                (list (qg-elisp-generality--row head "literal_lookup" "<table literal>")))))))))

(defun qg-elisp-generality--events (form head)
  "Return definition and use events in FORM headed by HEAD."
  (unless (memq head '(quote function \`))
    (let ((reader (or (nth 1 (qg-elisp-list-definition head))
                      (alist-get head qg-elisp-generality--readers))))
      (puthash (symbol-with-pos-pos head) t qg-elisp-generality--call-heads)
      (when (memq reader '(qg-elisp-generality-function qg-elisp-generality-generic
                           qg-elisp-generality-method))
        (puthash form (symbol-name (cadr form)) qg-elisp-generality--definitions))
      (if reader
          (funcall reader head form)
        (qg-elisp-generality--use head form)))))

(defun qg-elisp-generality-method-body (form)
  "Return the body of method FORM after its qualifiers and arguments."
  (let ((body (cddr form)))
    (while (keywordp (qg-elisp-generality--symbol (car body)))
      (pop body))
    (cdr body)))

(defun qg-elisp-generality-cond-body (form)
  "Return evaluated expressions from the clauses of FORM."
  (apply #'append (mapcar #'qg-elisp-list-elements (cdr form))))

(defun qg-elisp-generality--pattern-body (form)
  "Return the expression and clause bodies in pattern dispatch FORM."
  (cons (cadr form) (apply #'append (mapcar #'cdr-safe (cddr form)))))

(defconst qg-elisp-generality--body-readers
  `((,qg-elisp-generality--function-kind . ignore)
    (cond . qg-elisp-generality-cond-body)
    (pcase . qg-elisp-generality--pattern-body) (cl-case . qg-elisp-generality--pattern-body))
  "Readers for evaluated expressions in forms with special syntax.")

(defun qg-elisp-generality-form-reader (head)
  "Return the reader for the evaluated operands of the special form HEAD."
  (alist-get head qg-elisp-generality--body-readers))

(defun qg-elisp-generality-initializer (form)
  "Return the variable initializer in FORM."
  (list (nth 2 form)))

(defun qg-elisp-generality--children (form head)
  "Return evaluated children of FORM headed by HEAD."
  (let ((reader (or (nth 2 (qg-elisp-list-definition head))
                    (alist-get head qg-elisp-generality--body-readers))))
    (cond
     (reader (copy-sequence (funcall reader form)))
     ((or (eq head '\`) (qg-elisp-list-body-reader head))
      (qg-elisp-list-children form head))
     ((symbolp head) (qg-elisp-list-elements (cdr form)))
     (t (qg-elisp-list-elements form)))))

(defun qg-elisp-generality--let-binding (binding)
  "Describe BINDING with its initializer and positioned name."
  (let* ((positioned (if (consp binding) (car binding) binding))
         (name (qg-elisp-generality--symbol positioned)))
    (when name (list name (car-safe (cdr-safe binding)) positioned))))

(defun qg-elisp-generality--let (form sequential)
  "Read local bindings and the body of FORM, with SEQUENTIAL initializers for let*."
  (let ((qg-elisp-generality--locals qg-elisp-generality--locals)
        (bindings (delq nil (mapcar #'qg-elisp-generality--let-binding (cadr form))))
        rows)
    (dolist (binding bindings)
      (let ((value (cadr binding)) (name (caddr binding)))
        (setq rows (nconc (qg-elisp-generality--forms value)
                          (list (qg-elisp-generality--row name "write" (symbol-name name)
                                                   (qg-elisp-generality--literal value)))
                          rows)))
      (when sequential (push binding qg-elisp-generality--locals)))
    (unless sequential
      (setq qg-elisp-generality--locals (append bindings qg-elisp-generality--locals)))
    (nconc (mapcan #'qg-elisp-generality--forms (cddr form)) rows)))

(defun qg-elisp-generality--forms (form)
  "Collect definition and use events from FORM without evaluating it."
  (let ((pending (list form)) rows)
    (while pending
      (let* ((current (pop pending))
             (head (car-safe current)))
        (when (consp current)
          (if (memq head '(let let*))
              (setq rows (nconc (qg-elisp-generality--let
                                 current (eq (qg-elisp-list-binding-order head) 'sequential))
                                rows))
            (when (and (symbol-with-pos-p head) (proper-list-p current))
              (setq rows (nconc (qg-elisp-generality--events current head) rows)))
            (setq pending (nconc (qg-elisp-generality--children current head) pending))))))
    rows))

(defun qg-elisp-generality--value-sites (form references)
  "Record symbol values from FORM in the REFERENCES table."
  (qg-elisp-generality--map-symbols
   form qg-elisp-generality--definitions
   (lambda (symbol enclosing)
     (let ((name (symbol-name symbol)))
       (unless (or (gethash name references) (member name enclosing)
                   (and (symbol-with-pos-p symbol)
                        (gethash (symbol-with-pos-pos symbol) qg-elisp-generality--call-heads)))
         (puthash name (if (symbol-with-pos-p symbol)
                           (qg-elisp-generality--row symbol "reference" name)
                         (vector 1 "reference" name))
                  references))))))

(defun qg-elisp-generality--report-forms (forms)
  "Collect definition and use events from the read FORMS of one file."
  (let ((qg-elisp-generality--definitions (make-hash-table :test 'eq))
        (qg-elisp-generality--call-heads (make-hash-table :test 'eql))
        (references (make-hash-table :test 'equal))
        rows)
    (dolist (form forms)
      (setq rows (nconc (qg-elisp-generality--forms form) rows))
      (qg-elisp-generality--value-sites form references))
    (vconcat (nreverse rows) (hash-table-values references))))

(defun qg-elisp-generality--main ()
  "Write one reader report for every file in the batch manifest."
  (qg-elisp-list-report #'qg-elisp-generality--report-forms))

(declare-function qg-elisp-child-temporary-file "qg-elisp-child" (prefix))

(when (bound-and-true-p edebug-all-defs)
  (require 'ert)
  (ert-deftest qg-generality-reader-coverage ()
    "Exercise the positioned reader with calls, settings and lookups."
    (let ((symbols-with-pos-enabled t))
      (dolist (entry '((qg-elisp-generality--assign "(setq sample 2)" "write")
                       (qg-elisp-generality--set "(set 'sample 2)" "write")
                       (qg-elisp-generality--settings
                        "(custom-set-variables '(sample 2))" "write")
                       (qg-elisp-generality--invoke "(funcall #'sample 2)" "call")
                       (qg-elisp-generality-class "(defclass sample () ())" "abstraction")
                       (qg-elisp-generality-custom "(defcustom sample 2 \"Fixture.\")" "custom")
                       (qg-elisp-generality-generic "(cl-defgeneric sample (value))" "function")
                       (qg-elisp-generality-method
                        "(cl-defmethod sample ((value integer)) value)" "method")
                       (qg-elisp-generality-variable "(defconst sample 2)" "binding")))
        (let* ((form (read-positioning-symbols (nth 1 entry)))
               (rows (funcall (car entry) (car form) form)))
          (should (equal (aref (car rows) 1) (nth 2 entry))))))
    (should (equal (qg-elisp-generality-cond-body '(cond ((ready) (act)) (t (wait))))
                   '((act) (ready) (wait) t)))
    (should-not (qg-elisp-generality-cond-body '(cond)))
    (should (equal (qg-elisp-generality--pattern-body '(pcase subject ('ready (act))))
                   '(subject (act))))
    (should (equal (qg-elisp-generality--pattern-body '(cl-case subject (ready) (t (wait))))
                   '(subject (wait))))
    (should (equal (qg-elisp-generality-initializer '(defconst sample (init))) '((init))))
    (should (equal (qg-elisp-generality-initializer '(defvar sample)) '(nil)))
    (should (equal (qg-elisp-generality-method-body
                    '(cl-defmethod sample :around ((value integer)) (act value)))
                   '((act value))))
    (should (equal (qg-elisp-generality-method-body '(cl-defmethod sample (value) value))
                   '(value)))
    (should (equal (qg-elisp-generality--let-binding '(sample (init))) '(sample (init) sample)))
    (should (equal (qg-elisp-generality--let-binding 'sample) '(sample nil sample)))
    (let ((source (qg-elisp-child-temporary-file "qg-generality-source-"))
          (manifest (qg-elisp-child-temporary-file "qg-generality-manifest-")))
      (unwind-protect
          (progn
            (with-temp-file source
              (insert "(defun qg-example (x &optional y &rest more) (list x y more))\n"
                      "(cl-defun qg-key (&key ((:width size) 3)) size)\n"
                      "(cl-defun qg-rest (&rest args) args)\n"
                      "(qg-example 1 \"word\" [1] nil t :x computed)\n"
                      "(funcall #'qg-key :width 3)\n"
                      "(apply #'qg-example 1 '(2))\n"
                      "(apply #'qg-example '(1 . 2))\n"
                      "(apply #'qg-example (list 1 2))\n"
                      "(apply #'qg-example nil)\n"
                      "(apply #'qg-example args)\n"
                      "(funcall (if var #'qg-example 'qg-key))\n"
                      "(defcustom qg-config 3 \"Fixture.\")\n"
                      "(set-default 'qg-config 3)\n"
                      "(setq qg-config 4)\n"
                      "(custom-set-variables '(qg-config 5))\n"
                      "(defconst qg-table '((x . 1)))\n"
                      "(assq 'x qg-table)\n"
                      "(plist-get '(:x 1) :x)\n"
                      "(let ((table '((x . 1)))) (assq 'x table))\n"
                      "(let* ((fn #'qg-example)) (funcall fn) (assq 'x fn))\n"
                      "(cl-defgeneric qg-method (x) (:method ((x integer)) x))\n"
                      "(cl-defmethod qg-method :around ((x string)) x)\n"
                      "(defclass qg-base () ()) (defclass qg-leaf (qg-base) ())\n"
                      "(cond (flag (qg-example 3)))\n"
                      "(pcase flag ('ready (qg-example 3)))\n"
                      "`(list ,(qg-example 3))\n"
                      "#s(fixture qg-record-callback)\n"
                      "((lambda () (qg-example 3)))\n"
                      "(setq qg-generality-fixture-evaluated t)\n"))
            (with-temp-file manifest
              (insert (json-encode (vector source (concat source "/missing")))))
            (let* ((command-line-args-left (list manifest))
                   (report (json-parse-string (with-output-to-string (qg-elisp-generality--main))))
                   (rows (aref (aref report 0) 1))
                   (events (mapcar (lambda (row) (aref row 1)) (append rows nil))))
              (dolist (kind '("function" "call" "reference" "unpacked" "computed" "custom" "write"
                              "binding" "lookup" "literal_lookup" "abstraction" "method" "subclass"))
                (should (member kind events)))
              (should (stringp (aref (aref report 1) 2)))
              (should-not (boundp 'qg-generality-fixture-evaluated))))
        (delete-file source)
        (delete-file manifest)))))

(provide 'qg-elisp-generality)
;;; qg-elisp-generality.el ends here
