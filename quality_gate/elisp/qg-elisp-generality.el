;;; qg-elisp-generality.el --- Read definitions and their uses  -*- lexical-binding: t; -*-
;;; Commentary:
;;; Code:

(require 'cl-lib)
(require 'json)
(require 'qg-elisp-complexity)
(require 'qg-elisp-list)
(require 'qg-elisp-walk)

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
  (qg-elisp-walk
   (list (list form enclosing unpositioned))
   (lambda (item)
     (let* ((current (nth 0 item))
            (parents (nth 1 item))
            (loose (nth 2 item))
            (name (and (consp current) (gethash current definitions)))
            (enclosing (if name (cons name parents) parents)))
       (cond
        ((consp current)
         (append
          (mapcar (lambda (element) (list element enclosing loose))
                  (qg-elisp-walk-elements current))
          (let ((tail (qg-elisp-walk-tail current)))
            (when tail (list (list tail enclosing loose))))))
        ((qg-elisp-generality--source-symbol-p current loose)
         (funcall visit current enclosing)
         nil)
        (t
         (let ((loose (if (vectorp current) loose t)))
           (mapcar (lambda (element) (list element enclosing loose))
                   (qg-elisp-generality--container-elements current)))))))
   (lambda (item) (nth 0 item))))

(defun qg-elisp-generality--symbol (item)
  "Return the bare symbol for ITEM when it is a symbol."
  (and (symbolp item) (bare-symbol item)))

(defun qg-elisp-generality--target (form)
  "Return the literal function or variable name in FORM."
  (when (memq (car-safe form) '(quote function))
    (qg-elisp-generality--symbol (car-safe (cdr-safe form)))))

(defun qg-elisp-generality--self-evaluating-p (form)
  "Return non-nil when FORM denotes itself."
  (or (numberp form) (stringp form) (vectorp form)
      (memq form '(nil t)) (keywordp (qg-elisp-generality--symbol form))))

(defun qg-elisp-generality--literal (form)
  "Return a printable literal value for FORM, or nil for a computed value."
  (let ((print-symbols-bare t)
        (print-circle t)
        (print-escape-newlines t))
    (cond
     ((eq (car-safe form) 'quote) (prin1-to-string (car-safe (cdr-safe form))))
     ((qg-elisp-generality--self-evaluating-p form) (prin1-to-string form)))))

(defun qg-elisp-generality--row (head kind &rest fields)
  "Locate a KIND of use at HEAD and append its FIELDS."
  (let ((position (if (symbol-with-pos-p head) (symbol-with-pos-pos head) (point-min))))
    (apply #'vector (line-number-at-pos position) kind fields)))

(defun qg-elisp-generality--parameter (arg mode)
  "Describe the name and lambda-list MODE of ARG."
  (let ((name (if (consp arg) (car-safe arg) arg)))
    (cond
     ((and (eq mode '&key) (consp name))
      (let ((key (car-safe name))
            (key-name (car-safe (cdr-safe name))))
        (when (and (symbolp key) (symbolp key-name))
          (vector (symbol-name key-name) "&key" (symbol-name key)))))
     ((qg-elisp-generality--symbol name)
      (let ((symbol (qg-elisp-generality--symbol name)))
        (when (symbolp mode)
          (vector (symbol-name symbol) (symbol-name mode))))))))

(defun qg-elisp-generality--table (form)
  "Classify a single-entry alist or plist literal in FORM."
  (when (eq (car-safe form) 'quote)
    (let* ((datum (car-safe (cdr-safe form)))
           (elements (and (consp datum) (qg-elisp-walk-elements datum)))
           (tail (and (consp datum) (qg-elisp-walk-tail datum))))
      (cond
       ((and (null tail) (= (length elements) 1) (consp (car elements)))
        "alist")
       ((and (null tail) (= (length elements) 2)
             (symbolp (car elements)))
        "plist")))))

(defun qg-elisp-generality--binding (head name value)
  "Record binding NAME and the candidate lookup table in VALUE at HEAD."
  (when (qg-elisp-generality--symbol name)
    (list (qg-elisp-generality--row head "binding" (symbol-name name)
                                    (qg-elisp-generality--table value)))))

(defun qg-elisp-generality--write (head name value)
  "Record assignment of VALUE to NAME at HEAD."
  (when (qg-elisp-generality--symbol name)
    (cons (qg-elisp-generality--row head "write" (symbol-name name)
                                    (qg-elisp-generality--literal value))
          (qg-elisp-generality--binding head name value))))

(defun qg-elisp-generality--references (form)
  "Find literal function references nested in a computed FORM."
  (let ((pending (list form))
        (seen (make-hash-table :test 'eq))
        rows)
    (while pending
      (let ((current (pop pending)))
        (cond
         ((qg-elisp-generality--target current)
          (push (symbol-name (qg-elisp-generality--target current)) rows))
         ((consp current)
          (unless (gethash current seen)
            (puthash current t seen)
            (push (cdr current) pending)
            (push (car current) pending))))))
    (nreverse rows)))

(defun qg-elisp-generality--last-operand (operands)
  "Split OPERANDS into its last element and the list before it."
  (let ((elements (qg-elisp-walk-elements operands)))
    (if elements
        (cons (car (last elements)) (butlast elements))
      (cons nil nil))))

(defun qg-elisp-generality--apply-arguments (operands)
  "Return OPERANDS with their final literal list spliced, or `:dynamic'."
  (let* ((split (qg-elisp-generality--last-operand operands))
         (tail (car split))
         (fixed (cdr split)))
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
  (let* ((target (car-safe (cdr-safe form)))
         (name (qg-elisp-generality--target target))
         (operands (cdr-safe (cdr-safe form)))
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
           ((eq arguments :dynamic)
            (qg-elisp-generality--row head "unpacked" (symbol-name name)))
           (t (qg-elisp-generality--call head name arguments))))))

(defun qg-elisp-generality--call (head name operands)
  "Describe a call to NAME with OPERANDS at HEAD."
  (let ((elements (qg-elisp-walk-elements operands))
        (print-symbols-bare t))
    (qg-elisp-generality--row
     head "call" (symbol-name name)
     (vconcat (mapcar #'qg-elisp-generality--literal elements))
     (vconcat (mapcar (lambda (operand)
                        (let ((symbol (qg-elisp-generality--symbol operand)))
                          (and (keywordp symbol) (symbol-name symbol))))
                      elements)))))

(defun qg-elisp-generality--local-table (binding kind)
  "Record a local BINDING holding a one-entry table of KIND."
  (when (equal kind (qg-elisp-generality--table
                     (car-safe (cdr-safe binding))))
    (let ((name (car-safe (cdr-safe (cdr-safe binding)))))
      (when (qg-elisp-generality--symbol name)
        (list (qg-elisp-generality--row name "literal_lookup"
                                        (symbol-name name)))))))

(defconst qg-elisp-generality--lookups
  '((assq 2 "alist") (assoc 2 "alist") (assq-default 2 "alist")
    (alist-get 2 "alist") (rassq 2 "alist") (rassoc 2 "alist")
    (plist-get 1 "plist") (plist-member 1 "plist") (lax-plist-get 1 "plist"))
  "Lookup forms with their table operand and table kind.")

(defconst qg-elisp-generality--function-kind 'function
  "Symbol for the function definition event and function quote form.")

(defun qg-elisp-generality--nth (form index)
  "Return element INDEX of FORM, or nil for a short or improper shape."
  (let ((rest form) (position 0) value)
    (while (and (consp rest) (< position index))
      (setq rest (cdr rest) position (1+ position)))
    (setq value (car-safe rest))
    (if (consp rest) value value)))

(defun qg-elisp-generality--tail (form count)
  "Return FORM without its first COUNT elements."
  (let ((rest form) (left count))
    (while (and (consp rest) (> left 0))
      (setq rest (cdr rest) left (1- left)))
    rest))

(defun qg-elisp-generality-function (head form)
  "Record the signature of function FORM at HEAD."
  (let* ((name (car-safe (cdr-safe form)))
         (arguments (car-safe (cdr-safe (cdr-safe form)))))
    (list (qg-elisp-generality--row
           head (symbol-name qg-elisp-generality--function-kind)
           (if (symbolp name) (symbol-name name) "")
           (let ((mode 'required) rows)
             (dolist (arg (nreverse (qg-elisp-list-children arguments nil)))
               (let ((symbol (qg-elisp-generality--symbol arg)))
                 (if (and symbol (string-prefix-p "&" (symbol-name symbol)))
                     (setq mode symbol)
                   (let ((parameter (qg-elisp-generality--parameter arg mode)))
                     (when parameter (push parameter rows)))
                   (when (memq mode '(&rest &body))
                     (setq mode '&aux)))))
             (vconcat (nreverse rows)))))))

(defun qg-elisp-generality-custom (head form)
  "Record the customization variable in FORM at HEAD."
  (let ((name (car-safe (cdr-safe form)))
        (value (car-safe (cdr-safe (cdr-safe form)))))
    (list (qg-elisp-generality--row
           head "custom"
           (if (symbolp name) (symbol-name name) "")
           (qg-elisp-generality--literal value)))))

(defun qg-elisp-generality-variable (head form)
  "Record the variable initialized by FORM at HEAD."
  (when (qg-elisp-list-definition head form)
    (qg-elisp-generality--binding
     head (car-safe (cdr-safe form)) (car-safe (cdr-safe (cdr-safe form))))))

(defun qg-elisp-generality--assign (head form)
  "Record assignments in FORM at HEAD."
  (let ((pairs (cdr-safe form)) rows)
    (while (consp pairs)
      (let ((name (pop pairs))
            (value (and (consp pairs) (pop pairs))))
        (setq rows (nconc rows (qg-elisp-generality--write head name value)))))
    rows))

(defun qg-elisp-generality--set (head form)
  "Record a quoted variable assignment in FORM at HEAD."
  (qg-elisp-generality--write
   head (qg-elisp-generality--target (car-safe (cdr-safe form)))
   (car-safe (cdr-safe (cdr-safe form)))))

(defun qg-elisp-generality--settings (head form)
  "Record Custom settings in FORM at HEAD."
  (let ((rest (cdr-safe form)) rows)
    (while (consp rest)
      (let* ((setting (pop rest))
             (spec (and (eq (car-safe setting) 'quote)
                        (car-safe (cdr-safe setting)))))
        (when (consp spec)
          (setq rows (append rows
                             (qg-elisp-generality--write
                              head (car-safe spec) (car-safe (cdr-safe spec))))))))
    rows))

(defun qg-elisp-generality-class (head form)
  "Record the class and its declared bases in FORM at HEAD."
  (let ((name (car-safe (cdr-safe form)))
        (bases (car-safe (cdr-safe (cdr-safe form)))))
    (let ((name-text (if (symbolp name) (symbol-name name) "")))
      (list (qg-elisp-generality--row head "abstraction" "class" name-text)
            (qg-elisp-generality--row
             head "subclass" name-text
             (vconcat (mapcar (lambda (base)
                                (if (symbolp base) (symbol-name base) ""))
                              (qg-elisp-walk-elements bases))))))))

(defun qg-elisp-generality--method-row (head name tail)
  "Record a method for NAME with its qualifiers and specializers in TAIL at HEAD."
  (let ((print-symbols-bare t)
        (print-circle t)
        qualifiers)
    (while (keywordp (qg-elisp-generality--symbol (car-safe tail)))
      (push (pop tail) qualifiers))
    (qg-elisp-generality--row
     head "method" name
     (prin1-to-string
      (cons qualifiers
            (mapcar #'cdr-safe
                    (qg-elisp-walk-elements (car-safe tail))))))))

(defun qg-elisp-generality-generic (head form)
  "Record a generic function and inline methods in FORM at HEAD."
  (let* ((name (car-safe (cdr-safe form)))
         (name-text (if (symbolp name) (symbol-name name) ""))
         (rest (qg-elisp-generality--tail form 3))
         methods)
    (while (consp rest)
      (let ((option (pop rest)))
        (when (eq (car-safe option) :method)
          (push (qg-elisp-generality--method-row
                 head name-text (cdr-safe option))
                methods))))
    (append (qg-elisp-generality-function head form)
            (list (qg-elisp-generality--row head "abstraction" "generic" name-text))
            (nreverse methods))))

(defun qg-elisp-generality-method (head form)
  "Record the generic implementation in FORM at HEAD."
  (let ((name (car-safe (cdr-safe form))))
    (list (qg-elisp-generality--method-row
           head (if (symbolp name) (symbol-name name) "")
           (cdr-safe (cdr-safe form))))))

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
  (let* ((lookup (assq head qg-elisp-generality--lookups))
         (symbol (qg-elisp-generality--symbol head))
         (call (when symbol
                 (qg-elisp-generality--call head symbol (cdr-safe form)))))
    (cons call
          (when lookup
            (let* ((index (nth 1 lookup))
                   (kind (nth 2 lookup))
                   (operand (qg-elisp-generality--nth form index))
                   (name (qg-elisp-generality--symbol operand))
                   (binding (assq name qg-elisp-generality--locals)))
              (cond
               (binding (qg-elisp-generality--local-table binding kind))
               (name (list (qg-elisp-generality--row
                            head "lookup" (symbol-name name) kind)))
               ((equal kind (qg-elisp-generality--table operand))
                (list (qg-elisp-generality--row
                       head "literal_lookup" "<table literal>")))))))))

(defun qg-elisp-generality--events (form head)
  "Return definition and use events in FORM headed by HEAD."
  (unless (memq head '(quote function \`))
    (let ((reader (or (nth 1 (qg-elisp-list-definition head))
                      (alist-get head qg-elisp-generality--readers)))
          (position (if (symbol-with-pos-p head) (symbol-with-pos-pos head) (point-min))))
      (puthash position t qg-elisp-generality--call-heads)
      (when (memq reader '(qg-elisp-generality-function qg-elisp-generality-generic
                           qg-elisp-generality-method))
        (let ((name (car-safe (cdr-safe form))))
          (puthash form (and (symbolp name) (symbol-name name))
                   qg-elisp-generality--definitions)))
      (if reader
          (funcall reader head form)
        (qg-elisp-generality--use head form)))))

(defun qg-elisp-generality-method-body (form)
  "Return the body of method FORM after its qualifiers and arguments."
  (let ((body (cdr-safe (cdr-safe form))))
    (while (keywordp (qg-elisp-generality--symbol (car-safe body)))
      (pop body))
    (cdr-safe body)))

(defun qg-elisp-generality-cond-body (form)
  "Return evaluated expressions from the clauses of FORM."
  (let ((rest (cdr-safe form)) rows)
    (while (consp rest)
      (setq rows (append rows (qg-elisp-list-children (pop rest) nil))))
    rows))

(defun qg-elisp-generality--pattern-body (form)
  "Return the expression and clause bodies in pattern dispatch FORM."
  (let ((rest (cdr-safe (cdr-safe form))) rows)
    (while (consp rest)
      (let ((body (cdr-safe (pop rest))))
        (while (consp body)
          (push (pop body) rows))))
    (cons (car-safe (cdr-safe form)) (nreverse rows))))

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
  (list (qg-elisp-generality--nth form 2)))

(defun qg-elisp-generality--children (form head)
  "Return evaluated children of FORM headed by HEAD."
  (let ((reader (or (nth 2 (qg-elisp-list-definition head))
                    (alist-get head qg-elisp-generality--body-readers))))
    (cond
     (reader (qg-elisp-walk-elements (funcall reader form)))
     ((or (eq head '\`) (qg-elisp-list-body-reader head))
      (qg-elisp-list-children form head))
     ((symbolp head) (qg-elisp-list-children (cdr-safe form) nil))
     (t (qg-elisp-list-children form nil)))))

(defun qg-elisp-generality--let-binding (binding)
  "Describe BINDING with its initializer and positioned name."
  (let* ((positioned (if (consp binding) (car-safe binding) binding))
         (name (qg-elisp-generality--symbol positioned)))
    (when name (list name (car-safe (cdr-safe binding)) positioned))))

(defun qg-elisp-generality--let-plan (form sequential locals)
  "Return (TASKS LOCALS ROWS) for let FORM with SEQUENTIAL and LOCALS."
  (let* ((bindings (delq nil (mapcar #'qg-elisp-generality--let-binding
                                     (qg-elisp-walk-elements
                                      (car-safe (cdr-safe form))))))
         (active locals)
         tasks
         writes)
    (dolist (binding bindings)
      (let ((value (car-safe (cdr-safe binding)))
            (name (car-safe (cdr-safe (cdr-safe binding)))))
        (push (list value active) tasks)
        (when (qg-elisp-generality--symbol name)
          (push (qg-elisp-generality--row
                 name "write" (symbol-name name)
                 (qg-elisp-generality--literal value))
                writes))
        (when sequential
          (push binding active))))
    (unless sequential
      (setq active (append bindings active)))
    (dolist (item (reverse (qg-elisp-walk-elements (cdr-safe (cdr-safe form)))))
      (push (list item active) tasks))
    (list (nreverse tasks) active (nreverse writes))))

(defun qg-elisp-generality--forms (form)
  "Collect definition and use events from FORM without evaluating it."
  (let ((pending (list (list form qg-elisp-generality--locals)))
        rows)
    (while pending
      (let* ((task (pop pending))
             (current (car task))
             (locals (cadr task)))
        (when (consp current)
          (let ((head (car-safe current)))
            (if (memq head '(let let*))
                (let* ((sequential (eq (qg-elisp-list-binding-order head) 'sequential))
                       (plan (qg-elisp-generality--let-plan current sequential locals))
                       (tasks (nth 0 plan)))
                  (dolist (row (nth 2 plan))
                    (push row rows))
                  (dolist (child (reverse tasks))
                    (push child pending)))
              (let ((qg-elisp-generality--locals locals))
                (when (and (symbol-with-pos-p head) (proper-list-p current))
                  (dolist (row (qg-elisp-generality--events current head))
                    (push row rows))))
              (let ((qg-elisp-generality--locals locals)
                    (children (qg-elisp-generality--children current head)))
                (dolist (child (reverse children))
                  (push (list child locals) pending))))))))
    rows))

(defun qg-elisp-generality--value-sites (form references)
  "Record symbol values from FORM in the REFERENCES table."
  (qg-elisp-generality--map-symbols
   form qg-elisp-generality--definitions
   (lambda (symbol enclosing)
     (let ((name (symbol-name symbol)))
       (unless (or (gethash name references) (member name enclosing)
                   (and (symbol-with-pos-p symbol)
                        (gethash (symbol-with-pos-pos symbol)
                                 qg-elisp-generality--call-heads)))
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
      (let ((qg-elisp-generality--locals nil))
        (setq rows (nconc (qg-elisp-generality--forms form) rows)))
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
      (dolist (entry (with-temp-buffer
                        (insert-file-contents (expand-file-name "fixtures/generality-entries.eld"
                                                                 (file-name-directory (locate-library "qg-elisp-generality"))))
                        (read (current-buffer))))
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
              (insert-file-contents (expand-file-name "fixtures/generality-source.eld"
                                               (file-name-directory (locate-library "qg-elisp-generality")))))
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
