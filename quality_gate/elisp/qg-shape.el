;;; qg-shape.el --- Read function shapes and tokens from Lisp definitions  -*- lexical-binding: t; -*-
;;; Commentary:
;;; Code:

(require 'cl-lib)
(require 'json)
(require 'seq)
(require 'qg-elisp-complexity)
(require 'qg-elisp-list)
(require 'qg-elisp-mask)
(require 'qg-elisp-walk)

(defvar qg-shape--functions nil
  "Function shape rows collected from the current source file.")
(defvar qg-shape--calls nil
  "Call site rows collected from the current source file.")
(defvar qg-shape--values nil
  "Value definition rows collected from the current source file.")
(defvar qg-shape--references nil
  "Variable and symbol reference rows collected from the source file.")

(defconst qg-shape--definition-heads
  `(defun cl-defun defmacro)
  "Function definition forms whose shapes are recorded.")

(defconst qg-shape--value-heads
  `(defvar defconst defcustom)
  "Variable definition forms whose bindings are recorded.")

(defconst qg-shape--type-heads
  `(cl-defstruct defclass)
  "Type definition forms whose fields and parents are recorded.")

(defconst qg-shape--set-heads
  `(setq setq-default setopt)
  "Forms whose paired operand values are walked directly.")

(defconst qg-shape--case-heads
  `(pcase pcase-exhaustive cl-case cl-ecase cl-typecase)
  "Pattern matching forms whose clauses hold patterns and bodies.")

(defun qg-shape--item (form enclosing)
  "Return a walk item for FORM inside ENCLOSING."
  (list form enclosing))

(defun qg-shape--items (forms enclosing)
  "Return walk items for each form in FORMS inside ENCLOSING."
  (mapcar (lambda (form) (qg-shape--item form enclosing))
          (qg-elisp-walk-elements forms)))

(defun qg-shape--constant-p (form)
  "Return whether FORM is a self-evaluating literal value."
  (or (numberp form) (stringp form) (vectorp form) (keywordp form)
      (memq form '(t nil)) (eq (car-safe form) 'quote)))

(defun qg-shape--tokens (form)
  "Return the normalized token sequence for FORM."
  (let ((pending (list (cons 'form form)))
        (seen (make-hash-table :test 'eq))
        tokens)
    (while pending
      (let ((task (pop pending)))
        (if (eq (car task) 'token)
            (push (cdr task) tokens)
          (let ((current (cdr task)))
            (cond
             ((consp current)
              (unless (gethash current seen)
                (puthash current t seen)
                (let ((tail (qg-elisp-walk-tail current))
                      (elements (qg-elisp-walk-elements current)))
                  (push (cons 'token ")") pending)
                  (when tail
                    (push (cons 'form tail) pending)
                    (push (cons 'token ".") pending))
                  (dolist (element (reverse elements))
                    (push (cons 'form element) pending))
                  (push (cons 'token "(") pending))))
             ((stringp current) (push (cons 'token "S") pending))
             ((numberp current) (push (cons 'token "N") pending))
             ((vectorp current)
              (unless (gethash current seen)
                (puthash current t seen)
                (push (cons 'token "]") pending)
                (dolist (element (reverse (append current nil)))
                  (push (cons 'form element) pending))
                (push (cons 'token "[") pending)))
             ((qg-shape--special-symbol-p current)
              (push (cons 'token (symbol-name current)) pending))
             (t (push (cons 'token "ID") pending)))))))
    (nreverse tokens)))

(defun qg-shape--list-tokens (form)
  "Return the normalized token vector for cons list FORM."
  (qg-shape--tokens form))

(defun qg-shape--special-symbol-p (form)
  "Return whether FORM names a special form or a complexity decision head."
  (and (symbolp form) (or (special-form-p form) (qg-elisp-complexity-rule form))))

(defun qg-shape--parameters (args)
  "Return the symbol parameters from argument list ARGS."
  (when (proper-list-p args)
    (let ((names (mapcar (lambda (arg) (or (car-safe arg) arg))
                         (seq-remove
                          (lambda (arg)
                            (and (symbolp arg) (string-prefix-p "&" (symbol-name arg))))
                          args))))
      (when (cl-every #'symbolp names) names))))

(defun qg-shape--forward-names (values)
  "Return sorted symbol names from VALUES, or nil when any value is not a symbol."
  (when (cl-every #'symbolp values)
    (sort (mapcar #'symbol-name values) #'string<)))

(defun qg-shape--forward-head-p (head parameters)
  "Return whether HEAD can be a forwarding callee using PARAMETERS."
  (and (symbolp head) (not (special-form-p head)) (not (memq head parameters))))

(defun qg-shape--forwarding (call parameters)
  "Describe forwarding call CALL with PARAMETERS, or nil."
  (when (and parameters (consp call) (proper-list-p call))
    (let* ((head (car call))
           (args (cdr call))
           (named (seq-remove #'qg-shape--constant-p args)))
      (when (and (qg-shape--forward-head-p head parameters)
                 (equal (qg-shape--forward-names named)
                        (qg-shape--forward-names parameters)))
        (vector (symbol-name head) (vconcat (mapcar #'symbol-name named))
                (- (length args) (length named)))))))

(defun qg-shape-definition (form head enclosing)
  "Record the function definition FORM headed by HEAD near ENCLOSING."
  (let* ((span (qg-elisp-mask-form-span form))
         (report (qg-elisp-complexity-definition
                  nil form (or (cdr span) (point))))
         (name (alist-get 'name report))
         (body (qg-elisp-walk-elements
                (qg-elisp-walk-elements (cdr-safe (cdr-safe (cdr-safe form))))))
         (print-symbols-bare t)
         (print-circle t)
         (statements (if (and body (stringp (car body))) (cdr body) body))
         (tokens nil))
    (dolist (statement statements)
      (setq tokens (nconc tokens (qg-shape--tokens statement))))
    (push (vector name (alist-get 'line report) (alist-get 'end_line report)
                  (alist-get 'cc report) (prin1-to-string form) (vconcat tokens)
                  (when (= (length statements) 1)
                    (qg-shape--forwarding
                     (car statements)
                     (qg-shape--parameters
                      (car-safe (cdr-safe (cdr-safe form)))))))
          qg-shape--functions)
    (qg-shape--items body (cons name enclosing))))

(defun qg-shape--indirect-target (head form)
  "Return the quoted callable symbol targeted by FORM headed by HEAD, or nil."
  (when (memq head '(funcall apply))
    (let ((operand (car-safe (cdr-safe form))))
      (when (and (memq (car-safe operand) '(quote function))
                 (symbolp (car-safe (cdr-safe operand))))
        (car-safe (cdr-safe operand))))))

(defun qg-shape--call-target (head form)
  "Return the callable symbol targeted by FORM headed by HEAD."
  (or (qg-shape--indirect-target head form) head))

(defun qg-shape--call-record (head target enclosing)
  "Record the call to TARGET from HEAD within ENCLOSING."
  (unless (eq target head)
    (qg-shape--record-reference head enclosing "function" t))
  (let ((position (if (symbol-with-pos-p head) (symbol-with-pos-pos head) (point-min))))
    (push (vector (if (symbolp target) (symbol-name target) "")
                  (line-number-at-pos position)
                  (vconcat enclosing) t)
          qg-shape--calls)))

(defun qg-shape--call (form head enclosing)
  "Record the call form FORM headed by HEAD within ENCLOSING."
  (when (symbol-with-pos-p head)
    (qg-shape--call-record head (qg-shape--call-target head form) enclosing)))

(defun qg-shape--children (form head)
  "Return the evaluated child forms of FORM headed by HEAD."
  (pcase head
    ('cond
     (let ((rest (cdr-safe form)) rows)
       (while (consp rest)
         (setq rows (append rows (qg-elisp-walk-elements (pop rest)))))
       rows))
    (_ (if (qg-elisp-list-body-reader head)
           (qg-elisp-list-children form head)
         (if (consp head)
             (qg-elisp-walk-elements form)
           (qg-elisp-walk-elements (cdr-safe form)))))))

(defun qg-shape--record-reference (symbol enclosing namespace &optional direct)
  "Record symbol SYMBOL as a NAMESPACE reference in ENCLOSING."
  (when (symbol-with-pos-p symbol)
    (push (vector (symbol-name symbol)
                  (line-number-at-pos (symbol-with-pos-pos symbol))
                  (vconcat enclosing) namespace (if direct t :json-false))
          qg-shape--references)))

(defun qg-shape--quoted (form enclosing &optional direct)
  "Record references inside quoted data FORM in ENCLOSING.
Include DIRECT references when set."
  (let ((pending (list form))
        (seen (make-hash-table :test 'eq)))
    (while pending
      (let ((current (pop pending)))
        (cond
         ((symbol-with-pos-p current)
          (qg-shape--record-reference current enclosing "both" direct))
         ((consp current)
          (unless (gethash current seen)
            (puthash current t seen)
            (push (cdr current) pending)
            (push (car current) pending)))
         ((vectorp current)
          (unless (gethash current seen)
            (puthash current t seen)
            (dolist (item (reverse (append current nil)))
              (push item pending)))))))))

(defun qg-shape--unquote-form-p (form)
  "Return whether FORM is a comma or comma-at unquote expression."
  (and (consp form) (symbolp (car-safe form))
       (member (symbol-name (car-safe form)) '("," ",@"))))

(defun qg-shape--template-tasks (form enclosing depth)
  "Record references in template FORM at DEPTH and return walk items."
  (let ((pending (list (list form depth)))
        (seen (make-hash-table :test 'eq))
        items)
    (while pending
      (pcase-let ((`(,current ,at) (pop pending)))
        (cond
         ((symbol-with-pos-p current)
          (qg-shape--record-reference current enclosing "both"))
         ((consp current)
          (cond
           ((eq (car-safe current) '\`)
            (push (list (car-safe (cdr-safe current)) (1+ at)) pending))
           ((qg-shape--unquote-form-p current)
            (if (= at 1)
                (push (qg-shape--item (car-safe (cdr-safe current)) enclosing)
                      items)
              (push (list (car-safe (cdr-safe current)) (1- at)) pending)))
           (t
            (unless (gethash current seen)
              (puthash current t seen)
              (push (list (cdr current) at) pending)
              (push (list (car current) at) pending)))))
         ((vectorp current)
          (unless (gethash current seen)
            (puthash current t seen)
            (dolist (item (reverse (append current nil)))
              (push (list item at) pending)))))))
    (nreverse items)))

(defun qg-shape--template (form enclosing depth)
  "Record references in template FORM at DEPTH in ENCLOSING."
  (qg-shape--template-tasks form enclosing depth)
  nil)

(defun qg-shape--function-tasks (form enclosing &optional direct)
  "Record the function operand of FORM in ENCLOSING and return walk items."
  (let ((operand (car-safe (cdr-safe form))))
    (if (symbol-with-pos-p operand)
        (progn
          (qg-shape--record-reference operand enclosing "function" direct)
          nil)
      (when operand (list (qg-shape--item operand enclosing))))))

(defun qg-shape--function-operand (form enclosing &optional direct)
  "Record the function operand of FORM in ENCLOSING.
Include DIRECT references when set."
  (qg-shape--function-tasks form enclosing direct)
  nil)

(defun qg-shape--record-value (name)
  "Record a value binding named NAME for the current source."
  (when (symbol-with-pos-p name)
    (push (vector (symbol-name name) (line-number-at-pos (symbol-with-pos-pos name)))
          qg-shape--values)))

(defun qg-shape--value-definition (form _head enclosing)
  "Record a variable definition FORM headed by HEAD within ENCLOSING."
  (when (consp (cdr-safe (cdr-safe form)))
    (let ((name (car-safe (cdr-safe form)))
          (value (car-safe (cdr-safe (cdr-safe form)))))
      (qg-shape--record-value name)
      (when value (list (qg-shape--item value enclosing))))))

(defun qg-shape--include-parent (declaration)
  "Return the :include parent form in DECLARATION, or nil."
  (let ((rest (and (consp declaration) (cdr-safe declaration)))
        parent)
    (while (consp rest)
      (let ((entry (pop rest)))
        (when (and (consp entry) (eq (car-safe entry) :include))
          (setq parent (car-safe (cdr-safe entry))))))
    parent))

(defun qg-shape--type-definition (form head enclosing)
  "Record a class or struct definition FORM headed by HEAD within ENCLOSING."
  (let* ((declaration (car-safe (cdr-safe form)))
         (name (if (consp declaration) (car-safe declaration) declaration)))
    (qg-shape--record-value name)
    (if (qg-elisp-list-definition head)
        (qg-shape--items (car-safe (cdr-safe (cdr-safe form))) enclosing)
      (let ((parent (qg-shape--include-parent declaration)))
        (when parent (list (qg-shape--item parent enclosing)))))))

(defun qg-shape--indirect-call-p (head form)
  "Return whether HEAD with FORM invokes a quoted callable symbol."
  (and (memq head '(funcall apply))
       (let ((operand (car-safe (cdr-safe form))))
         (and (memq (car-safe operand) '(quote function))
              (symbol-with-pos-p (car-safe (cdr-safe operand)))))))

(defun qg-shape--invocation-children (form head enclosing)
  "Return walk items for evaluated arguments of FORM headed by HEAD in ENCLOSING."
  (if (qg-shape--indirect-call-p head form)
      (let ((operand (car-safe (cdr-safe form))))
        (append
         (if (eq (car-safe operand) 'quote)
             (progn
               (qg-shape--quoted (car-safe (cdr-safe operand)) enclosing t)
               nil)
           (qg-shape--function-tasks operand enclosing t))
         (qg-shape--items (cdr-safe (cdr-safe form)) enclosing)))
    (qg-shape--items (qg-shape--children form head) enclosing)))

(defun qg-shape--pattern-cons (form enclosing items)
  "Record references inside pcase pattern cons FORM and append ITEMS."
  (let ((head (car-safe form)))
    (cond
     ((eq head 'quote)
      (qg-shape--quoted (car-safe (cdr-safe form)) enclosing))
     ((eq head 'pred)
      (let ((operand (car-safe (cdr-safe form))))
        (if (symbol-with-pos-p operand)
            (qg-shape--record-reference operand enclosing "function")
          (when operand
            (setq items (append items (list (qg-shape--item operand enclosing))))))))
     ((eq head 'guard)
      (let ((guard (car-safe (cdr-safe form))))
        (when guard
          (setq items (append items (list (qg-shape--item guard enclosing)))))))
     ((qg-shape--unquote-form-p form)
      (qg-shape--pattern-into (car-safe (cdr-safe form)) enclosing items))
     ((eq (car-safe form) (intern "`"))
      (qg-shape--pattern-into (car-safe (cdr-safe form)) enclosing items))
     (t
      (setq items (qg-shape--pattern-into (car form) enclosing items))
      (setq items (qg-shape--pattern-into (cdr-safe form) enclosing items))))
    items))

(defun qg-shape--pattern-into (form enclosing items)
  "Record references in pcase pattern FORM and append walk ITEMS."
  (let ((pending (list form))
        (seen (make-hash-table :test 'eq)))
    (while pending
      (let ((current (pop pending)))
        (cond
         ((consp current)
          (unless (gethash current seen)
            (puthash current t seen)
            (let ((head (car-safe current)))
              (cond
               ((eq head 'quote)
                (qg-shape--quoted (car-safe (cdr-safe current)) enclosing))
               ((eq head 'pred)
                (let ((operand (car-safe (cdr-safe current))))
                  (if (symbol-with-pos-p operand)
                      (qg-shape--record-reference operand enclosing "function")
                    (when operand
                      (setq items (append items
                                          (list (qg-shape--item operand enclosing))))))))
               ((eq head 'guard)
                (let ((guard (car-safe (cdr-safe current))))
                  (when guard
                    (setq items (append items
                                        (list (qg-shape--item guard enclosing)))))))
               ((qg-shape--unquote-form-p current)
                (push (car-safe (cdr-safe current)) pending))
               ((eq head (intern "`"))
                (push (car-safe (cdr-safe current)) pending))
               (t
                (push (cdr-safe current) pending)
                (push (car-safe current) pending))))))
         ((vectorp current)
          (unless (gethash current seen)
            (puthash current t seen)
            (dolist (item (reverse (append current nil)))
              (push item pending)))))))
    items))

(defun qg-shape--pattern (form enclosing)
  "Record references inside pcase pattern FORM within ENCLOSING."
  (qg-shape--pattern-into form enclosing nil)
  nil)

(defun qg-shape--walk-definition (form head enclosing)
  "Record definition FORM headed by HEAD within ENCLOSING."
  (let* ((name (car-safe (cdr-safe form)))
         (label (if (symbolp name) (symbol-name name) "")))
    (qg-shape-definition form head enclosing)
    (qg-shape--items (qg-elisp-walk-elements (qg-elisp-walk-elements
                                              (cdr-safe (cdr-safe (cdr-safe form)))))
                     (cons label enclosing))))

(defun qg-shape--walk-test (form _head enclosing)
  "Walk ERT test definition FORM headed by HEAD within ENCLOSING."
  (qg-shape--items (cdr-safe (cdr-safe (cdr-safe form))) enclosing))

(defun qg-shape--walk-quote (form _head enclosing)
  "Record quoted data FORM headed by HEAD within ENCLOSING."
  (qg-shape--quoted (car-safe (cdr-safe form)) enclosing)
  nil)

(defun qg-shape--walk-template (form _head enclosing)
  "Record template FORM headed by HEAD within ENCLOSING."
  (qg-shape--template-tasks (car-safe (cdr-safe form)) enclosing 1))

(defun qg-shape--walk-function (form _head enclosing)
  "Record the function form FORM headed by HEAD within ENCLOSING."
  (qg-shape--function-tasks form enclosing))

(defun qg-shape--walk-lambda (form head enclosing)
  "Record lambda FORM headed by HEAD within ENCLOSING."
  (qg-shape--call form head enclosing)
  (qg-shape--items (cdr-safe (cdr-safe form)) enclosing))

(defun qg-shape--walk-set (form head enclosing)
  "Record assignment FORM headed by HEAD within ENCLOSING."
  (qg-shape--call form head enclosing)
  (let ((pairs (cdr-safe (cdr-safe form))) items)
    (while (consp pairs)
      (setq items (append items (list (qg-shape--item (pop pairs) enclosing))))
      (setq pairs (cdr-safe (cdr-safe pairs))))
    items))

(defun qg-shape--walk-case-clause (head clause enclosing)
  "Walk clause CLAUSE of case form HEAD within ENCLOSING."
  (pcase head
    ('cl-typecase
     (append (list (qg-shape--item (car-safe clause) enclosing))
             (qg-shape--items (cdr-safe clause) enclosing)))
    ((or 'cl-case 'cl-ecase)
     (qg-shape--quoted (car-safe clause) enclosing)
     (qg-shape--items (cdr-safe clause) enclosing))
    (_
     (append (qg-shape--pattern-into (car-safe clause) enclosing nil)
             (qg-shape--items (cdr-safe clause) enclosing)))))

(defun qg-shape--walk-case (form head enclosing)
  "Record case form FORM headed by HEAD within ENCLOSING."
  (qg-shape--call form head enclosing)
  (let ((items (list (qg-shape--item (car-safe (cdr-safe form)) enclosing)))
        (rest (cdr-safe (cdr-safe form))))
    (while (consp rest)
      (setq items (append items
                          (qg-shape--walk-case-clause head (pop rest) enclosing))))
    items))

(defun qg-shape--walk-invocation (form head enclosing)
  "Record invocation FORM headed by HEAD within ENCLOSING."
  (qg-shape--call form head enclosing)
  (qg-shape--invocation-children form head enclosing))

(defconst qg-shape--handlers
  (list
   (cons 'qg-shape--walk-definition qg-shape--definition-heads)
   (cons 'qg-shape--walk-test '(ert-deftest))
   (cons 'qg-shape--walk-quote '(quote))
   (cons 'qg-shape--walk-template (list (intern "`")))
   (cons 'qg-shape--walk-function '(function))
   (cons 'qg-shape--walk-lambda '(lambda))
   (cons 'qg-shape--walk-set qg-shape--set-heads)
   (cons 'qg-shape--walk-case qg-shape--case-heads))
  "Mapping from handled form heads to the handler recording their shapes.")

(defun qg-shape--handler (head)
  "Return the shape handler for form HEAD, or nil."
  (car (cl-find-if (lambda (entry) (memq head (cdr entry))) qg-shape--handlers)))

(defun qg-shape--walk-list (form head enclosing)
  "Walk list FORM headed by HEAD within ENCLOSING."
  (let ((handler (qg-shape--handler head)))
    (if handler
        (funcall handler form head enclosing)
      (qg-shape--walk-invocation form head enclosing))))

(defun qg-shape--expand-item (item)
  "Expand one shape walk ITEM into child walk items."
  (let* ((form (nth 0 item))
         (enclosing (nth 1 item)))
    (cond
     ((symbol-with-pos-p form)
      (qg-shape--record-reference form enclosing "value")
      nil)
     ((and (consp form) (proper-list-p form))
      (qg-shape--walk-list form (car form) enclosing))
     ((vectorp form)
      (qg-shape--quoted form enclosing)
      nil))))

(defun qg-shape--walk-items (items)
  "Walk shape ITEMS without using the Lisp stack."
  (qg-elisp-walk items #'qg-shape--expand-item (lambda (item) (nth 0 item))))

(defun qg-shape--walk (form enclosing)
  "Walk executable Lisp FORM and record its shapes within ENCLOSING."
  (qg-shape--walk-items (list (qg-shape--item form enclosing))))

(defun qg-shape--strings ()
  "Return string literal rows with position from the current buffer."
  (let ((literals (qg-elisp-mask-string-literals))
        sites)
    (dolist (literal literals)
      (push (vector (car literal) (line-number-at-pos (cdr literal))) sites))
    (vconcat (nreverse sites))))

(defun qg-shape--file (entry)
  "Read one shape manifest ENTRY and return its report row."
  (condition-case failure
      (let* ((path (car entry))
             (source (cadr entry))
             (input (qg-elisp-list-read-file source)))
        (if (stringp (car input))
            (qg-elisp-list-at-source
             (car input)
             (lambda ()
               (delay-mode-hooks (emacs-lisp-mode))
               (let ((qg-shape--functions nil)
                     (qg-shape--calls nil)
                     (qg-shape--values nil)
                     (qg-shape--references nil))
                 (qg-shape--walk-items
                  (mapcar (lambda (form) (qg-shape--item form nil))
                          (cadr input)))
                 (vector path (vconcat (nreverse qg-shape--functions))
                         (vconcat (nreverse qg-shape--calls))
                         (vconcat (nreverse qg-shape--values)) nil
                         (vconcat (nreverse qg-shape--references))
                         (qg-shape--strings)))))
          (vector path nil nil nil (qg-elisp-list-error path input) [] [])))
    (error (vector (car entry) nil nil nil (error-message-string failure) [] []))))

(defun qg-shape-main ()
  "Write one function shape report for the source files in the batch manifest."
  (let* ((manifest (qg-elisp-list-manifest))
         (rules (mapcar (lambda (rule) (cons (intern (car rule)) (mapcar #'intern (cadr rule))))
                        (gethash "rules" manifest))))
    (qg-elisp-complexity-set-rules rules)
    (princ (json-encode (vconcat (mapcar #'qg-shape--file (gethash "sources" manifest)))))))

(provide 'qg-shape)
;;; qg-shape.el ends here
