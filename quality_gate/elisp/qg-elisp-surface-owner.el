;;; qg-elisp-surface-owner.el --- Locate literal external surfaces  -*- lexical-binding: t; -*-
;;; Commentary:
;;; Code:

(require 'cl-lib)
(require 'qg-elisp-list)
(require 'seq)

(defvar qg-elisp-surface-owner--paths nil
  "Positioned literal filenames visible in local bindings.")

(defun qg-elisp-surface-owner--row (role source)
  "Return evidence for a string at SOURCE in ROLE."
  (when (stringp (car-safe source))
    (list (vector (line-number-at-pos (cdr source)) role (car source) nil))))

(defun qg-elisp-surface-owner--strings (sources)
  "Return the literal strings in SOURCES, or nil when any element is not one."
  (when (seq-every-p (lambda (source) (stringp (car-safe source))) sources)
    (mapcar #'car-safe sources)))

(defconst qg-elisp-surface-owner--computed (make-symbol "computed")
  "Stand-in for data the source does not spell out.")

(defvar qg-elisp-surface-owner--variables nil
  "Entries (NAME VARIABLES FORM) for the variables visible here.")

(defvar qg-elisp-surface-owner--assigned nil
  "Variables this file assigns or changes in place.")

(defvar qg-elisp-surface-owner--element nil
  "Form for the sequence elements a mapping call passes to its lambda.")

(defun qg-elisp-surface-owner--parts (datum)
  "Return DATUM and everything nested in it."
  (let ((found (list datum))
        (rest (if (vectorp datum) (append datum nil) datum)))
    (while (consp rest)
      (setq found (nconc (qg-elisp-surface-owner--parts (pop rest)) found))
      (when rest (push rest found)))
    found))

(defun qg-elisp-surface-owner--template (datum)
  "Return the form that builds the backquoted DATUM."
  (cond ((atom datum) (list 'quote datum))
        ((eq (car datum) '\,) (cadr datum))
        ((eq (car-safe (car datum)) '\,@)
         (list 'append (cadar datum) (qg-elisp-surface-owner--template (cdr datum))))
        (t (list 'cons (qg-elisp-surface-owner--template (car datum))
                 (qg-elisp-surface-owner--template (cdr datum))))))

(defun qg-elisp-surface-owner--apply (function arguments)
  "Return FUNCTION of ARGUMENTS, or the computed stand-in when they do not fit."
  (condition-case nil
      (apply function arguments)
    ((wrong-type-argument wrong-number-of-arguments args-out-of-range)
     qg-elisp-surface-owner--computed)))

(defun qg-elisp-surface-owner--select (function arguments)
  "Return each part FUNCTION may select from ARGUMENTS.
A computed argument stands for every key the others hold."
  (if (not (memq qg-elisp-surface-owner--computed arguments))
      (list (qg-elisp-surface-owner--apply function arguments))
    (let* ((known (remq qg-elisp-surface-owner--computed arguments))
           (parts (seq-mapcat #'qg-elisp-surface-owner--parts known))
           (keys (append (number-sequence 0 (length parts)) (seq-filter #'atom parts)))
           (found (mapcar (lambda (key)
                            (qg-elisp-surface-owner--apply
                             function (cl-substitute key qg-elisp-surface-owner--computed arguments)))
                          keys)))
      (or (seq-filter (lambda (value) (and value (memq value parts))) found)
          (list qg-elisp-surface-owner--computed)))))

(defun qg-elisp-surface-owner--entry (key alist)
  "Return the value under KEY in ALIST for any equality the source may name."
  (alist-get key alist nil nil #'equal))

(defun qg-elisp-surface-owner--combinations (forms)
  "Return each list of data that FORMS may produce together."
  (if (null forms)
      (list nil)
    (let ((tails (qg-elisp-surface-owner--combinations (cdr forms))))
      (seq-mapcat (lambda (value) (mapcar (lambda (tail) (cons value tail)) tails))
                  (qg-elisp-surface-owner--data (car forms))))))

(defun qg-elisp-surface-owner--selected (head arguments)
  "Return each part that a call of HEAD may read from its forms ARGUMENTS.
A third argument is a default, which is not read, or a test function."
  (let ((reader (car (memq head '(car cdr car-safe cdr-safe cadr nth nthcdr elt aref
                                      assq assoc alist-get plist-get))))
        (option (nth 2 arguments)))
    (if (and reader (or (null option) (eq (car-safe option) 'function)))
        (seq-mapcat (lambda (values)
                      (qg-elisp-surface-owner--select
                       (if (eq reader 'alist-get) #'qg-elisp-surface-owner--entry reader) values))
                    (qg-elisp-surface-owner--combinations (seq-take arguments 2)))
      (list qg-elisp-surface-owner--computed))))

(defun qg-elisp-surface-owner--list-data (head arguments)
  "Return the data the form of HEAD and ARGUMENTS may produce."
  (let ((constructor (car (memq head '(list cons vector append)))))
    (cond ((qg-elisp-list-quoted-p head) (list (car arguments)))
          ((eq head '\`)
           (qg-elisp-surface-owner--data (qg-elisp-surface-owner--template (car arguments))))
          (constructor
           (mapcar (lambda (values) (qg-elisp-surface-owner--apply constructor values))
                   (qg-elisp-surface-owner--combinations arguments)))
          (t (qg-elisp-surface-owner--selected head arguments)))))

(defun qg-elisp-surface-owner--variable-data (name)
  "Return the data the variable NAME may hold."
  (let ((entry (assq name qg-elisp-surface-owner--variables)))
    (if (or (null entry) (memq name qg-elisp-surface-owner--assigned))
        (list qg-elisp-surface-owner--computed)
      (let ((qg-elisp-surface-owner--variables (nth 1 entry)))
        (qg-elisp-surface-owner--data (nth 2 entry))))))

(defun qg-elisp-surface-owner--data (form)
  "Return the alternative data FORM may produce, without evaluating it."
  (cond ((consp form) (qg-elisp-surface-owner--list-data (car form) (cdr form)))
        ((and form (symbolp form) (not (keywordp (bare-symbol form))))
         (qg-elisp-surface-owner--variable-data form))
        (t (list form))))

(defun qg-elisp-surface-owner--launch (source program command reader vector)
  "Report each program that READER may return for the form COMMAND.
PROGRAM is the operand naming it, SOURCE the call and VECTOR the literal
arguments.  A program the source does not spell out is null."
  (let ((line (line-number-at-pos (cdr (if (stringp (car-safe program)) program source))))
        (names (mapcar (lambda (value)
                         (let ((name (funcall reader value))) (and (stringp name) name)))
                       (qg-elisp-surface-owner--data command))))
    (mapcar (lambda (name) (vector line "command" name (and name vector)))
            (delete-dups names))))

(defun qg-elisp-surface-owner--argv (command)
  "Return the first element and the literal strings of the positioned COMMAND list."
  (let ((parts (qg-elisp-list-positioned-parts command)))
    (qg-elisp-list-read (car command)
                        (lambda (literal)
                          (when (proper-list-p literal)
                            (let ((elements (qg-elisp-list-positioned-parts (cadr parts))))
                              (list (car elements) (qg-elisp-surface-owner--strings elements)))))
                        (lambda (_) (list (cadr parts) (qg-elisp-surface-owner--strings (cdr parts))))
                        #'ignore)))

(defun qg-elisp-surface-owner--option (arguments key)
  "Return the source that follows KEY in the positioned property list ARGUMENTS."
  (while (and arguments (not (eq (caar arguments) key)))
    (setq arguments (cddr arguments)))
  (cadr arguments))

(defun qg-elisp-surface-owner--launch-list (source command)
  "Report the first element of the positioned list COMMAND for the call at SOURCE."
  (let ((form (car command)))
    (unless (or (null form) (stringp form))
      (let ((argv (when (consp form) (qg-elisp-surface-owner--argv command))))
        (qg-elisp-surface-owner--launch source (car argv) form #'car-safe (cadr argv))))))

(defun qg-elisp-surface-owner--make-process (source arguments spread)
  "Report the program of the `make-process' call at SOURCE with ARGUMENTS.
SPREAD means that a computed list supplies further arguments."
  (let ((command (qg-elisp-surface-owner--option arguments :command)))
    (cond ((and spread (null command))
           (qg-elisp-surface-owner--launch
            source nil qg-elisp-surface-owner--computed #'identity nil))
          ((or spread (qg-elisp-surface-owner--option arguments :name))
           (qg-elisp-surface-owner--launch-list source command)))))

(defun qg-elisp-surface-owner--path (source)
  "Find a filename at SOURCE through path joins and local bindings."
  (let ((form (car-safe source)))
    (cond ((eq (car-safe form) 'expand-file-name)
           (qg-elisp-surface-owner--path (cadr (qg-elisp-list-positioned-parts source))))
          ((symbolp form) (alist-get form qg-elisp-surface-owner--paths))
          ((stringp form) source))))

(defun qg-elisp-surface-owner--key (form)
  "Recognize a literal schema or version key in FORM."
  (or (memq form '(schema version :schema :version))
      (member form '("schema" "version"))))

(defun qg-elisp-surface-owner--pairs (entries)
  "Report each literal format value in ENTRIES from a quoted alist."
  (seq-mapcat
   (lambda (entry)
     (let ((parts (qg-elisp-list-positioned-parts entry)))
       (when (and (= (length parts) 2)
                  (qg-elisp-surface-owner--key (caar parts)))
         (qg-elisp-surface-owner--row "data format" (cadr parts)))))
   entries))

(defun qg-elisp-surface-owner--evaluated-pairs (entries)
  "Report format values in ENTRIES written with literal list constructors."
  (seq-mapcat
   (lambda (entry)
     (let ((parts (qg-elisp-list-positioned-parts entry)))
       (when (memq (caar parts) '(cons list))
         (let* ((key (car-safe (cadr parts)))
                (literal (if (qg-elisp-list-quoted-p (car-safe key))
                             (cadr key)
                           (when (or (stringp key) (keywordp key)) key))))
           (when (qg-elisp-surface-owner--key literal)
             (qg-elisp-surface-owner--row "data format" (nth 2 parts)))))))
   entries))

(defun qg-elisp-surface-owner--bind (bindings)
  "Return the visible variables after BINDINGS, an alist from names to forms."
  (append (mapcar (lambda (binding)
                    (list (car binding) qg-elisp-surface-owner--variables (cdr binding)))
                  bindings)
          qg-elisp-surface-owner--variables))

(defun qg-elisp-surface-owner--bindings (arguments sequential)
  "Find rows in binding ARGUMENTS with SEQUENTIAL initializer evaluation."
  (let ((qg-elisp-surface-owner--paths qg-elisp-surface-owner--paths)
        (qg-elisp-surface-owner--variables qg-elisp-surface-owner--variables)
        new-paths new-variables rows)
    (dolist (binding (qg-elisp-list-positioned-parts (car arguments)))
      (let* ((parts (qg-elisp-list-positioned-parts binding))
             (name (if parts (caar parts) (car binding)))
             (initializer (cadr parts)))
        (setq rows (nconc rows (qg-elisp-surface-owner--walk initializer)))
        (when (symbolp name)
          (push (cons name (qg-elisp-surface-owner--path initializer)) new-paths)
          (push (cons name (car initializer)) new-variables)))
      (when sequential
        (setq qg-elisp-surface-owner--paths (nconc new-paths qg-elisp-surface-owner--paths)
              qg-elisp-surface-owner--variables (qg-elisp-surface-owner--bind new-variables)
              new-paths nil
              new-variables nil)))
    (setq qg-elisp-surface-owner--paths (nconc new-paths qg-elisp-surface-owner--paths)
          qg-elisp-surface-owner--variables (qg-elisp-surface-owner--bind new-variables))
    (nconc rows (seq-mapcat #'qg-elisp-surface-owner--walk (cdr arguments)))))

(defconst qg-elisp-surface-owner--path-operands
  '((find-file-noselect . 0) (insert-file-contents . 0) (write-region . 2))
  "Filename argument positions in file operations, starting at zero.")

(defconst qg-elisp-surface-owner--launches
  '((call-process 0 4) (process-file 0 4) (start-process 2 3))
  "Positions of the program and of its arguments in process launches.")

(defun qg-elisp-surface-owner--positional (source positions arguments spread)
  "Report the program of the call at SOURCE with ARGUMENTS.
POSITIONS are those of the program and of its first argument.  SPREAD
means that the last argument is a list of further arguments."
  (let ((program (nth (car positions) (if spread (butlast arguments) arguments))))
    (qg-elisp-surface-owner--launch
     source program (if program (car program) qg-elisp-surface-owner--computed) #'identity
     (qg-elisp-surface-owner--strings (cons program (nthcdr (cadr positions) arguments))))))

(defun qg-elisp-surface-owner--indirect (source arguments spread)
  "Report the surfaces of the function that the call at SOURCE is given.
It is quoted first in ARGUMENTS.  SPREAD means that the last argument is
a list of further arguments."
  (let ((function (caar arguments)))
    (when (memq (car-safe function) '(quote function))
      (qg-elisp-surface-owner--call source (cadr function) (cdr arguments) spread))))

(defun qg-elisp-surface-owner--call (source head arguments &optional spread)
  "Report the surfaces in the HEAD call at SOURCE with ARGUMENTS.
SPREAD means that the last argument is a list of further arguments."
  (let ((positions (alist-get head qg-elisp-surface-owner--launches))
        (path (alist-get head qg-elisp-surface-owner--path-operands)))
    (cond (path
           (qg-elisp-surface-owner--row
            "state path" (qg-elisp-surface-owner--path (nth path arguments))))
          (positions (qg-elisp-surface-owner--positional source positions arguments spread))
          ((eq head 'make-process)
           (qg-elisp-surface-owner--make-process source arguments spread))
          ((memq head '(funcall apply))
           (qg-elisp-surface-owner--indirect source arguments (eq head 'apply)))
          ((eq head 'list) (qg-elisp-surface-owner--evaluated-pairs arguments)))))

(defun qg-elisp-surface-owner--parameters (parameters)
  "Bind each name in PARAMETERS, the first to the element of a mapping call."
  (let ((names (seq-filter #'symbolp (remq nil (flatten-tree parameters)))))
    (cons (cons (car names) (or qg-elisp-surface-owner--element qg-elisp-surface-owner--computed))
          (mapcar (lambda (name) (cons name qg-elisp-surface-owner--computed)) (cdr names)))))

(defun qg-elisp-surface-owner--any-element (sequence)
  "Return a form for any element of what the form SEQUENCE produces."
  (list 'elt sequence qg-elisp-surface-owner--computed))

(defun qg-elisp-surface-owner--scope (head arguments)
  "Return the variables that the HEAD form binds in its positioned ARGUMENTS."
  (cond ((eq (car (alist-get head qg-elisp-list-definition-forms)) 'function)
         (qg-elisp-surface-owner--parameters
          (car (seq-find (lambda (part) (not (keywordp (car part)))) (cdr arguments)))))
        ((eq (nth 3 (assq head qg-elisp-list-body-readers)) 'parameters)
         (qg-elisp-surface-owner--parameters (caar arguments)))
        ((memq head '(dolist seq-doseq))
         (list (cons (car-safe (caar arguments))
                     (qg-elisp-surface-owner--any-element (car-safe (cdr-safe (caar arguments)))))))))

(defun qg-elisp-surface-owner--operands (head parts)
  "Find rows in the evaluated PARTS of the form headed by HEAD."
  (let ((qg-elisp-surface-owner--variables
         (qg-elisp-surface-owner--bind (qg-elisp-surface-owner--scope head (cdr parts))))
        (qg-elisp-surface-owner--element
         (when (memq head '(mapc mapcar mapcan seq-do seq-map))
           (qg-elisp-surface-owner--any-element (car (nth 2 parts))))))
    (seq-mapcat #'qg-elisp-surface-owner--walk (if (consp head) parts (cdr parts)))))

(defun qg-elisp-surface-owner--walk (source)
  "Find surface rows at SOURCE and in its executable forms."
  (let* ((parts (qg-elisp-list-positioned-parts source))
         (head (car-safe (car-safe source)))
         (binding-order (qg-elisp-list-binding-order head))
         (arguments (cdr parts)))
    (cond
      (binding-order
       (qg-elisp-surface-owner--bindings arguments (eq binding-order 'sequential)))
      ((or (qg-elisp-list-quoted-p head) (eq head '\`))
       (qg-elisp-surface-owner--pairs (qg-elisp-list-positioned-parts (car arguments))))
      (t (nconc (qg-elisp-surface-owner--call source head arguments)
                (qg-elisp-surface-owner--operands head parts))))))

(defun qg-elisp-surface-owner--places (form)
  "Return the symbols in each place FORM may assign or change."
  (let ((head (car form)))
    (seq-filter
     #'symbolp
     (flatten-tree
      (cond ((not (proper-list-p form)) nil)
            ((memq head '(setq setq-local setq-default setopt setf))
             (mapcar #'car (seq-partition (cdr form) 2)))
            ((memq head '(push cl-pushnew)) (list (nth 2 form)))
            ((memq head '(set add-to-list setcar setcdr nconc pop)) (list (nth 1 form))))))))

(defun qg-elisp-surface-owner--definition (form)
  "Return the name and initializer of the variable definition FORM, if any."
  (when (and (eq (car (alist-get (car form) qg-elisp-list-definition-forms)) 'variable)
             (proper-list-p form) (cddr form))
    (list (cons (nth 1 form) (nth 2 form)))))

(defun qg-elisp-surface-owner--lists (form)
  "Return FORM and every list nested in it, in source order."
  (when (consp form)
    (let ((found (list form)))
      (while (consp form)
        (setq found (nconc (nreverse (qg-elisp-surface-owner--lists (pop form))) found)))
      (nreverse found))))

(defun qg-elisp-surface-owner--rows (forms)
  "Return positioned surface rows for the reader's top-level FORMS."
  (delay-mode-hooks (emacs-lisp-mode))
  (goto-char (point-min))
  (let* ((lists (qg-elisp-surface-owner--lists forms))
         (definitions (seq-mapcat #'qg-elisp-surface-owner--definition lists))
         (names (mapcar #'car definitions))
         (repeated (seq-filter (lambda (name) (memq name (cdr (memq name names)))) names))
         (qg-elisp-surface-owner--assigned
          (append repeated (seq-mapcat #'qg-elisp-surface-owner--places lists)))
         qg-elisp-surface-owner--paths qg-elisp-surface-owner--variables)
    (dolist (definition definitions)
      (setq qg-elisp-surface-owner--variables (qg-elisp-surface-owner--bind (list definition))))
    (vconcat (seq-mapcat (lambda (form)
                          (qg-elisp-surface-owner--walk (qg-elisp-list-positioned-form form)))
                        forms))))

(defun qg-elisp-surface-owner--main ()
  "Report surfaces for the files in the batch reader manifest."
  (qg-elisp-list-report #'qg-elisp-surface-owner--rows))

(provide 'qg-elisp-surface-owner)
;;; qg-elisp-surface-owner.el ends here
