;;; qg-elisp-surface-owner.el --- Locate literal external surfaces  -*- lexical-binding: t; -*-
;;; Commentary:
;;; Code:

(require 'cl-lib)
(require 'qg-elisp-list)
(require 'qg-elisp-walk)
(require 'seq)

(defvar qg-elisp-surface-owner--paths nil
  "Positioned literal filenames visible in local bindings.")

(defvar qg-elisp-surface-owner--variables nil
  "Entries (NAME VARIABLES FORM) for the variables visible here.")

(defvar qg-elisp-surface-owner--assigned nil
  "Variables this file assigns or changes in place.")

(defvar qg-elisp-surface-owner--element nil
  "Form for the sequence elements a mapping call passes to its lambda.")

(defvar qg-elisp-surface-owner--output nil
  "Rows collected while walking source forms.")

(defconst qg-elisp-surface-owner--computed (make-symbol "computed")
  "Stand-in for data the source does not spell out.")

(defun qg-elisp-surface-owner--nth (form index)
  "Return element INDEX of FORM, or nil for a short or improper shape."
  (nth index (qg-elisp-walk-elements form)))

(defun qg-elisp-surface-owner--row (role source)
  "Return evidence for a string at SOURCE in ROLE."
  (when (and (consp source) (stringp (car-safe source)))
    (list (vector (line-number-at-pos (cdr source)) role (car source) nil))))

(defun qg-elisp-surface-owner--strings (sources)
  "Return the literal strings in SOURCES, or nil when any element is not one."
  (let ((rest sources) strings (valid t))
    (while (consp rest)
      (let* ((source (pop rest))
             (form (car-safe source)))
        (if (stringp form)
            (push form strings)
          (setq valid nil))))
    (when (and valid (null rest))
      (nreverse strings))))

(defun qg-elisp-surface-owner--parts (datum)
  "Return DATUM and everything nested in it."
  (let ((pending (list datum))
        (seen (make-hash-table :test 'eq))
        found)
    (while pending
      (let ((current (pop pending)))
        (push current found)
        (cond
         ((consp current)
          (unless (gethash current seen)
            (puthash current t seen)
            (dolist (item (reverse (qg-elisp-walk-elements current)))
              (push item pending))
            (let ((tail (qg-elisp-walk-tail current)))
              (when tail (push tail pending)))))
         ((vectorp current)
          (unless (gethash current seen)
            (puthash current t seen)
            (dolist (item (reverse (append current nil)))
              (push item pending)))))))
    (nreverse found)))

(defun qg-elisp-surface-owner--template (datum)
  "Return the form that builds the backquoted DATUM."
  (let ((pending (list (list 'form datum)))
        (results nil))
    (while pending
      (pcase (pop pending)
        (`(form ,current)
         (cond
          ((atom current) (push (list 'quote current) results))
          ((eq (car-safe current) (intern ","))
           (push (car-safe (cdr-safe current)) results))
          ((eq (car-safe (car-safe current)) (intern ",@"))
           (push (list 'build-splice (car-safe (cdr-safe (car-safe current)))) pending)
           (push (list 'form (cdr-safe current)) pending))
          (t
           (push (list 'build-cons) pending)
           (push (list 'form (cdr-safe current)) pending)
           (push (list 'form (car-safe current)) pending))))
        (`(build-splice ,splice)
         (let ((right (pop results)))
           (push (list 'append splice right) results)))
        (`(build-cons)
         (let ((right (pop results)) (left (pop results)))
           (push (list 'cons left right) results)))))
    (car results)))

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
  (let ((result (list nil))
        (rest (reverse (qg-elisp-walk-elements forms))))
    (while (consp rest)
      (let ((values (qg-elisp-surface-owner--data (pop rest)))
            (new nil))
        (dolist (value values)
          (dolist (tail result)
            (push (cons value tail) new)))
        (setq result (nreverse new))))
    result))

(defun qg-elisp-surface-owner--selected (head arguments)
  "Return each part that a call of HEAD may read from its forms ARGUMENTS.
A third argument is a default, which is not read, or a test function."
  (let ((reader (car (memq head '(car cdr car-safe cdr-safe cadr nth nthcdr elt aref
                                      assq assoc alist-get plist-get))))
        (option (qg-elisp-surface-owner--nth arguments 2)))
    (if (and reader (or (null option) (eq (car-safe option) 'function)))
        (seq-mapcat (lambda (values)
                      (qg-elisp-surface-owner--select
                       (if (eq reader 'alist-get) #'qg-elisp-surface-owner--entry reader) values))
                    (qg-elisp-surface-owner--combinations
                     (qg-elisp-walk-elements
                      (let ((rest arguments) (left 2) items)
                        (while (and (consp rest) (> left 0))
                          (push (pop rest) items)
                          (setq left (1- left)))
                        (nreverse items)))))
      (list qg-elisp-surface-owner--computed))))

(defun qg-elisp-surface-owner--list-data (head arguments)
  "Return the data the form of HEAD and ARGUMENTS may produce."
  (let ((constructor (car (memq head '(list cons vector append)))))
    (cond ((qg-elisp-list-quoted-p head) (list (car-safe arguments)))
          ((eq head '\`)
           (qg-elisp-surface-owner--data
            (qg-elisp-surface-owner--template (car-safe arguments))))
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
  (cond ((consp form)
         (qg-elisp-surface-owner--list-data (car-safe form)
                                            (qg-elisp-walk-elements (cdr-safe form))))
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

(defun qg-elisp-surface-owner--option (arguments key)
  "Return the source that follows KEY in the positioned property list ARGUMENTS."
  (let ((rest arguments))
    (while (and (consp rest) (consp (car-safe rest))
                (not (eq (car-safe (car-safe rest)) key)))
      (setq rest (cdr-safe (cdr-safe rest))))
    (car-safe (cdr-safe rest))))

(defun qg-elisp-surface-owner--launch-list (source command)
  "Report the first element of the positioned list COMMAND for the call at SOURCE."
  (let ((form (car-safe command)))
    (unless (or (null form) (stringp form))
      (let ((argv
             (when (consp form)
               (let ((parts (qg-elisp-list-positioned-parts command)))
                 (qg-elisp-list-read
                  (car command)
                  (lambda (literal)
                    (when (proper-list-p literal)
                      (let ((elements
                             (qg-elisp-list-positioned-parts
                              (car-safe (cdr-safe parts)))))
                        (list (car-safe elements)
                              (qg-elisp-surface-owner--strings elements)))))
                  (lambda (_)
                    (list (car-safe (cdr-safe parts))
                          (qg-elisp-surface-owner--strings (cdr-safe parts))))
                  #'ignore)))))
        (qg-elisp-surface-owner--launch
         source (car argv) form #'car-safe (car-safe (cdr-safe argv)))))))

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
  (let ((current source)
        (seen (make-hash-table :test 'eq))
        found)
    (while (and current (consp current) (not (gethash current seen)))
      (puthash current t seen)
      (let ((form (car-safe current)))
        (cond
         ((eq (car-safe form) 'expand-file-name)
          (setq current (qg-elisp-list-positioned-parts current)
                current (car-safe (cdr-safe current))))
         ((symbolp form)
          (setq found (alist-get form qg-elisp-surface-owner--paths)
                current nil))
         ((stringp form)
          (setq found current
                current nil))
         (t (setq current nil)))))
    found))

(defun qg-elisp-surface-owner--key (form)
  "Recognize a literal schema or version key in FORM."
  (or (memq form '(schema version :schema :version))
      (member form '("schema" "version"))))

(defun qg-elisp-surface-owner--pairs (entries)
  "Report each literal format value in ENTRIES from a quoted alist."
  (let ((rest entries) rows)
    (while (consp rest)
      (let* ((entry (pop rest))
             (parts (qg-elisp-list-positioned-parts entry)))
        (when (and (= (length parts) 2)
                   (qg-elisp-surface-owner--key (car-safe (car-safe parts))))
          (setq rows (append rows
                             (qg-elisp-surface-owner--row
                              "data format" (car-safe (cdr-safe parts))))))))
    rows))

(defun qg-elisp-surface-owner--evaluated-pairs (entries)
  "Report format values in ENTRIES written with literal list constructors."
  (let ((rest entries) rows)
    (while (consp rest)
      (let* ((entry (pop rest))
             (parts (qg-elisp-list-positioned-parts entry)))
        (when (memq (car-safe (car-safe parts)) '(cons list))
          (let* ((key (car-safe (car-safe (cdr-safe parts))))
                 (literal (if (qg-elisp-list-quoted-p (car-safe key))
                              (car-safe (cdr-safe key))
                            (when (or (stringp key) (keywordp key)) key))))
            (when (qg-elisp-surface-owner--key literal)
              (setq rows (append rows
                                 (qg-elisp-surface-owner--row
                                  "data format" (car-safe (cdr-safe (cdr-safe parts)))))))))))
    rows))

(defun qg-elisp-surface-owner--bind (bindings)
  "Return the visible variables after BINDINGS, an alist from names to forms."
  (let ((rest bindings) entries)
    (while (consp rest)
      (let ((binding (pop rest)))
        (push (list (car-safe binding) qg-elisp-surface-owner--variables
                    (cdr-safe binding))
              entries)))
    (append (nreverse entries) qg-elisp-surface-owner--variables)))

(defun qg-elisp-surface-owner--bindings-plan (arguments sequential variables paths element)
  "Return tasks for binding ARGUMENTS with SEQUENTIAL, VARIABLES, PATHS and ELEMENT."
  (let ((qg-elisp-surface-owner--variables variables)
        (qg-elisp-surface-owner--paths paths)
        (qg-elisp-surface-owner--element element)
        (active-vars variables)
        (active-paths paths)
        new-paths new-vars tasks)
    (dolist (binding (qg-elisp-list-positioned-parts (car-safe arguments)))
      (let* ((parts (qg-elisp-list-positioned-parts binding))
             (name (if parts (car-safe (car-safe parts)) (car-safe binding)))
             (initializer (car-safe (cdr-safe parts))))
        (when initializer
          (setq tasks (append tasks
                              (list (list initializer active-vars active-paths element)))))
        (when (symbolp name)
          (push (cons name (qg-elisp-surface-owner--path initializer)) new-paths)
          (push (cons name (car-safe initializer)) new-vars))
        (when sequential
          (setq active-paths (nconc new-paths active-paths))
          (setq qg-elisp-surface-owner--paths active-paths)
          (let ((qg-elisp-surface-owner--variables active-vars))
            (setq active-vars (qg-elisp-surface-owner--bind new-vars)))
          (setq new-paths nil new-vars nil))))
    (unless sequential
      (setq active-paths (nconc new-paths active-paths))
      (let ((qg-elisp-surface-owner--variables active-vars))
        (setq active-vars (qg-elisp-surface-owner--bind new-vars))))
    (dolist (body (qg-elisp-walk-elements (cdr-safe arguments)))
      (setq tasks (append tasks
                          (list (list body active-vars active-paths element)))))
    tasks))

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
  (let* ((items (qg-elisp-walk-elements arguments))
         (program (nth (car positions)
                       (if spread
                           (butlast items)
                         items))))
    (qg-elisp-surface-owner--launch
     source program (if program (car-safe program) qg-elisp-surface-owner--computed)
     #'identity
     (qg-elisp-surface-owner--strings
      (cons program (qg-elisp-walk-elements
                     (nthcdr (cadr positions) items)))))))

(defun qg-elisp-surface-owner--indirect (source arguments spread)
  "Report the surfaces of the function that the call at SOURCE is given.
It is quoted first in ARGUMENTS.  SPREAD means that the last argument is
a list of further arguments."
  (let* ((first (car-safe arguments))
         (function (car-safe first)))
    (when (memq (car-safe function) '(quote function))
      (qg-elisp-surface-owner--call
       source (car-safe (cdr-safe function))
       (qg-elisp-walk-elements (cdr-safe arguments)) spread))))

(defun qg-elisp-surface-owner--call (source head arguments &optional spread)
  "Report the surfaces in the HEAD call at SOURCE with ARGUMENTS.
SPREAD means that the last argument is a list of further arguments."
  (let ((positions (alist-get head qg-elisp-surface-owner--launches))
        (path (alist-get head qg-elisp-surface-owner--path-operands)))
    (cond (path
           (qg-elisp-surface-owner--row
            "state path"
            (qg-elisp-surface-owner--path
             (qg-elisp-surface-owner--nth arguments path))))
          (positions
           (qg-elisp-surface-owner--positional source positions arguments spread))
          ((eq head 'make-process)
           (qg-elisp-surface-owner--make-process source arguments spread))
          ((memq head '(funcall apply))
           (qg-elisp-surface-owner--indirect source arguments (eq head 'apply)))
          ((eq head 'list)
           (qg-elisp-surface-owner--evaluated-pairs arguments)))))

(defun qg-elisp-surface-owner--atoms (value)
  "Flatten VALUE into its non-nil atoms without using the Lisp stack."
  (let ((pending (list value))
        (seen (make-hash-table :test 'eq))
        atoms)
    (while pending
      (let ((current (pop pending)))
        (cond
         ((null current))
         ((consp current)
          (unless (gethash current seen)
            (puthash current t seen)
            (push (cdr current) pending)
            (push (car current) pending)))
         ((vectorp current)
          (unless (gethash current seen)
            (puthash current t seen)
            (dolist (item (reverse (append current nil)))
              (push item pending))))
         (t (push current atoms)))))
    (nreverse atoms)))

(defun qg-elisp-surface-owner--parameters (parameters)
  "Bind each name in PARAMETERS, the first to the element of a mapping call."
  (let ((names (seq-filter #'symbolp (remq nil
                                            (qg-elisp-surface-owner--atoms parameters)))))
    (cons (cons (car-safe names)
                (or qg-elisp-surface-owner--element
                    qg-elisp-surface-owner--computed))
          (mapcar (lambda (name) (cons name qg-elisp-surface-owner--computed))
                  (cdr-safe names)))))

(defun qg-elisp-surface-owner--any-element (sequence)
  "Return a form for any element of what the form SEQUENCE produces."
  (list 'elt sequence qg-elisp-surface-owner--computed))

(defun qg-elisp-surface-owner--scope (head arguments)
  "Return the variables that the HEAD form binds in its positioned ARGUMENTS."
  (cond ((eq (car-safe (qg-elisp-list-definition head)) 'function)
         (let ((part (seq-find (lambda (candidate)
                                 (not (keywordp (car-safe candidate))))
                               (cdr-safe arguments))))
           (qg-elisp-surface-owner--parameters (car-safe part))))
        ((eq (nth 3 (assq head qg-elisp-list-body-readers)) 'parameters)
         (qg-elisp-surface-owner--parameters (car-safe (car-safe arguments))))
        ((memq head '(dolist seq-doseq))
         (let ((binding (car-safe (car-safe arguments))))
           (list (cons (car-safe binding)
                       (qg-elisp-surface-owner--any-element
                        (car-safe (cdr-safe binding)))))))))

(defun qg-elisp-surface-owner--walk-sources (tasks)
  "Walk source TASKS and return their surface rows."
  (let ((pending (reverse tasks))
        (qg-elisp-surface-owner--output nil))
    (while pending
      (pcase-let* ((`(,source ,variables ,paths ,element) (pop pending)))
        (let ((qg-elisp-surface-owner--variables variables)
              (qg-elisp-surface-owner--paths paths)
              (qg-elisp-surface-owner--element element))
          (let* ((parts (qg-elisp-list-positioned-parts source))
               (head (car-safe (car-safe source)))
               (binding-order (qg-elisp-list-binding-order head))
               (arguments (cdr-safe parts)))
          (cond
           (binding-order
            (dolist (task (reverse
                           (qg-elisp-surface-owner--bindings-plan
                            arguments (eq binding-order 'sequential)
                            variables paths element)))
              (push task pending)))
           ((or (qg-elisp-list-quoted-p head) (eq head '\`))
            (dolist (row (qg-elisp-surface-owner--pairs
                          (qg-elisp-list-positioned-parts (car-safe arguments))))
              (push row qg-elisp-surface-owner--output)))
           (t
            (dolist (row (qg-elisp-surface-owner--call source head arguments))
              (push row qg-elisp-surface-owner--output))
            (let* ((scope (qg-elisp-surface-owner--scope head (cdr-safe parts)))
                   (child-vars (qg-elisp-surface-owner--bind scope))
                   (child-element
                    (when (memq head '(mapc mapcar mapcan seq-do seq-map))
                      (qg-elisp-surface-owner--any-element
                       (car-safe (nth 2 parts)))))
                   (children (if (consp head) parts (cdr-safe parts))))
              (dolist (child (reverse children))
                (when child
                  (push (list child child-vars paths child-element) pending))))))))))
    (nreverse qg-elisp-surface-owner--output)))

(defun qg-elisp-surface-owner--walk (source)
  "Find surface rows at SOURCE and in its executable forms."
  (let ((symbols-with-pos-enabled t))
    (qg-elisp-surface-owner--walk-sources
     (list (list source qg-elisp-surface-owner--variables
                 qg-elisp-surface-owner--paths qg-elisp-surface-owner--element)))))

(defun qg-elisp-surface-owner--places (form)
  "Return the symbols in each place FORM may assign or change."
  (let ((head (car-safe form)))
    (seq-filter
     #'symbolp
     (qg-elisp-surface-owner--atoms
      (cond ((not (proper-list-p form)) nil)
            ((memq head '(setq setq-local setq-default setopt setf))
             (let ((rest (qg-elisp-walk-elements (cdr-safe form)))
                   names)
               (while (consp rest)
                 (push (pop rest) names)
                 (when (consp rest) (pop rest)))
               (nreverse names)))
            ((memq head '(push cl-pushnew))
             (list (qg-elisp-surface-owner--nth form 2)))
            ((memq head '(set add-to-list setcar setcdr nconc pop))
             (list (qg-elisp-surface-owner--nth form 1))))))))

(defun qg-elisp-surface-owner--definition (form)
  "Return the name and initializer of the variable definition FORM, if any."
  (when (and (proper-list-p form)
             (eq (car (qg-elisp-list-definition (car-safe form))) 'variable)
             (consp (cdr-safe (cdr-safe form))))
    (list (cons (car-safe (cdr-safe form))
                (car-safe (cdr-safe (cdr-safe form)))))))

(defun qg-elisp-surface-owner--lists (form)
  "Return FORM and every list nested in it, in source order."
  (let ((pending (list form))
        (seen (make-hash-table :test 'eq))
        lists)
    (while pending
      (let ((current (pop pending)))
        (when (and (consp current) (not (gethash current seen)))
          (puthash current t seen)
          (push current lists)
          (dolist (child (reverse (qg-elisp-walk-elements current)))
            (when (consp child) (push child pending)))
          (let ((tail (qg-elisp-walk-tail current)))
            (when (consp tail) (push tail pending))))))
    (nreverse lists)))

(defun qg-elisp-surface-owner--rows (forms)
  "Return positioned surface rows for the reader's top-level FORMS."
  (delay-mode-hooks (emacs-lisp-mode))
  (goto-char (point-min))
  (let* ((lists (qg-elisp-surface-owner--lists forms))
         (definitions (seq-mapcat #'qg-elisp-surface-owner--definition lists))
         (names (mapcar #'car-safe definitions))
         (repeated (seq-filter (lambda (name)
                                 (memq name (cdr-safe (memq name names))))
                               names))
         (qg-elisp-surface-owner--assigned
          (append repeated (seq-mapcat #'qg-elisp-surface-owner--places lists)))
         (qg-elisp-surface-owner--paths nil)
         (qg-elisp-surface-owner--variables nil)
         (qg-elisp-surface-owner--element nil))
    (dolist (definition definitions)
      (setq qg-elisp-surface-owner--variables
            (qg-elisp-surface-owner--bind (list definition))))
    (let (rows)
      (dolist (form forms)
        (setq rows
              (nconc rows
                     (qg-elisp-surface-owner--walk
                      (qg-elisp-list-positioned-form form)))))
      (vconcat rows))))

(defun qg-elisp-surface-owner--main ()
  "Report surfaces for the files in the batch reader manifest."
  (qg-elisp-list-report #'qg-elisp-surface-owner--rows))

(provide 'qg-elisp-surface-owner)
;;; qg-elisp-surface-owner.el ends here
