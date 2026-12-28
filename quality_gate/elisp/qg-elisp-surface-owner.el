;;; qg-elisp-surface-owner.el --- Locate literal external surfaces  -*- lexical-binding: t; -*-
;;; Commentary:
;;; Code:

(require 'cl-lib)
(require 'qg-elisp-list)
(require 'qg-elisp-walk)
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

(qg-elisp-walk-keep 'qg-elisp-surface-owner--paths 'qg-elisp-surface-owner--variables
                    'qg-elisp-surface-owner--element)

(defun qg-elisp-surface-owner--nested (datum)
  "Return DATUM and everything nested in it, in source order."
  (let ((found (list (list datum)))
        (rest (if (vectorp datum) (append datum nil) datum)))
    (while (consp rest)
      (push (qg-elisp-walk-later #'qg-elisp-surface-owner--nested (pop rest)) found)
      (when rest (push (list rest) found)))
    (apply #'nconc (nreverse found))))

(defun qg-elisp-surface-owner--parts (datum)
  "Return DATUM and everything nested in it, the last part first."
  (nreverse (qg-elisp-walk-rows #'qg-elisp-surface-owner--nested datum)))

(defun qg-elisp-surface-owner--template (datum)
  "Return the data that the backquoted DATUM may produce."
  (cond ((atom datum) (list datum))
        ((eq (car datum) '\,) (qg-elisp-walk-later #'qg-elisp-surface-owner--data (cadr datum)))
        (t (let ((rest (qg-elisp-walk-later #'qg-elisp-surface-owner--template (cdr datum))))
             (if (eq (car-safe (car datum)) '\,@)
                 (qg-elisp-walk-gather
                  (list (qg-elisp-walk-later #'qg-elisp-surface-owner--data (cadar datum)) rest)
                  #'qg-elisp-surface-owner--construct #'append)
               (qg-elisp-walk-gather
                (list (qg-elisp-walk-later #'qg-elisp-surface-owner--template (car datum)) rest)
                #'qg-elisp-surface-owner--construct #'cons))))))

(defun qg-elisp-surface-owner--apply (function arguments)
  "Return FUNCTION of ARGUMENTS, or the computed stand-in when they do not fit."
  (condition-case nil
      (apply function arguments)
    ((wrong-type-argument wrong-number-of-arguments args-out-of-range)
     qg-elisp-surface-owner--computed)))

(defun qg-elisp-surface-owner--entry (key alist)
  "Return the value under KEY in ALIST for any equality the source may name."
  (alist-get key alist nil nil #'equal))

(defun qg-elisp-surface-owner--combinations (groups)
  "Return each list that takes one item from each of GROUPS."
  (let ((tails (list nil)))
    (dolist (group (reverse groups))
      (setq tails (seq-mapcat (lambda (value) (mapcar (lambda (tail) (cons value tail)) tails))
                              group)))
    tails))

(defun qg-elisp-surface-owner--construct (groups constructor)
  "Return what CONSTRUCTOR builds from each combination of GROUPS."
  (mapcar (lambda (values) (qg-elisp-surface-owner--apply constructor values))
          (qg-elisp-surface-owner--combinations groups)))

(defun qg-elisp-surface-owner--read-parts (groups reader)
  "Return each part that READER may select from each combination of GROUPS."
  (seq-mapcat
   (lambda (values)
     (if (not (memq qg-elisp-surface-owner--computed values))
         (list (qg-elisp-surface-owner--apply reader values))
       (let* ((known (remq qg-elisp-surface-owner--computed values))
              (parts (seq-mapcat #'qg-elisp-surface-owner--parts known))
              (keys (append (number-sequence 0 (length parts)) (seq-filter #'atom parts)))
              (found (mapcar (lambda (key)
                               (qg-elisp-surface-owner--apply
                                reader (cl-substitute key qg-elisp-surface-owner--computed values)))
                             keys)))
         (or (seq-filter (lambda (value) (and value (memq value parts))) found)
             (list qg-elisp-surface-owner--computed)))))
   (qg-elisp-surface-owner--combinations groups)))

(defun qg-elisp-surface-owner--each-data (forms)
  "Return the data of each of FORMS as groups."
  (mapcar (lambda (form) (qg-elisp-walk-later #'qg-elisp-surface-owner--data form)) forms))

(defun qg-elisp-surface-owner--selected (head arguments)
  "Return each part that a call of HEAD may read from its forms ARGUMENTS.
A third argument is a default, which is not read, or a test function."
  (let ((reader (car (memq head '(car cdr car-safe cdr-safe cadr nth nthcdr elt aref
                                      assq assoc alist-get plist-get))))
        (option (nth 2 arguments)))
    (if (and reader (or (null option) (eq (car-safe option) 'function)))
        (qg-elisp-walk-gather
         (qg-elisp-surface-owner--each-data (seq-take arguments 2))
         #'qg-elisp-surface-owner--read-parts
         (if (eq reader 'alist-get) #'qg-elisp-surface-owner--entry reader))
      (list qg-elisp-surface-owner--computed))))

(defun qg-elisp-surface-owner--list-data (head arguments)
  "Return the data the form of HEAD and ARGUMENTS may produce."
  (let ((constructor (car (memq head '(list cons vector append)))))
    (cond ((qg-elisp-list-quoted-p head) (list (car arguments)))
          ((eq head '\`)
           (qg-elisp-surface-owner--template (car arguments)))
          (constructor
           (qg-elisp-walk-gather (qg-elisp-surface-owner--each-data arguments)
                                 #'qg-elisp-surface-owner--construct constructor))
          (t (qg-elisp-surface-owner--selected head arguments)))))

(defun qg-elisp-surface-owner--variable-data (name)
  "Return the data the variable NAME may hold."
  (let ((entry (assq name qg-elisp-surface-owner--variables)))
    (if (or (null entry) (memq name qg-elisp-surface-owner--assigned))
        (list qg-elisp-surface-owner--computed)
      (let ((qg-elisp-surface-owner--variables (nth 1 entry)))
        (qg-elisp-walk-later #'qg-elisp-surface-owner--data (nth 2 entry))))))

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
                       (qg-elisp-walk-rows #'qg-elisp-surface-owner--data command))))
    (mapcar (lambda (name) (vector line "command" name (and name vector)))
            (delete-dups names))))

(defun qg-elisp-surface-owner--option (arguments key)
  "Return the source that follows KEY in the positioned property list ARGUMENTS."
  (while (and arguments (not (eq (caar arguments) key)))
    (setq arguments (cddr arguments)))
  (cadr arguments))

(defun qg-elisp-surface-owner--launch-list (source command)
  "Report the first element of the positioned list COMMAND for the call at SOURCE."
  (let ((form (car command)))
    (unless (or (null form) (stringp form))
      (let ((argv
             (when (consp form)
               (let ((parts (qg-elisp-list-positioned-parts command)))
                 (qg-elisp-list-read
                  (car command)
                  (lambda (literal)
                    (when (proper-list-p literal)
                      (let ((elements (qg-elisp-list-positioned-parts (cadr parts))))
                        (list (car elements)
                              (qg-elisp-surface-owner--strings elements)))))
                  (lambda (_)
                    (list (cadr parts) (qg-elisp-surface-owner--strings (cdr parts))))
                  #'ignore)))))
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
  (while (eq (car-safe (car-safe source)) 'expand-file-name)
    (setq source (cadr (qg-elisp-list-positioned-parts source))))
  (let ((form (car-safe source)))
    (cond ((symbolp form) (alist-get form qg-elisp-surface-owner--paths))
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
        (setq rows (nconc rows (qg-elisp-walk-later #'qg-elisp-surface-owner--walk initializer)))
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
    (nconc rows (qg-elisp-surface-owner--walk-each (cdr arguments)))))

(defconst qg-elisp-surface-owner--path-operands
  '((find-file-noselect 0 read surface)
    (insert-file-contents 0 read surface)
    (insert-file-contents-literally 0 read)
    (write-region 2 write surface))
  "Filename position, access kind and surface flag for file operations.")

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

(defun qg-elisp-surface-owner--call (source head arguments spread)
  "Report the surfaces in the HEAD call at SOURCE with ARGUMENTS.
SPREAD means that the last argument is a list of further arguments."
  (let ((spec (alist-get head qg-elisp-surface-owner--path-operands)))
    (cond ((memq head '(funcall apply))
           (let ((function (caar arguments)))
             (when (memq (car-safe function) '(quote function))
               (qg-elisp-walk-later #'qg-elisp-surface-owner--call
                                    source (cadr function) (cdr arguments) (eq head 'apply)))))
          (t (nconc (when (eq (cadr spec) 'read)
                      (let ((line (line-number-at-pos (cdr source)))
                            (operand (nth (car spec) arguments)))
                        (mapcar (lambda (expr) (vector line "file read" expr))
                                (qg-elisp-surface-owner--path-expr (car-safe operand) nil))))
                    (qg-elisp-surface-owner--direct source head arguments spec spread))))))

(defun qg-elisp-surface-owner--direct (source head arguments spec spread)
  "Report direct surfaces at SOURCE for HEAD with ARGUMENTS and path SPEC.
SPREAD means that a list supplies further arguments."
  (let ((positions (alist-get head qg-elisp-surface-owner--launches)))
    (cond ((memq 'surface spec)
           (qg-elisp-surface-owner--row
            "state path" (qg-elisp-surface-owner--path (nth (car spec) arguments))))
          (positions (qg-elisp-surface-owner--positional source positions arguments spread))
          ((eq head 'make-process)
           (qg-elisp-surface-owner--make-process source arguments spread))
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
  (cond ((eq (car (qg-elisp-list-definition head)) 'function)
         (qg-elisp-surface-owner--parameters
          (car (seq-find (lambda (part) (not (keywordp (car part)))) (cdr arguments)))))
        ((eq (nth 3 (assq head qg-elisp-list-body-readers)) 'parameters)
         (qg-elisp-surface-owner--parameters (caar arguments)))
        ((memq head '(dolist seq-doseq))
         (list (cons (car-safe (caar arguments))
                     (qg-elisp-surface-owner--any-element (car-safe (cdr-safe (caar arguments)))))))))

(defun qg-elisp-surface-owner--walk-each (sources)
  "Find surface rows at each of SOURCES."
  (seq-mapcat (lambda (source) (qg-elisp-walk-later #'qg-elisp-surface-owner--walk source)) sources))

(defconst qg-elisp-surface-owner--path-kinds
  '((file-name-concat . "join")
    (concat . "concat")
    (file-name-directory . "dirname"))
  "Path expression constructors mapped to their encoded node kind.")

(defun qg-elisp-surface-owner--expr-node (kind args seen)
  "Build one KIND expression vector from ARGS while tracking SEEN symbols."
  (let ((parts (mapcar (lambda (arg) (qg-elisp-surface-owner--path-expr arg seen)) args)))
    (mapcar (lambda (values) (vconcat (cons kind values)))
            (qg-elisp-surface-owner--combinations parts))))

(defun qg-elisp-surface-owner--path-call (head args seen)
  "Convert call HEAD with ARGS into path expression vectors, tracking SEEN symbols."
  (let ((kind (alist-get head qg-elisp-surface-owner--path-kinds)))
    (cond (kind (qg-elisp-surface-owner--expr-node kind args seen))
          ((eq head 'expand-file-name)
           (if (cdr args)
               (qg-elisp-surface-owner--expr-node "join" (list (cadr args) (car args)) seen)
             (qg-elisp-surface-owner--path-expr (car args) seen)))
          ((eq head 'or)
           (delete-dups
            (seq-mapcat (lambda (arg) (qg-elisp-surface-owner--path-expr arg seen))
                        (remq nil args))))
          (t (delete-dups
              (mapcar (lambda (value) (if (stringp value) (vector "lit" value) (vector "unknown")))
                      (qg-elisp-walk-rows #'qg-elisp-surface-owner--data (cons head args))))))))

(defun qg-elisp-surface-owner--symbol-expr (symbol seen)
  "Resolve SYMBOL to its bound path expression vectors, guarding cycles with SEEN."
  (let ((entry (and (symbolp symbol) (assq symbol qg-elisp-surface-owner--variables))))
    (if (or (null entry) (memq symbol qg-elisp-surface-owner--assigned) (memq symbol seen))
        (list (vector "unknown"))
      (let ((qg-elisp-surface-owner--variables (nth 1 entry)))
        (qg-elisp-surface-owner--path-expr (nth 2 entry) (cons symbol seen))))))

(defun qg-elisp-surface-owner--path-expr (form seen)
  "Convert FORM into path expression vectors, guarding cycles with SEEN."
  (cond ((stringp form) (list (vector "lit" form)))
        ((memq form '(load-file-name buffer-file-name)) (list (vector "file")))
        ((consp form) (qg-elisp-surface-owner--path-call (car form) (cdr form) seen))
        (t (qg-elisp-surface-owner--symbol-expr form seen))))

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
      (t (nconc
          (qg-elisp-surface-owner--call source head arguments nil)
          (let ((qg-elisp-surface-owner--variables
                 (qg-elisp-surface-owner--bind
                  (qg-elisp-surface-owner--scope head (cdr parts))))
                (qg-elisp-surface-owner--element
                 (when (memq head '(mapc mapcar mapcan seq-do seq-map))
                   (qg-elisp-surface-owner--any-element (car (nth 2 parts))))))
            (qg-elisp-surface-owner--walk-each (if (consp head) parts (cdr parts)))))))))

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
  (when (and (eq (car (qg-elisp-list-definition (car form))) 'variable)
             (proper-list-p form) (cddr form))
    (list (cons (nth 1 form) (nth 2 form)))))

(defun qg-elisp-surface-owner--lists (form)
  "Return FORM and every list nested in it, in source order."
  (when (consp form)
    (cons form (mapcan (lambda (item) (qg-elisp-walk-later #'qg-elisp-surface-owner--lists item))
                       (qg-elisp-walk-elements form)))))

(defun qg-elisp-surface-owner--rows (forms)
  "Return positioned surface rows for the reader's top-level FORMS."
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
                          (qg-elisp-walk-rows #'qg-elisp-surface-owner--walk
                                         (qg-elisp-list-positioned-form form)))
                        forms))))

(defun qg-elisp-surface-owner--main ()
  "Report surfaces for the files in the batch reader manifest."
  (qg-elisp-list-report #'qg-elisp-surface-owner--rows))

(provide 'qg-elisp-surface-owner)
;;; qg-elisp-surface-owner.el ends here
