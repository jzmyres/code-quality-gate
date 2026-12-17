;;; qg-elisp-surface-owner.el --- Locate literal external surfaces  -*- lexical-binding: t; -*-
;;; Commentary:
;;; Code:

(require 'qg-elisp-list)
(require 'seq)


(defvar qg-elisp-surface-owner--paths nil
  "Positioned literal filenames visible in local bindings.")

(defvar qg-elisp-surface-owner--values nil
  "Literal values visible in local or module bindings.")

(defun qg-elisp-surface-owner--row (role source &optional vector)
  "Return evidence for a string at SOURCE in ROLE with literal VECTOR."
  (when (stringp (car-safe source))
    (list (vector (line-number-at-pos (cdr source)) role (car source) vector))))

(defun qg-elisp-surface-owner--strings (sources)
  "Return the literal strings in SOURCES, or nil when any element is not one."
  (when (seq-every-p (lambda (source) (stringp (car-safe source))) sources)
    (mapcar #'car-safe sources)))

(defun qg-elisp-surface-owner--argv (arguments)
  "Find the program source and literal vector in `make-process' ARGUMENTS."
  (when (plist-get (mapcar #'car arguments) :name)
    (while (and arguments (not (eq (caar arguments) :command)))
      (setq arguments (cddr arguments)))
    (let* ((source (cadr arguments))
           (parts (qg-elisp-list-positioned-parts source)))
      (qg-elisp-list-read (car-safe source)
                          (lambda (literal)
                            (when (proper-list-p literal)
                              (let* ((elements (qg-elisp-list-positioned-parts (cadr parts)))
                                     (vector (qg-elisp-surface-owner--strings elements)))
                                (when vector (list (car elements) vector)))))
                          (lambda (_) (list (cadr parts) (qg-elisp-surface-owner--strings (cdr parts))))
                          #'ignore))))

(defun qg-elisp-surface-owner--plist-source (arguments key)
  "Return the value source following KEY in positioned plist ARGUMENTS."
  (while (and arguments (not (eq (caar arguments) key)))
    (setq arguments (cddr arguments)))
  (and arguments (cadr arguments)))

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

(defun qg-elisp-surface-owner--lookup (name)
  "Return alternative literal values bound to NAME, or nil when unknown."
  (let ((entry (assq name qg-elisp-surface-owner--values)))
    (and entry (cdr entry))))

(defun qg-elisp-surface-owner--elements (sources)
  "Return lists of alternative element values for positioned SOURCES."
  (if (null sources)
      (list nil)
    (when-let* ((rest (qg-elisp-surface-owner--elements (cdr sources))))
      (seq-mapcat
       (lambda (value)
         (mapcar (lambda (tail) (cons value tail)) rest))
       (qg-elisp-surface-owner--literal (car sources))))))

(defun qg-elisp-surface-owner--cons-values (sources)
  "Return alternative cons values built from positioned SOURCES."
  (let ((heads (qg-elisp-surface-owner--literal (car sources)))
        (tails (qg-elisp-surface-owner--literal (cadr sources))))
    (seq-mapcat
     (lambda (head)
       (mapcar (lambda (tail) (cons head tail)) tails))
     heads)))

(defun qg-elisp-surface-owner--all-elements (values)
  "Return every element of each sequence in alternative VALUES."
  (seq-mapcat
   (lambda (value)
     (cond ((vectorp value) (append value nil))
           ((listp value) (qg-elisp-list-elements value))
           (t nil)))
   values))

(defun qg-elisp-surface-owner--index-in-range (index sequence)
  "Return whether INDEX addresses an element of SEQUENCE."
  (if (not (integerp index))
      nil
    (if (< index 0)
        nil
      (< index (length sequence)))))

(defun qg-elisp-surface-owner--element-at (sequence index)
  "Return the element of SEQUENCE at integer INDEX."
  (when (qg-elisp-surface-owner--index-in-range index sequence)
    (if (stringp sequence)
        (list (substring sequence index (1+ index)))
      (list (seq-elt sequence index)))))

(defun qg-elisp-surface-owner--indexed-values (indices sequences)
  "Return values indexed from SEQUENCES by alternative INDICES."
  (if indices
      (seq-mapcat
       (lambda (sequence)
         (seq-mapcat
          (lambda (index)
            (qg-elisp-surface-owner--element-at sequence index))
          indices))
       sequences)
    (qg-elisp-surface-owner--all-elements sequences)))

(defun qg-elisp-surface-owner--assoc-values (keys alists)
  "Return matching entries of ALISTS for alternative KEYS."
  (if keys
      (seq-mapcat
       (lambda (alist)
         (seq-mapcat
          (lambda (key)
            (seq-filter
             (lambda (entry)
               (and (consp entry) (equal (car entry) key)))
             alist))
          keys))
       alists)
    (seq-mapcat
     (lambda (alist) (seq-filter #'consp alist))
     alists)))

(defun qg-elisp-surface-owner--plist-key (plist key)
  "Return values under KEY in property list PLIST."
  (let (values)
    (while (and plist (cdr plist))
      (when (equal (car plist) key)
        (push (cadr plist) values))
      (setq plist (cddr plist)))
    (nreverse values)))

(defun qg-elisp-surface-owner--plist-values (plist)
  "Return every value in property list PLIST."
  (let (values)
    (while (and plist (cdr plist))
      (push (cadr plist) values)
      (setq plist (cddr plist)))
    (nreverse values)))

(defun qg-elisp-surface-owner--function-symbol (source)
  "Return the symbol named by positioned function SOURCE."
  (let* ((form (car-safe source))
         (head (car-safe form))
         (parts (qg-elisp-list-positioned-parts source)))
    (cond
     ((symbolp form) form)
     ((memq head '(function quote)) (car-safe (cadr parts)))
     (t nil))))

(defun qg-elisp-surface-owner--mapped-values (function-source sequence-source)
  "Return mapped sequence alternatives for FUNCTION-SOURCE over SEQUENCE-SOURCE."
  (let ((function (qg-elisp-surface-owner--function-symbol function-source))
        (sequences (qg-elisp-surface-owner--literal sequence-source)))
    (when (memq function '(car cdr))
      (mapcar
       (lambda (sequence)
         (mapcar (lambda (element)
                   (if (eq function 'car) (car-safe element) (cdr-safe element)))
                 (qg-elisp-list-elements sequence)))
       sequences))))

(defun qg-elisp-surface-owner--car-value (value)
  "Return the first element of literal VALUE."
  (cond ((consp value) (car value))
        ((vectorp value) (if (> (length value) 0) (aref value 0)))))

(defun qg-elisp-surface-owner--car-call (arguments)
  "Return literal values that `car' of ARGUMENTS may supply."
  (seq-mapcat
   (lambda (value) (list (qg-elisp-surface-owner--car-value value)))
   (qg-elisp-surface-owner--literal (car arguments))))

(defun qg-elisp-surface-owner--cdr-call (arguments)
  "Return literal values that `cdr' of ARGUMENTS may supply."
  (seq-mapcat
   (lambda (value) (when (consp value) (list (cdr value))))
   (qg-elisp-surface-owner--literal (car arguments))))

(defun qg-elisp-surface-owner--nth-call (arguments)
  "Return literal values that `nth' of ARGUMENTS may supply."
  (qg-elisp-surface-owner--indexed-values
   (qg-elisp-surface-owner--literal (car arguments))
   (qg-elisp-surface-owner--literal (cadr arguments))))

(defun qg-elisp-surface-owner--array-call (arguments)
  "Return literal values that `aref' or `elt' of ARGUMENTS may supply."
  (qg-elisp-surface-owner--indexed-values
   (qg-elisp-surface-owner--literal (cadr arguments))
   (qg-elisp-surface-owner--literal (car arguments))))

(defun qg-elisp-surface-owner--assoc-call (arguments)
  "Return literal values that `assoc' or `assq' of ARGUMENTS may supply."
  (qg-elisp-surface-owner--assoc-values
   (qg-elisp-surface-owner--literal (car arguments))
   (qg-elisp-surface-owner--literal (cadr arguments))))

(defun qg-elisp-surface-owner--alist-get-call (arguments)
  "Return literal values that `alist-get' of ARGUMENTS may supply."
  (mapcar #'cdr (qg-elisp-surface-owner--assoc-call arguments)))

(defun qg-elisp-surface-owner--plist-get-values (plist keys)
  "Return values in PLIST for alternative KEYS."
  (if keys
      (seq-mapcat (lambda (key) (qg-elisp-surface-owner--plist-key plist key)) keys)
    (qg-elisp-surface-owner--plist-values plist)))

(defun qg-elisp-surface-owner--plist-get-call (arguments)
  "Return literal values that `plist-get' of ARGUMENTS may supply."
  (let ((keys (qg-elisp-surface-owner--literal (cadr arguments)))
        (plists (qg-elisp-surface-owner--literal (car arguments))))
    (seq-mapcat
     (lambda (plist) (qg-elisp-surface-owner--plist-get-values plist keys))
     plists)))

(defun qg-elisp-surface-owner--map-call (arguments)
  "Return literal values that a mapping call on ARGUMENTS may supply."
  (qg-elisp-surface-owner--mapped-values (car arguments) (cadr arguments)))

(defconst qg-elisp-surface-owner--literal-handlers
  '((car . qg-elisp-surface-owner--car-call)
    (cdr . qg-elisp-surface-owner--cdr-call)
    (nth . qg-elisp-surface-owner--nth-call)
    (aref . qg-elisp-surface-owner--array-call)
    (elt . qg-elisp-surface-owner--array-call)
    (assoc . qg-elisp-surface-owner--assoc-call)
    (assq . qg-elisp-surface-owner--assoc-call)
    (alist-get . qg-elisp-surface-owner--alist-get-call)
    (plist-get . qg-elisp-surface-owner--plist-get-call)
    (mapcar . qg-elisp-surface-owner--map-call)
    (mapc . qg-elisp-surface-owner--map-call)
    (seq-map . qg-elisp-surface-owner--map-call))
  "Literal-data operators and the functions that read their arguments.")

(defun qg-elisp-surface-owner--literal-call (head arguments)
  "Return literal values a call to HEAD on ARGUMENTS may produce."
  (when-let* ((handler (alist-get head qg-elisp-surface-owner--literal-handlers)))
    (funcall handler arguments)))

(defun qg-elisp-surface-owner--literal-constant-p (form)
  "Return whether FORM is a self-evaluating literal."
  (cond ((stringp form) t)
        ((vectorp form) t)
        ((numberp form) t)
        ((keywordp form) t)
        (t (memq form '(nil t)))))

(defun qg-elisp-surface-owner--literal-form (head parts)
  "Return literal values for a constructed HEAD form with PARTS."
  (cond ((eq head 'list) (qg-elisp-surface-owner--elements (cdr parts)))
        ((eq head 'cons) (qg-elisp-surface-owner--cons-values (cdr parts)))
        ((eq head 'vector)
         (mapcar (lambda (items) (vconcat items))
                 (qg-elisp-surface-owner--elements (cdr parts))))
        (t (qg-elisp-surface-owner--literal-call head (cdr parts)))))

(defun qg-elisp-surface-owner--literal (source)
  "Return alternative literal values positioned SOURCE may produce."
  (let* ((form (car-safe source))
         (head (car-safe form))
         (parts (qg-elisp-list-positioned-parts source)))
    (if (qg-elisp-surface-owner--literal-constant-p form)
        (list form)
      (if (qg-elisp-list-quoted-p head)
          (list (cadr form))
        (if (symbolp form)
            (qg-elisp-surface-owner--lookup form)
          (qg-elisp-surface-owner--literal-form head parts))))))

(defun qg-elisp-surface-owner--string-car (value)
  "Return the first element of VALUE when it is a string."
  (when (stringp (car value)) (car value)))

(defun qg-elisp-surface-owner--vector-first (value)
  "Return the first element of vector VALUE when it is a string."
  (when (> (length value) 0)
    (when (stringp (aref value 0)) (aref value 0))))

(defun qg-elisp-surface-owner--program-from-value (value)
  "Return the program string supplied by one literal VALUE."
  (if (stringp value)
      value
    (if (consp value)
        (qg-elisp-surface-owner--string-car value)
      (if (vectorp value)
          (qg-elisp-surface-owner--vector-first value)))))

(defun qg-elisp-surface-owner--programs (values)
  "Return program strings supplied by alternative VALUES."
  (seq-mapcat
   (lambda (value)
     (let ((program (qg-elisp-surface-owner--program-from-value value)))
       (when program (list program))))
   values))

(defun qg-elisp-surface-owner--command-call (role program-source source vector)
  "Report launch ROLE for PROGRAM-SOURCE in form at SOURCE with literal VECTOR."
  (let ((direct (qg-elisp-surface-owner--row role program-source vector)))
    (cond
     (direct direct)
     ((let ((programs
             (delete-dups
              (qg-elisp-surface-owner--programs
               (qg-elisp-surface-owner--literal program-source)))))
        (when programs
          (mapcar (lambda (program)
                    (vector (line-number-at-pos (cdr source)) role program vector))
                  programs))))
     (t (list (vector (line-number-at-pos (cdr source)) "unresolved command" "" nil))))))

(defun qg-elisp-surface-owner--binding-entry (binding)
  "Return NAME, values, path and rows for one positioned BINDING."
  (let* ((parts (qg-elisp-list-positioned-parts binding))
         (name (if parts (caar parts) (car binding)))
         (initializer (cadr parts))
         (values (when initializer (qg-elisp-surface-owner--literal initializer)))
         (path (when initializer (qg-elisp-surface-owner--path initializer)))
         (rows (when initializer (qg-elisp-surface-owner--walk initializer))))
    (list name values path rows)))

(defun qg-elisp-surface-owner--bind-entry (entry)
  "Add binding ENTRY to the current paths and values."
  (let ((name (car entry)))
    (when (symbolp name)
      (push (cons name (nth 2 entry)) qg-elisp-surface-owner--paths)
      (push (cons name (nth 1 entry)) qg-elisp-surface-owner--values))))

(defun qg-elisp-surface-owner--bindings (arguments sequential)
  "Find rows in binding ARGUMENTS with SEQUENTIAL initializer evaluation."
  (let ((qg-elisp-surface-owner--paths qg-elisp-surface-owner--paths)
        (qg-elisp-surface-owner--values qg-elisp-surface-owner--values)
        entries rows)
    (dolist (binding (qg-elisp-list-positioned-parts (car arguments)))
      (let ((entry (qg-elisp-surface-owner--binding-entry binding)))
        (setq rows (nconc rows (nth 3 entry)))
        (if sequential
            (qg-elisp-surface-owner--bind-entry entry)
          (push entry entries))))
    (unless sequential
      (dolist (entry (nreverse entries))
        (qg-elisp-surface-owner--bind-entry entry)))
    (nconc rows (seq-mapcat #'qg-elisp-surface-owner--walk (cdr arguments)))))

(defun qg-elisp-surface-owner--walk-definition (arguments)
  "Bind a `defvar' or `defconst' NAME and walk its initializer in ARGUMENTS."
  (let* ((name (car-safe (car arguments)))
         (initializer (cadr arguments)))
    (when (symbolp name)
      (push (cons name (when initializer (qg-elisp-surface-owner--literal initializer)))
            qg-elisp-surface-owner--values))
    (nconc (when initializer (qg-elisp-surface-owner--walk initializer))
           (seq-mapcat #'qg-elisp-surface-owner--walk (nthcdr 3 arguments)))))

(defun qg-elisp-surface-owner--walk-setq (arguments)
  "Bind each variable and walk each value in `setq' ARGUMENTS."
  (let (rows)
    (while arguments
      (let* ((name (car-safe (car arguments)))
             (value-source (cadr arguments)))
        (when (symbolp name)
          (push (cons name (when value-source (qg-elisp-surface-owner--literal value-source)))
                qg-elisp-surface-owner--values))
        (when value-source
          (setq rows (nconc rows (qg-elisp-surface-owner--walk value-source)))))
      (setq arguments (cddr arguments)))
    rows))

(defun qg-elisp-surface-owner--parameter-names (parameter-source)
  "Return parameter names from positioned PARAMETER-SOURCE."
  (delq nil
        (mapcar
         (lambda (part)
           (let ((form (car-safe part)))
             (when (symbolp form) form)))
         (qg-elisp-list-positioned-parts parameter-source))))

(defun qg-elisp-surface-owner--walk-parameters (parameter-source first-values body)
  "Walk BODY with PARAMETER-SOURCE names bound, FIRST-VALUES on the first."
  (let ((qg-elisp-surface-owner--values qg-elisp-surface-owner--values)
        (names (qg-elisp-surface-owner--parameter-names parameter-source)))
    (let ((first (car names)))
      (dolist (name names)
        (push (cons name (when (eq name first) first-values))
              qg-elisp-surface-owner--values)))
    (seq-mapcat #'qg-elisp-surface-owner--walk body)))

(defun qg-elisp-surface-owner--iterable (values)
  "Return every element of each sequence in alternative VALUES."
  (seq-mapcat
   (lambda (value)
     (cond ((vectorp value) (append value nil))
           ((listp value) (qg-elisp-list-elements value))
           (t nil)))
   values))

(defun qg-elisp-surface-owner--walk-dolist (arguments)
  "Bind the loop variable and walk the body in `dolist'-like ARGUMENTS."
  (let* ((spec-parts (qg-elisp-list-positioned-parts (car arguments)))
         (name (car-safe (car spec-parts)))
         (iteration-source (cadr spec-parts))
         (iterations (qg-elisp-surface-owner--iterable
                      (qg-elisp-surface-owner--literal iteration-source)))
         (qg-elisp-surface-owner--values qg-elisp-surface-owner--values))
    (when (symbolp name)
      (push (cons name iterations) qg-elisp-surface-owner--values))
    (nconc (qg-elisp-surface-owner--walk iteration-source)
           (seq-mapcat #'qg-elisp-surface-owner--walk (cdr arguments))
           (seq-mapcat #'qg-elisp-surface-owner--walk (cddr spec-parts)))))

(defun qg-elisp-surface-owner--walk-map (arguments)
  "Walk a mapping call with lambda in ARGUMENTS over its literal sequence."
  (let* ((function-source (car arguments))
         (sequence-source (cadr arguments))
         (function-parts (qg-elisp-list-positioned-parts function-source))
         (iterations (qg-elisp-surface-owner--iterable
                      (qg-elisp-surface-owner--literal sequence-source))))
    (nconc
     (when (eq (car-safe (car-safe function-source)) 'lambda)
       (qg-elisp-surface-owner--walk-parameters
        (cadr function-parts) iterations (cddr function-parts)))
     (qg-elisp-surface-owner--walk sequence-source)
     (seq-mapcat #'qg-elisp-surface-owner--walk (nthcdr 2 arguments)))))

(defconst qg-elisp-surface-owner--path-operands
  '((find-file-noselect . 0) (insert-file-contents . 0) (write-region . 2))
  "Filename argument positions in file operations, starting at zero.")

(defun qg-elisp-surface-owner--process-call (arguments source)
  "Report launch rows for ARGUMENTS to a process FILE call at SOURCE."
  (qg-elisp-surface-owner--command-call
   "command" (car arguments) source
   (qg-elisp-surface-owner--strings (cons (car arguments) (nthcdr 4 arguments)))))

(defun qg-elisp-surface-owner--start-call (arguments source)
  "Report launch rows for ARGUMENTS to `start-process' at SOURCE."
  (qg-elisp-surface-owner--command-call
   "command" (nth 2 arguments) source
   (qg-elisp-surface-owner--strings (cons (nth 2 arguments) (nthcdr 3 arguments)))))

(defun qg-elisp-surface-owner--make-command (arguments)
  "Return a dynamic `make-process' command source in ARGUMENTS."
  (when (qg-elisp-surface-owner--plist-source arguments :name)
    (let ((command (qg-elisp-surface-owner--plist-source arguments :command)))
      (unless (stringp (car-safe command))
        command))))

(defun qg-elisp-surface-owner--make-call (arguments source)
  "Report launch rows for ARGUMENTS to `make-process' at SOURCE."
  (let ((argv (qg-elisp-surface-owner--argv arguments)))
    (if argv
        (qg-elisp-surface-owner--command-call "command" (car argv) source (cadr argv))
      (let ((command (qg-elisp-surface-owner--make-command arguments)))
        (when command
          (qg-elisp-surface-owner--command-call "command" command source nil))))))

(defun qg-elisp-surface-owner--list-call (arguments _source)
  "Report format rows in ARGUMENTS to a `list' constructor."
  (qg-elisp-surface-owner--evaluated-pairs arguments))

(defconst qg-elisp-surface-owner--call-handlers
  '((call-process . qg-elisp-surface-owner--process-call)
    (process-file . qg-elisp-surface-owner--process-call)
    (start-process . qg-elisp-surface-owner--start-call)
    (make-process . qg-elisp-surface-owner--make-call)
    (list . qg-elisp-surface-owner--list-call))
  "Launch and format call heads with the functions that read their arguments.")

(defun qg-elisp-surface-owner--call (head arguments source)
  "Report literal surfaces in the HEAD call with ARGUMENTS at SOURCE."
  (if-let* ((position (alist-get head qg-elisp-surface-owner--path-operands)))
      (qg-elisp-surface-owner--row "state path" (qg-elisp-surface-owner--path (nth position arguments)))
    (when-let* ((handler (alist-get head qg-elisp-surface-owner--call-handlers)))
      (funcall handler arguments source))))

(defun qg-elisp-surface-owner--walk-function (arguments)
  "Walk function definition ARGUMENTS with parameter names shadowed."
  (qg-elisp-surface-owner--walk-parameters (cadr arguments) nil (cddr arguments)))

(defun qg-elisp-surface-owner--walk-lambda (arguments)
  "Walk lambda ARGUMENTS with parameter names shadowed."
  (qg-elisp-surface-owner--walk-parameters (car arguments) nil (cdr arguments)))

(defun qg-elisp-surface-owner--walk-quoted (arguments)
  "Report format rows in quoted ARGUMENTS."
  (qg-elisp-surface-owner--pairs (qg-elisp-list-positioned-parts (car arguments))))

(defconst qg-elisp-surface-owner--walk-heads
  '((defvar . qg-elisp-surface-owner--walk-definition)
    (defconst . qg-elisp-surface-owner--walk-definition)
    (setq . qg-elisp-surface-owner--walk-setq)
    (setq-default . qg-elisp-surface-owner--walk-setq)
    (defun . qg-elisp-surface-owner--walk-function)
    (cl-defun . qg-elisp-surface-owner--walk-function)
    (defsubst . qg-elisp-surface-owner--walk-function)
    (lambda . qg-elisp-surface-owner--walk-lambda)
    (dolist . qg-elisp-surface-owner--walk-dolist)
    (seq-doseq . qg-elisp-surface-owner--walk-dolist)
    (mapc . qg-elisp-surface-owner--walk-map)
    (mapcar . qg-elisp-surface-owner--walk-map)
    (seq-map . qg-elisp-surface-owner--walk-map)
    (quote . qg-elisp-surface-owner--walk-quoted)
    (\` . qg-elisp-surface-owner--walk-quoted))
  "Special form heads and the functions that walk their arguments.")

(defun qg-elisp-surface-owner--walk-head (head arguments source parts)
  "Walk HEAD arguments at SOURCE with PARTS, or the generic call path."
  (if-let* ((handler (alist-get head qg-elisp-surface-owner--walk-heads)))
      (funcall handler arguments)
    (nconc (qg-elisp-surface-owner--call head arguments source)
           (seq-mapcat #'qg-elisp-surface-owner--walk
                       (if (consp head) parts arguments)))))

(defun qg-elisp-surface-owner--walk (source)
  "Find surface rows at SOURCE and in its executable forms."
  (let* ((parts (qg-elisp-list-positioned-parts source))
         (head (car-safe (car-safe source)))
         (order (qg-elisp-list-binding-order head))
         (arguments (cdr parts)))
    (if order
        (qg-elisp-surface-owner--bindings arguments (eq order 'sequential))
      (qg-elisp-surface-owner--walk-head head arguments source parts))))

(defun qg-elisp-surface-owner--rows (forms)
  "Return positioned surface rows for the reader's top-level FORMS."
  (delay-mode-hooks (emacs-lisp-mode))
  (goto-char (point-min))
  (let (qg-elisp-surface-owner--paths qg-elisp-surface-owner--values)
    (vconcat (seq-mapcat (lambda (form)
                          (qg-elisp-surface-owner--walk (qg-elisp-list-positioned-form form)))
                        forms))))

(defun qg-elisp-surface-owner--main ()
  "Report surfaces for the files in the batch reader manifest."
  (qg-elisp-list-report #'qg-elisp-surface-owner--rows))

(provide 'qg-elisp-surface-owner)
;;; qg-elisp-surface-owner.el ends here
