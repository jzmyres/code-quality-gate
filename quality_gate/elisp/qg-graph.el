;;; qg-graph.el --- Read module graph dependencies from positioned Lisp forms  -*- lexical-binding: t; -*-
;;; Commentary:
;;; Code:

(require 'cl-lib)
(require 'json)
(require 'seq)
(require 'qg-elisp-list)
(require 'qg-elisp-walk)
(require 'qg-launchers)
(require 'qg-vocabulary)

(defvar qg-graph--bound-variables nil
  "Variables bound in the evaluation position currently being visited.")

(defvar qg-graph--local-functions nil
  "Functions and macros that the forms around the visited one bind locally.")

(defvar qg-graph--file-load-bases nil
  "File-relative variables from the current file's declarations and requires.")

(defvar qg-graph--directory nil
  "Directory parts of the source path being walked.")

(defvar qg-graph--rows nil
  "Dependency rows collected for the source path being walked.")

(defvar qg-graph--engine-active nil
  "Non-nil while the graph task engine processes a form.")

(defvar qg-graph--engine-pending nil
  "Tasks waiting for the graph engine.")

(defvar qg-graph--children nil
  "Tasks queued by the form the engine is processing.")

(defconst qg-graph--base-definition-heads
  `(defconst defvar defcustom)
  "Definition forms that can declare a file-relative load base.")

(defconst qg-graph--base-assignment-heads
  `(setq setq-default setopt)
  "Assignment forms that invalidate a file-relative load base.")

(defconst qg-graph--require-lengths
  `(2 3 4)
  "Proper list lengths accepted for a plain require form.")

(defconst qg-graph--declaration-arity-limits
  `((load-file . 2) (provide . 3) (require . 4) (load . 6))
  "Maximum operand count accepted for each dependency declaration form.")

(defconst qg-graph--visitors
  (list
   (cons 'qg-graph--visit-declaration '(require provide load load-file))
   (cons 'qg-graph--visit-skip '(quote declare declare-function))
   (cons 'qg-graph--visit-let '(let let*))
   (cons 'qg-graph--visit-definition
         '(defun defmacro defsubst cl-defun cl-defmacro cl-defsubst))
   (cons 'qg-graph--visit-lambda '(lambda))
   (cons 'qg-graph--visit-with-eval '(with-eval-after-load))
   (cons 'qg-graph--visit-flet '(cl-flet cl-labels cl-macrolet))
   (cons 'qg-graph--visit-function '(function))
   (cons 'qg-graph--visit-condition '(condition-case))
   (cons 'qg-graph--visit-cond '(cond))
   (cons 'qg-graph--visit-case '(pcase pcase-exhaustive cl-case cl-ecase cl-typecase))
   (cons 'qg-graph--visit-scoped '(progn eval-when-compile)))
  "Mapping from form head symbols to their graph walker handlers.")

(defun qg-graph--quoted-symbol-p (form)
  "Return whether FORM is a quoted symbol."
  (and (eq (proper-list-p form) 2)
       (eq (car form) 'quote)
       (symbolp (cadr form))))

(defun qg-graph--outside (line head operand reason &optional lookup)
  "Build an outside-extractor row at LINE for HEAD, OPERAND and REASON.
LOOKUP supplies any extra evidence fields for the row."
  (append (list (cons 'kind "outside") (cons 'line line)
                (cons 'form (symbol-name head)) (cons 'operand operand) (cons 'reason reason)
                (cons 'message (format "%s is outside the extractor" reason)))
          lookup))

(defun qg-graph--canonical-filename-p (filename)
  "Return whether FILENAME has only canonical path parts."
  (let ((case-fold-search nil))
    (seq-every-p (lambda (part)
                   (and (not (member part '("." "..")))
                        (string-match-p
                         (rx string-start (+ (any "A-Za-z0-9._+-")) string-end)
                         part)))
                 (split-string filename "/" nil))))

(defun qg-graph--head-line (form)
  "Return the source line of the head form in FORM."
  (line-number-at-pos (symbol-with-pos-pos (car form))))

(defun qg-graph--operand (operand)
  "Render OPERAND as the text written in the source."
  (let ((print-symbols-bare t)
        (print-circle t)
        (print-escape-newlines t))
    (cond ((stringp operand) operand)
          ((qg-graph--quoted-symbol-p operand) (symbol-name (cadr operand)))
          (t (prin1-to-string operand)))))

(defun qg-graph--feature (operand)
  "Return the bare feature symbol quoted by OPERAND."
  (and (qg-graph--quoted-symbol-p operand) (bare-symbol (cadr operand))))

(defun qg-graph--feature-key (feature)
  "Return the code points of FEATURE as a vector."
  (vconcat (string-to-list (string-to-multibyte (symbol-name feature)))))

(defun qg-graph--feature-problem (operand feature)
  "Explain why OPERAND does not name the concrete FEATURE."
  (cond ((not (qg-graph--quoted-symbol-p operand)) "computed")
        ((not (eq feature (intern-soft feature))) "uninterned")))

(defun qg-graph--feature-evidence (feature problem)
  "Add feature key evidence for FEATURE when PROBLEM is absent."
  (when (not problem)
    (list (cons 'feature-key (qg-graph--feature-key feature)))))

(defun qg-graph--file-evidence (name append-suffix exact)
  "Add candidate filename evidence for NAME using APPEND-SUFFIX and EXACT."
  (list (cons 'names (vconcat (when (and name exact) (list name))
                              (when (and name append-suffix) (list (concat name ".el")))))))

(defun qg-graph--filename-lookup (line head operand filename name append-suffix must-suffix)
  "Describe a filename lookup at LINE by HEAD with OPERAND and FILENAME.
NAME, APPEND-SUFFIX and MUST-SUFFIX supply the candidate descriptions."
  (list (cons 'kind "filename-lookup") (cons 'line line)
        (cons 'form (symbol-name head)) (cons 'operand operand)
        (cons 'description (format "%s filename '%s'" head filename))
        (cons 'name name)
        (cons 'exact (if (or (not must-suffix) (string-suffix-p ".el" name)) t :json-false))
        (cons 'append (if append-suffix t :json-false))))

(defun qg-graph--filename-kind-p (filename)
  "Return whether FILENAME is nil or a string."
  (or (null filename) (stringp filename)))

(defun qg-graph--filename-problem (filename)
  "Explain why FILENAME is unusable as a require filename, or nil."
  (cond ((not (qg-graph--filename-kind-p filename)) "computed")
        ((and (stringp filename) (not (qg-graph--canonical-filename-p filename)))
         "noncanonical")))

(defun qg-graph--require-problem (feature-problem filename-problem)
  "Return the description of a require problem, or nil when none exists.
FEATURE-PROBLEM and FILENAME-PROBLEM name the two problem descriptions."
  (cond ((and feature-problem filename-problem)
         (format "require with a %s feature and a %s filename"
                 feature-problem filename-problem))
        (feature-problem (format "%s require feature" feature-problem))
        (filename-problem (format "%s require filename" filename-problem))))

(defun qg-graph--require-operand (operand filename filename-problem feature-problem)
  "Return the require OPERAND reported when FILENAME-PROBLEM is set.
FILENAME and FEATURE-PROBLEM determine whether the filename is shown."
  (if (and filename-problem (not feature-problem))
      (qg-graph--operand filename)
    operand))

(defun qg-graph--require-evidence (feature feature-problem filename filename-problem)
  "Collect require evidence for FEATURE and FILENAME.
FEATURE-PROBLEM and FILENAME-PROBLEM explain unusable values."
  (append (qg-graph--feature-evidence feature feature-problem)
          (when (stringp filename)
            (qg-graph--file-evidence (and (not filename-problem) filename) t t))))

(defun qg-graph--require-lookup (line operand feature filename)
  "Build the require lookup row at LINE with OPERAND, FEATURE and FILENAME."
  (if filename
      (qg-graph--filename-lookup line 'require filename filename filename t nil)
    (list (cons 'kind "feature-lookup") (cons 'line line)
          (cons 'operand operand) (cons 'feature-key (qg-graph--feature-key feature))
          (cons 'description (format "require feature '%S'" feature)))))

(defun qg-graph--deferred (lookup role)
  "Return LOOKUP marked deferred when ROLE requests deferred evaluation."
  (if (eq role 'deferred) (cons '(deferred . t) lookup) lookup))

(defun qg-graph--require (form line operand role)
  "Describe the require FORM at LINE with OPERAND and ROLE."
  (let* ((feature-operand (cadr form))
         (feature (qg-graph--feature feature-operand))
         (feature-problem (qg-graph--feature-problem feature-operand feature))
         (filename (nth 2 form))
         (filename-problem (qg-graph--filename-problem filename))
         (problem (qg-graph--require-problem feature-problem filename-problem)))
    (if problem
        (qg-graph--outside line 'require
                           (qg-graph--require-operand
                            operand filename filename-problem feature-problem)
                           problem
                           (qg-graph--require-evidence
                            feature feature-problem filename filename-problem))
      (qg-graph--deferred (qg-graph--require-lookup line operand feature filename) role))))

(defun qg-graph--provide-subfeatures-p (subfeatures)
  "Return whether SUBFEATURES is nil or a quoted proper list."
  (or (null subfeatures)
      (and (eq (proper-list-p subfeatures) 2)
           (eq (car subfeatures) 'quote)
           (listp (cadr subfeatures)))))

(defun qg-graph--provide (form line operand arity)
  "Describe the provide FORM at LINE with OPERAND and ARITY."
  (let* ((feature-operand (cadr form))
         (feature (qg-graph--feature feature-operand))
         (problem (qg-graph--feature-problem feature-operand feature))
         (subfeatures (nth 2 form)))
    (cond (problem (qg-graph--outside line 'provide operand (format "%s provide feature" problem)))
          ((not (qg-graph--provide-subfeatures-p subfeatures))
           (qg-graph--outside line 'provide operand "provide with unsupported arguments"))
          (t (list 'provide line feature (= arity 2))))))

(defun qg-graph--path-characters-p (path)
  "Return whether PATH is free of variables, colons, controls and backslashes."
  (and (not (string-match-p "[$:[:cntrl:]]" path))
       (not (string-search "\\" path))))

(defun qg-graph--relative-path-p (path)
  "Return whether PATH names a relative checkout path."
  (and (stringp path)
       (not (or (string-empty-p path)
                (string-prefix-p "/" path)
                (string-prefix-p "~" path)))
       (qg-graph--path-characters-p path)))

(defun qg-graph--path-step (part parts)
  "Return PARTS with PART applied, or the symbol escape on escape."
  (cond ((equal part ".") parts)
        ((equal part "..") (if parts (cdr parts) 'escape))
        (t (cons part parts))))

(defun qg-graph--path-parts (path prefix)
  "Join PATH onto PREFIX and return its parts or escape."
  (catch 'escape
    (let ((parts (reverse prefix)))
      (dolist (part (split-string path "/" t))
        (setq parts (qg-graph--path-step part parts))
        (when (eq parts 'escape) (throw 'escape 'escape)))
      (nreverse parts))))

(defun qg-graph--file-directory-p (form)
  "Return whether FORM obtains the directory of this file."
  (and (eq (car-safe form) 'file-name-directory)
       (eq (proper-list-p form) 2)
       (let ((source (cadr form)))
         (or (eq source 'load-file-name)
             (member source '((or load-file-name buffer-file-name)
                              (or load-file-name byte-compile-current-file)))))))

(defun qg-graph--load-name (head filename directory)
  "Return the checkout path spelled by FILENAME for HEAD."
  (when (qg-graph--relative-path-p filename)
    (let ((parts (qg-graph--path-parts filename (and (eq head 'load-file) directory))))
      (when (consp parts) (string-join parts "/")))))

(defun qg-graph--load-evidence (head filename directory)
  "Add filename evidence for the load FILENAME under HEAD at DIRECTORY."
  (when (stringp filename)
    (qg-graph--file-evidence (qg-graph--load-name head filename directory)
                             (eq head 'load) t)))

(defun qg-graph--absolute-path-p (path)
  "Return whether PATH is an absolute filename string."
  (and (stringp path) (file-name-absolute-p path)))

(defun qg-graph--expanded-directory-p (form)
  "Return whether FORM expands the directory of this file."
  (and (eq (car-safe form) 'expand-file-name)
       (eq (proper-list-p form) 3)
       (qg-graph--file-directory-p (nth 2 form))))

(defun qg-graph--expanded-base (form directory)
  "Return the base directory for `expand-file-name' FORM at DIRECTORY."
  (let ((path (cadr form)))
    (cond ((qg-graph--relative-path-p path) (qg-graph--path-parts path directory))
          ((qg-graph--absolute-path-p path) 'absolute)
          (t 'computed))))

(defun qg-graph--load-base (form directory)
  "Resolve the base directory expression FORM at DIRECTORY."
  (cond ((qg-graph--file-directory-p form) directory)
        ((qg-graph--expanded-directory-p form) (qg-graph--expanded-base form directory))
        ((qg-graph--absolute-path-p form) 'absolute)
        (t 'computed)))

(defun qg-graph--load-base-definition (form head bases directory)
  "Record load base for definition form FORM with HEAD in BASES at DIRECTORY."
  (when (and (symbolp (cadr form)) (qg-elisp-list-definition head form))
    (let ((name (bare-symbol (cadr form))))
      (puthash name
               (if (eq (gethash name bases 'absent) 'absent)
                   (qg-graph--load-base (car-safe (cddr form)) directory)
                 'computed)
               bases))))

(defun qg-graph--load-base-assignment (form bases)
  "Mark variables assigned by setq-like FORM in BASES as computed."
  (let ((pairs (cdr-safe form)))
    (while (consp pairs)
      (when (symbolp (car pairs))
        (puthash (bare-symbol (car pairs)) 'computed bases))
      (setq pairs (cdr-safe (cdr-safe pairs))))))

(defun qg-graph--load-bases (forms directory)
  "Map each variable declared in FORMS to its load base at DIRECTORY."
  (let ((bases (make-hash-table :test 'eq)))
    (dolist (form forms)
      (when (proper-list-p form)
        (let ((head (car form)))
          (cond ((memq head qg-graph--base-definition-heads)
                 (qg-graph--load-base-definition form head bases directory))
                ((memq head qg-graph--base-assignment-heads)
                 (qg-graph--load-base-assignment form bases))))))
    bases))

(defun qg-graph--provider-row (form)
  "Return the provided feature of FORM when it is a supported provide form."
  (when (and (eq (car-safe form) 'provide) (memq (proper-list-p form) '(2 3)))
    (let ((row (qg-graph--provide form 1 "" (length form))))
      (when (eq (car row) 'provide) (nth 2 row)))))

(defun qg-graph--base-providers (forms path providers)
  "Record the feature PROVIDERS provided by FORMS in PATH."
  (while (consp forms)
    (let ((feature (qg-graph--provider-row (pop forms))))
      (when feature
        (cl-pushnew path (gethash feature providers) :test #'equal)))))

(defun qg-graph--require-form-p (form)
  "Return whether FORM is a plain require without a filename."
  (and (eq (car-safe form) 'require)
       (memq (proper-list-p form) qg-graph--require-lengths)
       (null (nth 2 form))))

(defun qg-graph--unique-provider (files seen)
  "Return the single unseen provider from FILES and SEEN, or nil."
  (let ((provider (car files)))
    (when (and files (null (cdr files)) provider (not (member provider seen)))
      provider)))

(defun qg-graph--required-provider (form providers seen)
  "Return the unique unseen provider named by require FORM in PROVIDERS and SEEN."
  (let* ((operand (cadr form))
         (feature (qg-graph--feature operand))
         (files (gethash feature providers)))
    (unless (qg-graph--feature-problem operand feature)
      (qg-graph--unique-provider files seen))))

(defun qg-graph--imported-base (base name visible)
  "Merge BASE for NAME into VISIBLE unless already present."
  (puthash name (if (eq (gethash name visible 'absent) 'absent) base 'ambiguous) visible))

(defun qg-graph--imported-bases (forms path definitions providers)
  "Include load bases from features required by FORMS along PATH.
DEFINITIONS and PROVIDERS supply the available declarations."
  (let ((visible (copy-hash-table (gethash path definitions)))
        (seen (list path)))
    (dolist (form forms)
      (when (qg-graph--require-form-p form)
        (let ((provider (qg-graph--required-provider form providers seen)))
          (when provider
            (push provider seen)
            (maphash (lambda (name base) (qg-graph--imported-base base name visible))
                     (gethash provider definitions))))))
    visible))

(defun qg-graph--base-problem (base)
  "Return the description of an unusable expanded load BASE, or nil."
  (cond ((eq base 'escape) "expanded load base escapes the checkout")
        ((eq base 'absolute) "expanded load base is not checkout-relative")
        ((eq base 'ambiguous) "ambiguous expanded load base")
        ((eq base 'computed) "computed expanded load base")))

(defun qg-graph--expanded-form-p (filename)
  "Return whether FILENAME is an `expand-file-name' call with a string literal."
  (and (eq (proper-list-p filename) 3)
       (stringp (car-safe (cdr filename)))))

(defun qg-graph--expanded-base-value (filename bases)
  "Return the base value for expanded load FILENAME under BASES."
  (let ((variable (car-safe (cdr-safe (cdr filename)))))
    (if (and (symbolp variable) (not (memq variable qg-graph--bound-variables)))
        (gethash (bare-symbol variable) bases 'computed)
      'computed)))

(defun qg-graph--expanded-literal-p (literal)
  "Return whether expanded load LITERAL is a checkout-relative path."
  (and (qg-graph--relative-path-p literal)
       (not (member (car (last (split-string literal "/"))) '("" "." "..")))))

(defun qg-graph--expanded-parts-result (literal base)
  "Return the path parts for expanded load LITERAL under BASE."
  (let ((parts (qg-graph--path-parts literal base)))
    (cond ((eq parts 'escape) "expanded load filename escapes the checkout")
          ((consp parts) parts)
          (t "unusable expanded load filename"))))

(defun qg-graph--expanded-load (filename bases)
  "Resolve an expanded FILENAME expression against BASES."
  (let* ((literal (car-safe (cdr filename)))
         (base (qg-graph--expanded-base-value filename bases))
         (problem (qg-graph--base-problem base)))
    (cond ((not (qg-graph--expanded-form-p filename))
           "computed expanded load filename")
          (problem problem)
          ((not (qg-graph--expanded-literal-p literal))
           "unusable expanded load filename")
          (t (qg-graph--expanded-parts-result literal base)))))

(defun qg-graph--load-arguments-p (no-suffix must-suffix)
  "Return whether NO-SUFFIX and MUST-SUFFIX are supported load flags."
  (and (memq no-suffix '(nil t)) (memq must-suffix '(nil t))))

(defun qg-graph--expanded-parts (filename bases)
  "Return expanded path parts for FILENAME under BASES, or nil."
  (when (eq (car-safe filename) 'expand-file-name)
    (qg-graph--expanded-load filename bases)))

(defun qg-graph--load-name-result (parts filename head directory)
  "Return the checkout name for PARTS or FILENAME under HEAD at DIRECTORY."
  (if (consp parts)
      (string-join parts "/")
    (qg-graph--load-name head filename directory)))

(defun qg-graph--load-lookup (name head filename directory file-call no-suffix must-suffix)
  "Return lookup evidence for a load of NAME, FILENAME under HEAD at DIRECTORY."
  (if name
      (qg-graph--file-evidence name (and (not file-call) (not (eq no-suffix t)))
                               (or (not (eq must-suffix t))
                                   (string-suffix-p ".el" name)))
    (qg-graph--load-evidence head filename directory)))

(defun qg-graph--load-problem (name parts no-suffix must-suffix head)
  "Return the load problem for NAME, PARTS and HEAD, or nil.
NO-SUFFIX and MUST-SUFFIX supply the load flags."
  (cond ((not (qg-graph--load-arguments-p no-suffix must-suffix))
         "load with unsupported arguments")
        ((not name)
         (if (stringp parts) parts (format "%s with an unusable filename" head)))))

(defun qg-graph--load (form line head operand role directory bases)
  "Describe load FORM at LINE using HEAD, OPERAND, ROLE, DIRECTORY and BASES."
  (let* ((file-call (eq head 'load-file))
         (filename (cadr form))
         (no-suffix (nth 4 form))
         (must-suffix (nth 5 form))
         (parts (qg-graph--expanded-parts filename bases))
         (name (qg-graph--load-name-result parts filename head directory))
         (lookup (qg-graph--load-lookup
                  name head filename directory file-call no-suffix must-suffix))
         (problem (qg-graph--load-problem name parts no-suffix must-suffix head)))
    (if problem
        (qg-graph--outside line head operand problem lookup)
      (qg-graph--deferred
       (qg-graph--filename-lookup line head operand (if (stringp filename) filename name) name
                                  (not (or file-call no-suffix)) must-suffix)
       role))))

(defun qg-graph--unresolved-evidence (form head directory)
  "Collect evidence for a load or require FORM at HEAD in DIRECTORY."
  (let ((operand (car-safe (cdr-safe form))))
    (pcase head
      ('require
       (let ((feature (qg-graph--feature operand))
             (filename (car-safe (cdr-safe (cdr-safe form)))))
         (append (qg-graph--feature-evidence feature (qg-graph--feature-problem operand feature))
                 (when (stringp filename)
                   (qg-graph--file-evidence
                    (and (qg-graph--canonical-filename-p filename) filename) t t)))))
      ((or 'load 'load-file) (qg-graph--load-evidence head operand directory)))))

(defun qg-graph--declaration-arity (head)
  "Return the maximum arity accepted for declaration HEAD."
  (cdr (assq head qg-graph--declaration-arity-limits)))

(defun qg-graph--expanded-load-form-p (form head)
  "Return whether FORM is an expanded load for HEAD."
  (and (memq head '(load load-file))
       (eq (car-safe (car-safe (cdr form))) 'expand-file-name)))

(defun qg-graph--role-p (head role)
  "Return whether ROLE is supported for declaration HEAD."
  (if (eq head 'provide) (eq role 'provider) (eq role 'dependency)))

(defun qg-graph--declaration-context-p (head role expanded-load)
  "Return whether HEAD, ROLE and EXPANDED-LOAD form a supported context."
  (or (eq role 'top)
      (and (eq role 'deferred) (or (eq head 'require) expanded-load))
      (qg-graph--role-p head role)))

(defun qg-graph--declaration-problem (head role expanded-load arity)
  "Return the declaration problem for HEAD, ROLE and EXPANDED-LOAD, or nil.
ARITY supplies the proper list length of the declaration form."
  (cond ((not (qg-graph--declaration-context-p head role expanded-load))
         "in an unsupported evaluation context")
        ((not (and arity (<= 2 arity (or (qg-graph--declaration-arity head) 0))))
         "with unsupported arguments")))

(defun qg-graph--declaration (form head role directory bases)
  "Describe declaration FORM at HEAD, ROLE, DIRECTORY and BASES."
  (let* ((line (qg-graph--head-line form))
         (operand (qg-graph--operand (car-safe (cdr form))))
         (arity (proper-list-p form))
         (expanded-load (qg-graph--expanded-load-form-p form head))
         (problem (qg-graph--declaration-problem
                   head role expanded-load arity)))
    (cond (problem (qg-graph--outside line head operand (format "%s %s" head problem)
                                      (qg-graph--unresolved-evidence form head directory)))
          ((eq head 'provide) (qg-graph--provide form line operand arity))
          ((eq head 'require) (qg-graph--require form line operand role))
          (t (qg-graph--load form line head operand role directory bases)))))

(defun qg-graph--template-unquote-p (form)
  "Return whether FORM is a comma or comma-at unquote expression."
  (memq (car-safe form) (list (intern ",") (intern ",@"))))

(defun qg-graph--template-unquote (form depth visit role)
  "Visit or recurse into unquote FORM at DEPTH for ROLE with VISIT."
  (let ((operand (car-safe (cdr form))))
    (if (= depth 1)
        (funcall visit operand role)
      (qg-graph--walk-template operand (1- depth) visit role))))

(defun qg-graph--walk-template (form depth visit role)
  "Visit unquoted parts of template FORM at DEPTH for ROLE with VISIT."
  (let ((pending (list (cons form depth)))
        (seen (make-hash-table :test 'eq)))
    (while pending
      (let* ((task (pop pending))
             (current (car task))
             (at (cdr task)))
        (cond
         ((eq (car-safe current) (intern "`"))
          (push (cons (car-safe (cdr-safe current)) (1+ at)) pending))
         ((qg-graph--template-unquote-p current)
          (let ((operand (car-safe (cdr-safe current))))
            (if (= at 1)
                (funcall visit operand role)
              (push (cons operand (1- at)) pending))))
         ((consp current)
          (unless (gethash current seen)
            (puthash current t seen)
            (push (cons (cdr current) at) pending)
            (push (cons (car current) at) pending)))
         ((vectorp current)
          (unless (gethash current seen)
            (puthash current t seen)
            (dolist (part (reverse (append current nil)))
              (push (cons part at) pending)))))))))

(defun qg-graph--tail (form count)
  "Return FORM without its first COUNT elements."
  (dotimes (_ count)
    (setq form (cdr-safe form)))
  form)

(defun qg-graph--function-site (kind name position)
  "Record a function definition or call site of KIND, NAME at POSITION."
  (when (and (symbol-with-pos-p name) (symbol-with-pos-p position)
             (eq (bare-symbol name) (intern-soft name)))
    (list (cons 'kind kind) (cons 'name (symbol-name name))
          (cons 'line (line-number-at-pos (symbol-with-pos-pos position))))))

(defun qg-graph--call-name (form)
  "Return the callable symbol targeted by call FORM."
  (let ((head (car form)) (operand (cadr form)))
    (if (memq head '(funcall apply))
        (and (memq (car-safe operand) '(quote function)) (cadr operand))
      head)))

(defun qg-graph--launch-row (form name)
  "Describe a process launch call for NAME and FORM."
  (let ((reason "Emacs Lisp process launches do not resolve a repository script path")
        (head (symbol-name (bare-symbol name))))
    (list (cons 'kind "launch") (cons 'line (qg-graph--head-line form))
          (cons 'operand head) (cons 'reason reason)
          (cons 'message (format "unresolved launch %s: %s" head reason)))))

(defun qg-graph--deferred-role (role)
  "Return ROLE when it propagates deferred evaluation, else nil."
  (and (memq role '(deferred calls)) role))

(defun qg-graph--deferred-body-role (role)
  "Return ROLE for the call role, otherwise the deferred evaluation role."
  (if (eq role 'calls) role 'deferred))

(defun qg-graph--head-name (form)
  "Return the bare symbol heading FORM, or nil."
  (let ((head (car-safe form)))
    (and (symbolp head) (bare-symbol head))))

(defun qg-graph--visit-body (forms role)
  "Visit each form in FORMS with evaluation ROLE."
  (dolist (form (qg-elisp-walk-elements forms))
    (qg-graph--visit form role)))

(defun qg-graph--call-record (form name)
  "Record launch and call site rows for NAME in call FORM."
  (when (qg-launchers-row (bare-symbol name))
    (push (qg-graph--launch-row form name) qg-graph--rows))
  (push (qg-graph--function-site "call" name (car form)) qg-graph--rows))

(defun qg-graph--callable-name-p (name)
  "Return whether NAME names a callable symbol outside local functions."
  (and (symbolp name)
       (not (memq (bare-symbol name) qg-graph--local-functions))))

(defun qg-graph--visit-call (form)
  "Record call form FORM and visit its arguments."
  (when (proper-list-p form)
    (let ((name (qg-graph--call-name form)))
      (when (qg-graph--callable-name-p name)
        (qg-graph--call-record form name))))
  (qg-graph--visit-body (cdr form) 'calls))

(defun qg-graph--visit-skip (_form _head _role)
  "Skip form FORM headed by HEAD with ROLE without collecting rows."
  nil)

(defun qg-graph--visit-declaration (form head role)
  "Visit dependency declaration FORM headed by HEAD with ROLE."
  (unless (eq role 'calls)
    (push (qg-graph--declaration
           form head role qg-graph--directory qg-graph--file-load-bases)
          qg-graph--rows))
  (qg-graph--visit-body (cdr form) (qg-graph--deferred-role role)))

(defun qg-graph--visit-let-entry (entry sequential deferred)
  "Visit binding ENTRY, updating bound variables when SEQUENTIAL.
Return the bound variable name from ENTRY, and visit it with DEFERRED role."
  (let ((name (if (consp entry) (car entry) entry)))
    (qg-graph--visit (car-safe (cdr-safe entry)) deferred)
    (when sequential
      (push name qg-graph--bound-variables))
    name))

(defun qg-graph--visit-let (form head role)
  "Visit binding form FORM headed by HEAD with ROLE."
  (let ((entries (car-safe (cdr form)))
        (qg-graph--bound-variables qg-graph--bound-variables)
        (sequential (eq (qg-elisp-list-binding-order head) 'sequential))
        (deferred (qg-graph--deferred-role role))
        names)
    (dolist (entry (qg-elisp-walk-elements entries))
      (push (qg-graph--visit-let-entry entry sequential deferred) names))
    (setq qg-graph--bound-variables (append names qg-graph--bound-variables))
    (qg-graph--visit-body (qg-graph--tail form 2) deferred)))

(defun qg-graph--definition-body-role (head role)
  "Return the body evaluation role for definition HEAD with ROLE."
  (if (and (not (eq role 'calls)) (memq head qg-vocabulary-deferred-definition-heads))
      'deferred 'calls))

(defun qg-graph--visit-definition (form head role)
  "Visit function definition FORM headed by HEAD with ROLE."
  (let ((name (car-safe (cdr form))))
    (push (qg-graph--function-site "definition" name name) qg-graph--rows))
  (let* ((arguments (car-safe (qg-graph--tail form 2)))
         (qg-graph--bound-variables
          (append (and (proper-list-p arguments) arguments) qg-graph--bound-variables)))
    (qg-graph--visit-body (qg-graph--tail form 3)
                          (qg-graph--definition-body-role head role))))

(defun qg-graph--visit-lambda (form _head role)
  "Visit lambda FORM headed by HEAD with ROLE."
  (let* ((arguments (car-safe (cdr form)))
         (qg-graph--bound-variables
          (append (and (proper-list-p arguments) arguments) qg-graph--bound-variables)))
    (qg-graph--visit-body (qg-graph--tail form 2) (qg-graph--deferred-body-role role))))

(defun qg-graph--visit-with-eval (form _head role)
  "Visit `with-eval-after-load' FORM headed by HEAD with ROLE."
  (qg-graph--visit-body (qg-graph--tail form 2) (qg-graph--deferred-body-role role)))

(defun qg-graph--record-local-functions (bindings)
  "Record each positioned function name from BINDINGS."
  (dolist (binding (qg-elisp-walk-elements bindings))
    (let ((name (car-safe binding)))
      (when (symbol-with-pos-p name)
        (push (bare-symbol name) qg-graph--local-functions)))))

(defun qg-graph--visit-local-bodies (bindings)
  "Visit each local function body in BINDINGS."
  (dolist (binding (qg-elisp-walk-elements bindings))
    (qg-graph--visit-body (qg-graph--tail binding 2) 'calls)))

(defun qg-graph--visit-flet (form _head _role)
  "Visit local function form FORM headed by HEAD with ROLE."
  (let ((qg-graph--local-functions qg-graph--local-functions))
    (let ((bindings (car-safe (cdr form))))
      (qg-graph--record-local-functions bindings)
      (qg-graph--visit-local-bodies (car-safe (cdr form))))
    (qg-graph--visit-body (qg-graph--tail form 2) 'calls)))

(defun qg-graph--visit-function (form _head role)
  "Visit function quote FORM headed by HEAD with ROLE."
  (let ((function (car-safe (cdr form))))
    (when (eq (qg-elisp-list-body-reader (car-safe function)) 'cddr)
      (qg-graph--visit function (qg-graph--deferred-role role)))))

(defun qg-graph--visit-handlers (handlers role)
  "Visit each condition handler body in HANDLERS with ROLE."
  (dolist (handler (qg-elisp-walk-elements handlers))
    (qg-graph--visit-body (cdr-safe handler) role)))

(defun qg-graph--visit-condition (form _head role)
  "Visit `condition-case' FORM headed by HEAD with ROLE."
  (let ((deferred (qg-graph--deferred-role role)))
    (qg-graph--visit (car-safe (qg-graph--tail form 2)) deferred)
    (let ((handlers (qg-graph--tail form 3))
          (qg-graph--bound-variables
           (cons (car-safe (cdr form)) qg-graph--bound-variables)))
      (qg-graph--visit-handlers handlers deferred))))

(defun qg-graph--visit-cond (form _head role)
  "Visit cond FORM headed by HEAD with ROLE."
  (let ((clauses (cdr form))
        (deferred (qg-graph--deferred-role role)))
    (dolist (clause (qg-elisp-walk-elements clauses))
      (qg-graph--visit-body clause deferred))))

(defun qg-graph--visit-case-clauses (clauses role)
  "Visit each path CLAUSE body in CLAUSES with ROLE."
  (dolist (clause (qg-elisp-walk-elements clauses))
    (qg-graph--visit-body (cdr-safe clause) role)))

(defun qg-graph--visit-case (form _head _role)
  "Visit pattern case FORM headed by HEAD with ROLE."
  (qg-graph--visit (car-safe (cdr form)) 'calls)
  (qg-graph--visit-case-clauses (qg-graph--tail form 2) 'calls))

(defun qg-graph--visit-scoped (form head role)
  "Visit FORM headed by HEAD with ROLE."
  (let ((deferred (qg-graph--deferred-role role)))
    (qg-graph--visit-body
     (cdr form)
     (if (eq role 'top)
         (if (eq head 'progn) 'provider 'dependency)
       deferred))))

(defun qg-graph--visit-fallback (form role)
  "Visit FORM with ROLE when no head handler matches."
  (let ((deferred (qg-graph--deferred-role role)))
    (cond ((eq (car-safe form) (intern "`"))
           (qg-graph--walk-template (car-safe (cdr form)) 1 #'qg-graph--visit deferred))
          ((consp form) (qg-graph--visit-call form)))))

(defun qg-graph--visit-handler (head)
  "Return the walker handler for form HEAD, or nil."
  (car (cl-find-if (lambda (entry) (memq head (cdr entry))) qg-graph--visitors)))

(defun qg-graph--process-task (form role)
  "Dispatch one graph task for FORM with evaluation ROLE."
  (let* ((head (qg-graph--head-name form))
         (handler (qg-graph--visit-handler head)))
    (if handler
        (funcall handler form head role)
      (qg-graph--visit-fallback form role))))

(defun qg-graph--run-tasks (tasks)
  "Run graph TASKS in order without using the Lisp stack."
  (let ((qg-graph--engine-active t)
        (qg-graph--engine-pending nil)
        (qg-graph--children nil))
    (dolist (task (reverse tasks))
      (push task qg-graph--engine-pending))
    (while qg-graph--engine-pending
      (pcase-let* ((`(,form ,role ,bound ,local)
                    (pop qg-graph--engine-pending)))
        (let ((qg-graph--bound-variables bound)
              (qg-graph--local-functions local)
              (qg-graph--children nil))
          (qg-graph--process-task form role)
          (dolist (child qg-graph--children)
            (push child qg-graph--engine-pending)))))))

(defun qg-graph--visit (form role)
  "Visit one Lisp FORM with evaluation ROLE."
  (let ((task (list form role qg-graph--bound-variables qg-graph--local-functions)))
    (if qg-graph--engine-active
        (push task qg-graph--children)
      (qg-graph--run-tasks (list task)))))

(defun qg-graph--walk (forms path)
  "Walk top-level FORMS to collect dependency rows for PATH."
  (let ((qg-graph--directory (butlast (split-string path "/" t)))
        (qg-graph--bound-variables nil)
        (qg-graph--local-functions nil)
        (qg-graph--rows nil))
    (qg-graph--visit-body forms 'top)
    (nreverse qg-graph--rows)))

(defun qg-graph--protocol (row)
  "Normalize protocol ROW into its reported JSON shape."
  (pcase row
    (`(reader-error ,line ,stage ,description . ,_)
     (list (cons 'kind "reader-error") (cons 'line line) (cons 'stage stage)
           (cons 'message (format "%s is outside the extractor" description))))
    (`(provide ,line ,feature t)
     (list (cons 'kind "provider") (cons 'line line) (cons 'feature (symbol-name feature))
           (cons 'feature-key (qg-graph--feature-key feature))))
    (`(provide ,line ,feature nil)
     (list (cons 'kind "binding") (cons 'line line)
           (cons 'feature-key (qg-graph--feature-key feature))))
    (_ row)))

(defun qg-graph--base-provider-progns (forms path providers)
  "Record providers in PROVIDERS from top-level progn forms.
FORMS and PATH supply the source forms and their file path."
  (dolist (form forms)
    (when (eq (car-safe form) 'progn)
      (qg-graph--base-providers (cdr form) path providers))))

(defun qg-graph--read-file (path results definitions providers)
  "Read source PATH into RESULTS and collect load bases.
DEFINITIONS and PROVIDERS receive the load base and provider tables."
  (let ((input (qg-elisp-list-read-file path)))
    (puthash path input results)
    (when (stringp (car input))
      (let ((forms (cadr input)) (symbols-with-pos-enabled t))
        (puthash path (qg-graph--load-bases forms (butlast (split-string path "/" t)))
                 definitions)
        (qg-graph--base-providers forms path providers)
        (qg-graph--base-provider-progns forms path providers)))))

(defun qg-graph--walk-source (path input definitions providers)
  "Walk source PATH using INPUT, DEFINITIONS and PROVIDERS."
  (if (stringp (car input))
      (qg-elisp-list-at-source
       (car input)
       (lambda ()
         (let ((qg-graph--file-load-bases
                (qg-graph--imported-bases (cadr input) path definitions providers)))
           (qg-graph--walk (cadr input) path))))
    input))

(defun qg-graph--record-walk (path results definitions providers)
  "Walk PATH from RESULTS using DEFINITIONS and PROVIDERS.
Store its rows back into RESULTS."
  (let* ((input (gethash path results))
         (rows (qg-graph--walk-source path input definitions providers)))
    (puthash path (vconcat (delq nil (mapcar #'qg-graph--protocol rows))) results)))

(defun qg-graph--main ()
  "Write one module graph report for the source files in the batch manifest."
  (let* ((inputs (qg-elisp-list-manifest :object-type 'alist))
         (report (pop command-line-args-left))
         (paths (alist-get 'sources inputs))
         (results (make-hash-table :test 'equal))
         (definitions (make-hash-table :test 'equal))
         (providers (make-hash-table :test 'eq)))
    (dolist (path paths)
      (qg-graph--read-file path results definitions providers))
    (dolist (path paths)
      (qg-graph--record-walk path results definitions providers))
    (let ((coding-system-for-write 'utf-8-unix))
      (with-temp-file report
        (insert (json-encode results))))))

(provide 'qg-graph)
;;; qg-graph.el ends here
