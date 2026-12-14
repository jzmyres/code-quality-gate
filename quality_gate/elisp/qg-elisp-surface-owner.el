;;; qg-elisp-surface-owner.el --- Locate literal external surfaces  -*- lexical-binding: t; -*-
;;; Commentary:
;;; Code:

(require 'qg-elisp-list)
(require 'seq)

(declare-function qg-elisp-swallowed-read-manifest "qg-elisp-swallowed" (reader))
(declare-function qg-elisp-swallowed-binding-order "qg-elisp-swallowed" (head))

(defvar qg-elisp-surface-owner--paths nil
  "Positioned literal filenames visible in local bindings.")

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

(defun qg-elisp-surface-owner--bindings (arguments sequential)
  "Find rows in binding ARGUMENTS with SEQUENTIAL initializer evaluation."
  (let ((qg-elisp-surface-owner--paths qg-elisp-surface-owner--paths)
        new-paths rows)
    (dolist (binding (qg-elisp-list-positioned-parts (car arguments)))
      (let* ((parts (qg-elisp-list-positioned-parts binding))
             (name (if parts (caar parts) (car binding)))
             (initializer (cadr parts)))
        (setq rows (nconc rows (qg-elisp-surface-owner--walk initializer)))
        (when (symbolp name)
          (let ((entry (cons name (qg-elisp-surface-owner--path initializer))))
            (if sequential
                (push entry qg-elisp-surface-owner--paths)
              (push entry new-paths))))))
    (setq qg-elisp-surface-owner--paths (nconc new-paths qg-elisp-surface-owner--paths))
    (nconc rows (seq-mapcat #'qg-elisp-surface-owner--walk (cdr arguments)))))

(defconst qg-elisp-surface-owner--path-operands
  '((find-file-noselect . 0) (insert-file-contents . 0) (write-region . 2))
  "Filename argument positions in file operations, starting at zero.")

(defun qg-elisp-surface-owner--call (head arguments)
  "Report literal surfaces in the HEAD call with ARGUMENTS."
  (if-let* ((position (alist-get head qg-elisp-surface-owner--path-operands)))
      (qg-elisp-surface-owner--row "state path" (qg-elisp-surface-owner--path (nth position arguments)))
    (pcase head
      ((or 'call-process 'process-file)
       (qg-elisp-surface-owner--row
        "command" (car arguments)
        (qg-elisp-surface-owner--strings (cons (car arguments) (nthcdr 4 arguments)))))
      ('start-process
       (qg-elisp-surface-owner--row
        "command" (nth 2 arguments)
        (qg-elisp-surface-owner--strings (cons (nth 2 arguments) (nthcdr 3 arguments)))))
      ('make-process
       (let ((argv (qg-elisp-surface-owner--argv arguments)))
         (qg-elisp-surface-owner--row "command" (car argv) (cadr argv))))
      ('list (qg-elisp-surface-owner--evaluated-pairs arguments)))))

(defun qg-elisp-surface-owner--walk (source)
  "Find surface rows at SOURCE and in its executable forms."
  (let* ((parts (qg-elisp-list-positioned-parts source))
         (head (car-safe (car-safe source)))
         (binding-order (qg-elisp-swallowed-binding-order head))
         (arguments (cdr parts)))
    (cond
      (binding-order
       (qg-elisp-surface-owner--bindings arguments (eq binding-order 'sequential)))
      ((or (qg-elisp-list-quoted-p head) (eq head '\`))
       (qg-elisp-surface-owner--pairs (qg-elisp-list-positioned-parts (car arguments))))
      (t (nconc (qg-elisp-surface-owner--call head arguments)
                (seq-mapcat #'qg-elisp-surface-owner--walk
                            (if (consp head) parts arguments)))))))

(defun qg-elisp-surface-owner--rows (forms)
  "Return positioned surface rows for the reader's top-level FORMS."
  (delay-mode-hooks (emacs-lisp-mode))
  (goto-char (point-min))
  (let (qg-elisp-surface-owner--paths)
    (vconcat (seq-mapcat (lambda (form)
                          (qg-elisp-surface-owner--walk (qg-elisp-list-positioned-form form)))
                        forms))))

(defun qg-elisp-surface-owner--main ()
  "Report surfaces for the files in the batch reader manifest."
  (require 'qg-elisp-swallowed)
  (qg-elisp-swallowed-read-manifest #'qg-elisp-surface-owner--rows))

(provide 'qg-elisp-surface-owner)
;;; qg-elisp-surface-owner.el ends here
