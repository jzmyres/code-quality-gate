;;; qg-elisp-mask.el --- Read positioned forms and mask transparent progns  -*- lexical-binding: t; -*-
;;; Commentary:
;;; Code:

(require 'cl-lib)

(defconst qg-elisp-mask--prefix-heads
  `((quote . quote) (backquote . ,(intern "`")) (comma . ,(intern ","))
    (comma-at . ,(intern ",@")) (function . function))
  "Reader prefixes and the symbol their forms begin with.")

(defvar-local qg-elisp-mask--starts nil
  "Map each indexed form start position to its node.")

(defvar-local qg-elisp-mask--forms nil
  "Map each indexed form object to its node.")

(defvar-local qg-elisp-mask--heads nil
  "Map each definition head position to its enclosing list node.")

(defvar-local qg-elisp-mask--roots nil
  "Top-level nodes of the indexed current buffer.")

(defun qg-elisp-mask-text (start end)
  "Blank START through END while preserving positions and line breaks."
  (let ((text (buffer-substring-no-properties start end)))
    (goto-char start)
    (delete-region start end)
    (insert (replace-regexp-in-string "[^\n]" " " text))))

(defun qg-elisp-mask--node (form start end kind children)
  "Return a reader node for FORM from START to END with KIND and CHILDREN."
  (list form start end kind children))

(defun qg-elisp-mask--frame (kind start extra)
  "Return a parse frame for KIND beginning at START with EXTRA."
  (vector kind start extra nil nil nil nil nil))

(defun qg-elisp-mask--skip-trivia ()
  "Advance over whitespace, comments and an initial shebang."
  (let ((moving t))
    (while moving
      (skip-chars-forward " \t\r\n\f\v")
      (cond
       ((and (= (point) (point-min)) (looking-at-p "#!"))
        (forward-line 1))
       ((eq (char-after) ?\;)
        (forward-line 1))
       (t (setq moving nil))))))

(defun qg-elisp-mask--delimiter-p (character)
  "Return whether CHARACTER can follow a standalone dot."
  (or (null character)
      (memq character '(?\s ?\t ?\n ?\r ?\f ?\v ?\; ?\( ?\) ?\[ ?\] ?\" ?\' ?\` ?,))))

(defun qg-elisp-mask--dot-p ()
  "Return whether the dot at point is a dotted-list separator."
  (and (eq (char-after) ?.)
       (qg-elisp-mask--delimiter-p (char-after (1+ (point))))))

(defun qg-elisp-mask--prefix ()
  "Return the reader prefix at point as (KIND . LENGTH), or nil."
  (pcase (char-after)
    (?' '(quote . 1))
    (?\` '(backquote . 1))
    (?, (if (eq (char-after (1+ (point))) ?@) '(comma-at . 2) '(comma . 1)))
    (?# (when (eq (char-after (1+ (point))) ?') '(function . 2)))))

(defun qg-elisp-mask--label ()
  "Return the numbered reader label at point as (NUMBER KIND LENGTH), or nil."
  (when (and (eq (char-after) ?#)
             (let ((next (char-after (1+ (point)))))
               (and next (>= next ?0) (<= next ?9))))
    (save-excursion
      (let ((start (point)))
        (forward-char 1)
        (while (let ((next (char-after)))
                 (and next (>= next ?0) (<= next ?9)))
          (forward-char 1))
        (let ((marker (char-after)))
          (when (memq marker '(?= ?#))
            (forward-char 1)
            (list (string-to-number (buffer-substring-no-properties (1+ start) (1- (point))))
                  (if (eq marker ?=) 'define 'reference)
                  (- (point) start))))))))

(defun qg-elisp-mask--atom (start)
  "Read an atomic node beginning at START from the current buffer."
  (let ((read-circle t))
    (let ((form (read-positioning-symbols (current-buffer))))
      (qg-elisp-mask--node form start (point) 'atom nil))))

(defun qg-elisp-mask--add-item (frame node)
  "Add child NODE to list or vector FRAME."
  (let ((items (aref frame 3)))
    (when (eq (aref frame 0) 'list)
      (let ((cell (cons (car node) nil)))
        (if (null items)
            (progn
              (setcar (aref frame 4) (car node))
              (aset frame 5 (aref frame 4)))
          (setcdr (aref frame 5) cell)
          (aset frame 5 cell))))
    (aset frame 3 (cons node items))))

(defun qg-elisp-mask--list-tail (frame node)
  "Set child NODE as the dotted tail of list FRAME."
  (when (null (aref frame 3))
    (signal 'invalid-read-syntax (list ".")))
  (setcdr (aref frame 5) (car node))
  (aset frame 7 node))

(defun qg-elisp-mask--close-frame (frame end)
  "Return the node completed from FRAME at END."
  (let* ((kind (aref frame 0))
         (start (aref frame 1))
         (children (nreverse (aref frame 3)))
         (tail (aref frame 7)))
    (pcase kind
      ('list
       (if tail
           (qg-elisp-mask--node (aref frame 4) start end 'dotted
                                (append children (list tail)))
         (qg-elisp-mask--node (and children (aref frame 4)) start end 'list children)))
      ('vector
       (qg-elisp-mask--node (vconcat (mapcar #'car children)) start end 'vector children)))))

(defun qg-elisp-mask--wrap-prefix (frame child labels)
  "Wrap CHILD in prefix FRAME and record LABELS for a numbered definition."
  (let ((extra (aref frame 2))
        (start (aref frame 1)))
    (if (and (consp extra) (eq (car extra) 'label))
        (progn
          (puthash (cdr extra) (car child) labels)
          (qg-elisp-mask--node (car child) start (nth 2 child) 'label (list child)))
      (qg-elisp-mask--node
       (list (cdr (assq extra qg-elisp-mask--prefix-heads)) (car child))
       start (nth 2 child) 'prefix (list child)))))

(defun qg-elisp-mask--register-label (frame value labels)
  "Register numbered prefix FRAME with VALUE in LABELS."
  (when (and frame (eq (aref frame 0) 'prefix))
    (let ((extra (aref frame 2)))
      (when (and (consp extra) (eq (car extra) 'label))
        (puthash (cdr extra) value labels)))))

(defun qg-elisp-mask--start-token (stack labels)
  "Start the token at point on STACK with LABELS and return a node when atomic."
  (let* ((start (point))
         (prefix (qg-elisp-mask--prefix))
         (label (and (not prefix) (qg-elisp-mask--label))))
    (cond
     ((eq (char-after) ?\()
      (forward-char 1)
      (let* ((cell (cons nil nil))
             (frame (qg-elisp-mask--frame 'list start nil)))
        (aset frame 4 cell)
        (aset frame 5 cell)
        (qg-elisp-mask--register-label (car stack) cell labels)
        frame))
     ((eq (char-after) ?\[)
      (forward-char 1)
      (qg-elisp-mask--frame 'vector start nil))
     (prefix
      (forward-char (cdr prefix))
      (qg-elisp-mask--frame 'prefix start (car prefix)))
     (label
      (pcase-let ((`(,number ,kind ,length) label))
        (forward-char length)
        (if (eq kind 'define)
            (qg-elisp-mask--frame 'prefix start (cons 'label number))
          (let ((value (gethash number labels 'missing)))
            (when (eq value 'missing)
              (signal 'invalid-read-syntax (list "#")))
            (qg-elisp-mask--node value start (point) 'reference nil)))))
     (t (qg-elisp-mask--atom start)))))

(defun qg-elisp-mask--parse-one ()
  "Read one complete form at point into a positioned node tree."
  (let ((stack nil)
        (labels (make-hash-table :test 'eql))
        (symbols-with-pos-enabled t)
        (read-circle t)
        (result nil)
        (done nil))
    (while (not done)
      (qg-elisp-mask--skip-trivia)
      (let ((top (car stack))
            (node nil))
        (cond
         ((eobp)
          (if stack
              (signal 'end-of-file nil)
            (setq done t)))
         ((and top (eq (aref top 0) 'list) (eq (char-after) ?\))
               (not (eq (aref top 6) 'dot)))
          (pop stack)
          (forward-char 1)
          (setq node (qg-elisp-mask--close-frame top (point))))
         ((and top (eq (aref top 0) 'vector) (eq (char-after) ?\]))
          (pop stack)
          (forward-char 1)
          (setq node (qg-elisp-mask--close-frame top (point))))
         ((and top (eq (aref top 0) 'list) (eq (aref top 6) 'dot))
          (let ((token (qg-elisp-mask--start-token stack labels)))
            (if (vectorp token) (push token stack) (setq node token))))
         ((and top (eq (aref top 0) 'list) (aref top 6) (not (eq (char-after) ?\))))
          (signal 'invalid-read-syntax (list ".")))
         ((and top (eq (aref top 0) 'list) (null (aref top 6))
               (qg-elisp-mask--dot-p))
          (forward-char 1)
          (aset top 6 'dot))
         (t
          (let ((token (qg-elisp-mask--start-token stack labels)))
            (if (vectorp token) (push token stack) (setq node token)))))
        (while node
          (while (and stack (eq (aref (car stack) 0) 'prefix))
            (let ((frame (pop stack)))
              (setq node (qg-elisp-mask--wrap-prefix frame node labels))))
          (if (null stack)
              (setq result node node nil done t)
            (let ((frame (car stack)))
              (if (eq (aref frame 6) 'dot)
                  (progn
                    (qg-elisp-mask--list-tail frame node)
                    (aset frame 6 'done))
                (qg-elisp-mask--add-item frame node))
              (setq node nil))))))
    result))

(defun qg-elisp-mask--parse-roots ()
  "Read all top-level forms in the current buffer into nodes."
  (save-excursion
    (goto-char (point-min))
    (let (roots)
      (while (progn (qg-elisp-mask--skip-trivia) (not (eobp)))
        (push (qg-elisp-mask--parse-one) roots))
      (nreverse roots))))

(defun qg-elisp-mask--index (roots)
  "Index ROOTS and their descendants in the current buffer."
  (let ((starts (make-hash-table :test 'eql))
        (forms (make-hash-table :test 'eq))
        (heads (make-hash-table :test 'eql))
        (pending roots))
    (while pending
      (let* ((node (pop pending))
             (form (nth 0 node))
             (children (nth 4 node))
             (first (car children)))
        (puthash (nth 1 node) node starts)
        (when (and form (not (symbolp form)))
          (unless (gethash form forms)
            (puthash form node forms)))
        (when (and first (memq (nth 3 node) '(list dotted)))
          (puthash (nth 1 first) node heads)
          (when (symbol-with-pos-p (nth 0 first))
            (puthash (symbol-with-pos-pos (nth 0 first)) node heads)))
        (dolist (child (reverse children))
          (push child pending))))
    (setq-local qg-elisp-mask--starts starts
                qg-elisp-mask--forms forms
                qg-elisp-mask--heads heads
                qg-elisp-mask--roots roots)))

(defun qg-elisp-mask-parse ()
  "Read the current buffer into positioned nodes and install the node index."
  (qg-elisp-mask--index (qg-elisp-mask--parse-roots)))

(defun qg-elisp-mask--ensure ()
  "Install the node index for the current buffer when absent."
  (unless qg-elisp-mask--starts
    (qg-elisp-mask-parse)))

(defun qg-elisp-mask--mask-progn (node)
  "Blank the grouping delimiters of progn NODE."
  (let* ((children (nth 4 node))
         (head (car children))
         (start (nth 1 node))
         (end (nth 2 node)))
    (qg-elisp-mask-text start (1+ start))
    (qg-elisp-mask-text (nth 1 head) (nth 2 head))
    (qg-elisp-mask-text (1- end) end)))

(defun qg-elisp-mask--flatten (roots)
  "Mask top-level progn wrappers in ROOTS and return their flat forms."
  (let ((symbols-with-pos-enabled t)
        (pending roots)
        flat)
    (while pending
      (let* ((node (pop pending))
             (form (nth 0 node))
             (kind (nth 3 node)))
        (cond
         ((and (eq kind 'list) (eq (car-safe form) 'progn))
          (qg-elisp-mask--mask-progn node)
          (dolist (child (reverse (cdr (nth 4 node))))
            (push child pending)))
         (t (push form flat)))))
    (nreverse flat)))

(defun qg-elisp-mask-read ()
  "Return positioned top-level forms and blank their grouping delimiters."
  (let ((roots (qg-elisp-mask--parse-roots)))
    (qg-elisp-mask--index roots)
    (qg-elisp-mask--flatten roots)))

(defun qg-elisp-mask-node (position)
  "Return the indexed node beginning at POSITION, or nil."
  (qg-elisp-mask--ensure)
  (gethash position qg-elisp-mask--starts))

(defun qg-elisp-mask-node-at-point ()
  "Return the node beginning at or after point and advance past it."
  (qg-elisp-mask--ensure)
  (qg-elisp-mask--skip-trivia)
  (let ((node (gethash (point) qg-elisp-mask--starts)))
    (when node
      (goto-char (nth 2 node)))
    node))

(defun qg-elisp-mask-head-node (head)
  "Return the list node whose first element is positioned symbol HEAD."
  (qg-elisp-mask--ensure)
  (let ((position (if (symbol-with-pos-p head) (symbol-with-pos-pos head) head)))
    (and (integerp position) (gethash position qg-elisp-mask--heads))))

(defun qg-elisp-mask-form-span (form)
  "Return (START . END) for FORM in the current buffer, or nil."
  (qg-elisp-mask--ensure)
  (let* ((node (or (and form (not (symbolp form)) (gethash form qg-elisp-mask--forms))
                   (and (consp form) (symbol-with-pos-p (car form))
                        (gethash (symbol-with-pos-pos (car form)) qg-elisp-mask--heads)))))
    (when node (cons (nth 1 node) (nth 2 node)))))

(defun qg-elisp-mask-source-span (source)
  "Return (START . END) for positioned SOURCE in the current buffer, or nil."
  (let ((node (qg-elisp-mask-node (cdr source))))
    (when node (cons (nth 1 node) (nth 2 node)))))

(defun qg-elisp-mask-string-literals ()
  "Return string literal nodes in the current buffer as (STRING . START)."
  (qg-elisp-mask--ensure)
  (let ((pending qg-elisp-mask--roots)
        literals)
    (while pending
      (let* ((node (pop pending))
             (form (nth 0 node)))
        (when (stringp form)
          (push (cons form (nth 1 node)) literals))
        (dolist (child (reverse (nth 4 node)))
          (push child pending))))
    (nreverse literals)))

(provide 'qg-elisp-mask)
;;; qg-elisp-mask.el ends here
