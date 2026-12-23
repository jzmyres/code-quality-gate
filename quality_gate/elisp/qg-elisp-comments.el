;;; qg-elisp-comments.el --- Scan Emacs Lisp comments and section markers  -*- lexical-binding: t; -*-
;;; Commentary:
;;; Code:

(require 'json)
(require 'lisp-mnt)
(require 'qg-elisp-list)

(defun qg-elisp-comments--mask (start end)
  "Blank START through END while preserving positions and line breaks."
  (let ((text (buffer-substring-no-properties start end)))
    (goto-char start)
    (delete-region start end)
    (insert (replace-regexp-in-string "[^\n]" " " text))))

(defun qg-elisp-comments--character-p (start)
  "Return whether the question mark at START can start a character literal."
  (or (= start (point-min))
      (and (not (nth 5 (save-excursion (syntax-ppss (1- start)))))
           (or (memq (char-syntax (char-before start)) '(?\  ?\( ?\) ?\' ?\" ?>))
               (and (eq (char-before start) ?@)
                    (eq (char-before (1- start)) ?,))))))

(defun qg-elisp-comments--outside-p (state)
  "Return non-nil when syntax STATE is outside strings, comments and char literals."
  (not (or (nth 3 state) (nth 4 state) (nth 5 state))))

(defun qg-elisp-comments--character (start)
  "Mask the character literal at START and return its saved position and text."
  (when (and (eq (char-after start) ??) (qg-elisp-comments--character-p start))
    (goto-char start)
    (read (current-buffer))
    (let ((entry (cons start (buffer-substring-no-properties start (point)))))
      (qg-elisp-comments--mask start (point))
      entry)))

(defun qg-elisp-comments--comment-row (start end)
  "Return the comment row when a comment begins at START and ends at END."
  (let ((after (syntax-ppss end)))
    (when (and (nth 4 after) (eq (nth 8 after) start))
      (end-of-line)
      (let ((row (vector (line-number-at-pos start)
                         (buffer-substring-no-properties start (point))
                         (save-excursion
                           (goto-char start)
                           (buffer-substring-no-properties
                            (line-beginning-position) (line-end-position))))))
        (qg-elisp-comments--mask start (point))
        row))))

(defun qg-elisp-comments--scan ()
  "Record comments and mask them for the reader.
Temporarily mask character literals during the syntax scan."
  (let (rows characters)
    (while (re-search-forward "[;?]" nil t)
      (let* ((start (match-beginning 0))
             (end (point))
             (state (syntax-ppss start)))
        (goto-char end)
        (when (qg-elisp-comments--outside-p state)
          (let ((entry (qg-elisp-comments--character start)))
            (if entry
                (push entry characters)
              (let ((row (qg-elisp-comments--comment-row start end)))
                (when row (push row rows))))))))
    (dolist (character characters)
      (goto-char (car character))
      (delete-char (length (cdr character)))
      (insert (cdr character)))
    (vconcat (nreverse rows))))

(defun qg-elisp-comments--input (path)
  "Return the decoded reader input for PATH or signal its failure."
  (let ((input (qg-elisp-list-read-file path)))
    (if (stringp (car input))
        input
      (let ((failure (car input)))
        (error "%s (line %s at %s:%s)"
               (nth 4 failure) (nth 1 failure) path (nth 1 failure))))))

(defun qg-elisp-comments--shebang ()
  "Mask and return the shebang line at point in the current buffer or nil."
  (when (looking-at "#!")
    (prog1 (concat (when (coding-system-get buffer-file-coding-system :bom)
                     "\uFEFF")
                   (buffer-substring-no-properties (point) (line-end-position)))
      (qg-elisp-comments--mask (point) (line-end-position))
      (goto-char (point-min)))))

(defun qg-elisp-comments--first-code ()
  "Return the first code line number of the current buffer."
  (goto-char (point-min))
  (skip-chars-forward " \t\r\n\f")
  (+ (line-number-at-pos) (if (eobp) 1 0)))

(defun qg-elisp-comments--file (path)
  "Return the comment report for the source at PATH."
  (qg-elisp-comments--input path)
  (with-temp-buffer
    (insert-file-contents path)
    (delay-mode-hooks (emacs-lisp-mode))
    (goto-char (point-max))
    (skip-chars-backward " \t\r\n\f")
    (let ((last (line-number-at-pos))
          (commentary (lm-commentary-start))
          (code (lm-code-start)))
      (goto-char (point-min))
      (let* ((shebang (qg-elisp-comments--shebang))
             (rows (qg-elisp-comments--scan)))
        (vector rows last (qg-elisp-comments--first-code)
                (and commentary (line-number-at-pos commentary))
                (and code (line-number-at-pos code)) shebang)))))

(defun qg-elisp-comments--report (path)
  "Return one comment report row for PATH or its reader error row."
  (condition-case failure
      (vector path (qg-elisp-comments--file path) nil)
    (error (vector path nil (error-message-string failure)))))

(defun qg-elisp-comments--main ()
  "Write one comment scan report for every file in the batch manifest."
  (princ (json-encode (vconcat (mapcar #'qg-elisp-comments--report (qg-elisp-list-manifest))))))

(provide 'qg-elisp-comments)
;;; qg-elisp-comments.el ends here
