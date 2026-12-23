;;; qg-launchers.el --- Process launcher argument positions for Lisp readers  -*- lexical-binding: t; -*-
;;; Commentary:
;;; Code:

(require 'seq)

(defconst qg-launchers--table
  '[(async-shell-command) (call-process 0 4) (call-process-region 2 6)
    (call-process-shell-command) (make-process) (process-file 0 4)
    (process-file-shell-command) (process-lines 0 1) (shell-command)
    (shell-command-on-region) (shell-command-to-string) (start-file-process 2 3)
    (start-file-process-shell-command) (start-process 2 3)
    (start-process-shell-command)]
  "Rows of process launchers with the operand positions in their arguments.
A launcher without positions takes its command as shell text or properties.")

(defun qg-launchers-row (name)
  "Return the process launcher positions row for NAME, or nil."
  (seq-find (lambda (row) (eq (car row) name)) qg-launchers--table))

(provide 'qg-launchers)
;;; qg-launchers.el ends here
