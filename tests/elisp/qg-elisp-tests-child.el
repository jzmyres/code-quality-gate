;;; qg-elisp-tests-child.el --- ERT tests for child  -*- lexical-binding: t; -*-

;;; Commentary:
;;; Code:

(eval-and-compile
  (load (concat (file-name-directory (or load-file-name byte-compile-current-file))
                "support/qg-elisp-tests.el")
        nil t))
(require 'qg-elisp-tests-support)
(require 'qg-elisp-child)

(defun qg-elisp-tests-child--write-module (directory)
  "Write the sample child module into DIRECTORY and return its path."
  (qg-elisp-tests--write
   directory "module.el"
   (concat ";;; module.el -*- lexical-binding: t -*-\n"
           "(defun qg-elisp-tests-fixture (value) (if value 1 2))\n"
           "(provide 'qg-elisp-tests-fixture)\n")))

(ert-deftest qg-elisp-tests-child-hooks ()
  "Count each definition's visits while two sets of hooks run inside each other."
  (qg-elisp-tests--current
   (dolist (name '(qg-elisp-tests-outer qg-elisp-tests-inner))
     (put name 'edebug-freq-count (vector 0 0))
     (put name 'qg-elisp-child-entry (list nil)))
   (pcase-let ((`(,enter ,before ,after) (qg-elisp-child--hooks))
               (`(,other-enter ,other-before ,_) (qg-elisp-child--hooks)))
     (funcall enter 'qg-elisp-tests-outer nil
              (lambda ()
                (funcall enter 'qg-elisp-tests-inner nil (lambda () (funcall before 1)))
                (funcall other-enter 'qg-elisp-tests-inner nil
                         (lambda ()
                           (funcall other-before 1)
                           (should (eq (funcall after nil 0 'value) 'value))))))
     (should (equal (get 'qg-elisp-tests-outer 'edebug-freq-count) [1 0]))
     (should (equal (get 'qg-elisp-tests-inner 'edebug-freq-count) [0 2]))
     (should (car (get 'qg-elisp-tests-outer 'qg-elisp-child-entry))))))

(ert-deftest qg-elisp-tests-child-crossing ()
  "Keep a function, a variable and a feature of the driver's names on each side."
  (qg-elisp-tests--current
   (let* ((name (intern "qg-elisp-child--tests-shared"))
          (sides (lambda ()
                   (list (and (fboundp name) (funcall name))
                         (symbol-value name)
                         (and (featurep name) t)))))
     (unwind-protect
         (progn
           (fset name (lambda () 'driver))
           (set name 'driver)
           (push name features)
           (let ((cross (qg-elisp-child--crossing)))
             (should (equal (funcall cross sides) '(nil nil nil)))
             (should (equal (funcall cross sides) '(nil nil nil)))
             (should (equal (should-error (funcall cross (lambda ()
                                                           (fset name (lambda () 'measured))
                                                           (set name 'measured)
                                                           (error "Stop"))))
                            '(error "Stop")))
             (should (equal (funcall sides) '(driver driver t)))
             (should (equal (funcall cross sides) '(measured measured nil)))))
       (setq features (delq name features))
       (makunbound name)
       (fmakunbound name)))))

(ert-deftest qg-elisp-tests-child-coverage-snapshot ()
  "Later visits during report writing must not alter recorded coverage."
  (with-temp-buffer
    (setq buffer-file-name (expand-file-name "sample.el"))
    (let* ((counts (vector 0))
           (definition (list 'sample (point-marker) counts (list nil)))
           (report (qg-elisp-child--definition default-directory definition)))
      (aset counts 0 1)
      (should (equal (alist-get 'visits report) [0]))
      (should (= (alist-get 'reached report) 0)))))

(ert-deftest qg-elisp-tests-child-stop-points ()
  "Instrument a fixture and count its stop points directly."
  (let ((directory (qg-elisp-tests--temporary-directory)))
    (unwind-protect
        (progn
          (qg-elisp-tests-child--write-module directory)
          (let* ((root (file-name-as-directory directory))
                 (names (qg-elisp-child--instrument root '("module.el")))
                 (definition (cl-find 'qg-elisp-tests-fixture names :key #'car))
                 (behavior (get 'qg-elisp-tests-fixture 'edebug-behavior))
                 (hooks (alist-get behavior edebug-behavior-alist)))
            (should definition)
            (should-not (eq behavior (intern-soft "qg-elisp-child")))
            (should (> (length (nth 2 definition)) 0))
            (let ((fixture (symbol-function (car definition)))
                  (edebug-behavior-alist
                   (cons `(,behavior ,(apply-partially #'qg-elisp-tests--enter-fixture
                                                       (car hooks))
                                     ,@(cdr hooks))
                         edebug-behavior-alist)))
              (should (= (funcall fixture t) 1))
              (should (= (funcall fixture nil) 2)))
            (let ((json (qg-elisp-child--definition root definition)))
              (should (equal (alist-get 'symbol json)
                             "qg-elisp-tests-fixture"))
              (should (equal (alist-get 'file json) "module.el"))
              (should (> (alist-get 'position json) 0))
              (should (> (alist-get 'stop_points json) 0))
              (should (> (alist-get 'reached json) 0)))))
      (qg-elisp-tests--delete directory))))

(ert-deftest qg-elisp-tests-child-instrument-error ()
  "Name the file that fails instrumentation."
  (let ((directory (qg-elisp-tests--temporary-directory)))
    (unwind-protect
        (progn
          (qg-elisp-tests--write
           directory "broken.el"
           (concat ";;; broken.el -*- lexical-binding: t -*-\n"
                   "(error \"fixture module failed\")\n"))
          (let ((failure (should-error
                          (qg-elisp-child--instrument
                           (file-name-as-directory directory) '("broken.el")))))
            (should (string-match-p "broken.el" (error-message-string failure)))
            (should (string-match-p "fixture module failed"
                                    (error-message-string failure)))))
      (qg-elisp-tests--delete directory))))

(ert-deftest qg-elisp-tests-child-run-tests ()
  "Intercept exactly one ERT batch call and report its statistics.
This suite exercises the complexity, child and lint helpers in one
batch process.  Tests call the loaded definitions to preserve the
gate's instrumentation."
  (let* ((first (make-ert-test :name 'first :body #'ignore))
         (second (make-ert-test :name 'second :body #'ignore))
         (positions (qg-elisp-child--positions (list first second)))
         (qg-elisp-child--assignment (list positions 1 2)))
    (should (qg-elisp-child--assigned-p second))
    (should-not (qg-elisp-child--assigned-p first))
    (should-not (qg-elisp-child--assigned-p
                 (make-ert-test :name 'outside :body #'ignore))))
  (let ((directory (qg-elisp-tests--temporary-directory)))
    (unwind-protect
        (progn
          (qg-elisp-tests--write
           directory "suite.el"
           (concat "(require 'ert)\n"
                   "(ert-deftest qg-elisp-tests-nested-passing () (should t))\n"
                   "(ert-run-tests-batch-and-exit"
                   " \"qg-elisp-tests-nested-passing\")\n"))
          (let ((stats (qg-elisp-child--run-tests directory "suite.el")))
            (should (= (ert-stats-total stats) 1))
            (should (= (ert-stats-completed-expected stats) 1))
            (should (= (ert-stats-completed-unexpected stats) 0)))
          (qg-elisp-tests--write
           directory "twice.el"
           (concat "(require 'ert)\n"
                   "(ert-run-tests-batch-and-exit"
                   " \"qg-elisp-tests-nested-twice\")\n"
                   "(ert-run-tests-batch-and-exit"
                   " \"qg-elisp-tests-nested-twice\")\n"))
          (let ((failure (should-error
                          (qg-elisp-child--run-tests directory "twice.el"))))
            (should (string-match-p "more than once"
                                    (error-message-string failure))))
          (qg-elisp-tests--write directory "none.el"
                                 "(require 'ert)\n(message \"none\")\n")
          (let ((failure (should-error
                          (qg-elisp-child--run-tests directory "none.el"))))
            (should (string-match-p "called 0 times"
                                    (error-message-string failure)))))
      (qg-elisp-tests--delete directory))))

(ert-deftest qg-elisp-tests-child-results ()
  "Describe both unexpected ERT outcomes with their native types and conditions."
  (let ((directory (qg-elisp-tests--temporary-directory)))
    (unwind-protect
        (progn
          (qg-elisp-tests--write
           directory "failing.el"
           (concat "(require 'ert)\n"
                   "(ert-deftest qg-elisp-tests-nested-failing-broken ()"
                   " (should (= 1 2)))\n"
                   "(ert-deftest qg-elisp-tests-nested-failing-surprising ()"
                   " :expected-result :failed (should t))\n"
                   "(ert-run-tests-batch-and-exit"
                   " \"qg-elisp-tests-nested-failing\")\n"))
          (let* ((stats (qg-elisp-child--run-tests directory "failing.el"))
                 (report (qg-elisp-child--test-results stats))
                 (rows (alist-get 'test_results report))
                 (broken (aref rows 0))
                 (surprising (aref rows 1)))
            (should (equal (alist-get 'selected_ids report)
                           ["qg-elisp-tests-nested-failing-broken"
                            "qg-elisp-tests-nested-failing-surprising"]))
            (should (equal (alist-get 'outcome broken) "ert-test-failed"))
            (should (equal (alist-get 'outcome surprising) "ert-test-passed"))
            (dolist (row (append rows nil))
              (should (eq (alist-get 'expected row) :json-false))
              (should (stringp (alist-get 'condition row))))))
      (qg-elisp-tests--delete directory))))

(ert-deftest qg-elisp-tests-child-memory-condition ()
  "Only the native memory signal marks a test as out of memory."
  (let* ((test (make-ert-test :name 'sample :body (lambda () t)))
         (failure (make-ert-test-failed :condition memory-signal-data
                                        :backtrace nil :infos nil))
         (row (qg-elisp-child--test-result test failure 0 1 2)))
    (should (alist-get 'memory_exhausted row))
    (should (stringp (alist-get 'condition row)))
    (setf (ert-test-result-with-condition-condition failure)
          (copy-sequence memory-signal-data))
    (should-not (alist-get 'memory_exhausted
                           (qg-elisp-child--condition-fields failure nil)))))

(ert-deftest qg-elisp-tests-child-result-document ()
  "Write the child result document for a passing fixture suite."
  (let ((directory (qg-elisp-tests--temporary-directory)))
    (unwind-protect
        (progn
          (qg-elisp-tests-child--write-module directory)
          (let ((suite (qg-elisp-tests--write
                        directory "suite.el"
                        (concat "(require 'ert)\n"
                                "(ert-deftest qg-elisp-tests-nested-result ()"
                                " (should (= (qg-elisp-tests-fixture t) 1)))\n"
                                "(ert-run-tests-batch-and-exit"
                                " \"qg-elisp-tests-nested-result\")\n"))))
            (qg-elisp-child--run
             (file-name-as-directory directory) '("module.el")
             (file-relative-name suite directory)
             (expand-file-name "result.json" directory)
             (list 0 1 (expand-file-name "ready.json" directory)) nil nil))
          (let* ((report (qg-elisp-tests--read
                          (expand-file-name "result.json" directory)))
                 (entry (cl-find "qg-elisp-tests-fixture"
                                 (append (alist-get 'definitions report) nil)
                                 :key (lambda (item) (alist-get 'symbol item))
                                 :test #'equal)))
            (should (stringp (alist-get 'emacs_version report)))
            (should (= (alist-get 'selected report) 1))
            (should (= (alist-get 'passed report) 1))
            (should (= (alist-get 'failed report) 0))
            (should (equal (alist-get 'selected_ids report) ["qg-elisp-tests-nested-result"]))
            (should (equal (alist-get 'outcome (aref (alist-get 'test_results report) 0))
                           "ert-test-passed"))
            (should (equal (alist-get 'file (aref (alist-get 'test_results report) 0))
                           "suite.el"))
            (should (equal (alist-get 'file entry) "module.el"))
            (should (> (alist-get 'stop_points entry) 0))))
      (qg-elisp-tests--delete directory))))

(ert-deftest qg-elisp-tests-child-test-file-outside-any-file ()
  "Name no file for a test defined outside any file."
  (should-not (qg-elisp-child--test-file
               (make-ert-test :name 'qg-elisp-tests-unfiled :body #'ignore))))

(ert-deftest qg-elisp-tests-child-error-document ()
  "Write the child error document when a fixture module fails."
  (let* ((outcome (qg-elisp-tests--error-document
                   (lambda (directory result)
                     (qg-elisp-tests--write
                      directory "broken.el"
                      (concat ";;; broken.el -*- lexical-binding: t -*-\n"
                              "(error \"fixture module failed\")\n"))
                     (qg-elisp-child--run
                      (file-name-as-directory directory) '("broken.el") "suite.el"
                      result nil "qg-elisp-tests-absent" nil))))
         (killed (car outcome))
         (report (cdr outcome)))
    (should (= killed 1))
    (should (stringp (alist-get 'error report)))
    (should (string-match-p "fixture module failed"
                            (alist-get 'error report)))))

(ert-deftest qg-elisp-tests-child-worker-count ()
  "Publish the shard count from worker zero and write nothing for others."
  (let* ((directory (qg-elisp-tests--temporary-directory))
         (ready (expand-file-name "ready.json" directory))
         (other (expand-file-name "other.json" directory)))
    (unwind-protect
        (progn
          (should (= (qg-elisp-child--worker-count 0 4 '(first second) ready)
                     2))
          (should (= (qg-elisp-tests--read ready) 2))
          (should-not (file-exists-p (concat ready ".tmp")))
          (should (= (qg-elisp-child--worker-count 1 4 '(first second) other)
                     2))
          (should-not (file-exists-p other)))
      (qg-elisp-tests--delete directory))))

(ert-deftest qg-elisp-tests-child-execution-selector ()
  "Select the whole selection with one worker and its share with several."
  (should (equal (qg-elisp-child--execution-selector 'selector '(first second) 1)
                 '(member first second)))
  (should (equal (qg-elisp-child--execution-selector 'selector '(first second) 2)
                 '(and selector (satisfies qg-elisp-child--assigned-p)))))

(ert-deftest qg-elisp-tests-child-run-shard ()
  "Run worker zero's share of a three-test suite and publish the count."
  (let* ((directory (qg-elisp-tests--temporary-directory))
         (root (file-name-as-directory directory))
         (ready (expand-file-name "ready.json" directory))
         (qg-elisp-child--shard (list 0 2 ready))
         (qg-elisp-child--cpu-times (make-hash-table :test 'eq)))
    (unwind-protect
        (progn
          (qg-elisp-tests--write
           directory "shard.el"
           (concat "(require 'ert)\n"
                   "(ert-deftest qg-elisp-tests-shard-first () (should t))\n"
                   "(ert-deftest qg-elisp-tests-shard-second () (should t))\n"
                   "(ert-deftest qg-elisp-tests-shard-third () (should t))\n"
                   "(ert-run-tests-batch-and-exit \"^qg-elisp-tests-shard-\")\n"))
          (pcase-let ((`(,stats ,ids ,positions ,sharded)
                       (qg-elisp-child--suite-report root "shard.el")))
            (should (equal ids ["qg-elisp-tests-shard-first"
                                "qg-elisp-tests-shard-second"
                                "qg-elisp-tests-shard-third"]))
            (should sharded)
            (should (= (ert-stats-total stats) 2))
            (let ((rows (alist-get 'test_results
                                   (qg-elisp-child--test-results
                                    stats ids positions))))
              (should (equal (mapcar (lambda (row) (alist-get 'position row))
                                     (append rows nil))
                             '(0 2)))))
          (should (= (qg-elisp-tests--read ready) 2)))
      (qg-elisp-tests--delete directory))))

(ert-deftest qg-elisp-tests-child-run-alone ()
  "Run only the test named by `qg-elisp-child--only' and refuse a missing one."
  (let* ((directory (qg-elisp-tests--temporary-directory))
         (root (file-name-as-directory directory))
         (qg-elisp-child--cpu-times (make-hash-table :test 'eq)))
    (unwind-protect
        (progn
          (qg-elisp-tests--write
           directory "alone.el"
           (concat "(require 'ert)\n"
                   "(ert-deftest qg-elisp-tests-alone-first () (should t))\n"
                   "(ert-deftest qg-elisp-tests-alone-second () (should t))\n"
                   "(ert-run-tests-batch-and-exit \"^qg-elisp-tests-alone-\")\n"))
          (let* ((qg-elisp-child--only "qg-elisp-tests-alone-second")
                 (stats (car (qg-elisp-child--suite-report root "alone.el"))))
            (should (= (ert-stats-total stats) 1))
            (should (equal (alist-get 'selected_ids
                                      (qg-elisp-child--test-results stats))
                           ["qg-elisp-tests-alone-second"])))
          (qg-elisp-tests--write
           directory "missing.el"
           (concat "(require 'ert)\n"
                   "(ert-deftest qg-elisp-tests-missing-only () (should t))\n"
                   "(ert-run-tests-batch-and-exit \"^qg-elisp-tests-missing-\")\n"))
          (let* ((qg-elisp-child--only "qg-elisp-tests-missing-absent")
                 (failure (should-error
                           (qg-elisp-child--suite-report root "missing.el"))))
            (should (string-match-p "Suite selector did not select test"
                                    (error-message-string failure)))))
      (qg-elisp-tests--delete directory))))

(ert-deftest qg-elisp-tests-child-timed-test ()
  "Return the test's result and record its own and its children's CPU seconds.
Record nil when the counter for children is unavailable."
  (let ((test (make-ert-test :name 'qg-elisp-tests-sample :body #'ignore)))
    (pcase-dolist (`(,children ,seconds) '(((((ctime . 3)) ((ctime . 5))) 2.25)
                                           ((nil nil) nil)))
      (let ((qg-elisp-child--cpu-times (make-hash-table :test 'eq))
            (times (list '(100 . 1000) '(350 . 1000))))
        (cl-letf (((symbol-function 'process-attributes) (lambda (_pid) (pop children)))
                  ((symbol-function 'current-cpu-time) (lambda () (pop times))))
          (should (equal (qg-elisp-child--timed-test (lambda (item) (list :ran item)) test)
                         (list :ran test)))
          (should (equal (gethash test qg-elisp-child--cpu-times :missing) seconds)))))))
(ert-deftest qg-elisp-tests-child-selected-files ()
  "Filter ERT cases by the selected test files."
  (let ((first (make-ert-test :name 'qg-first :body #'ignore))
        (second (make-ert-test :name 'qg-second :body #'ignore))
        (directory (file-name-as-directory (qg-elisp-tests--temporary-directory))))
    (unwind-protect
        (progn
          (setf (ert-test-file-name first) (expand-file-name "a.el" directory))
          (setf (ert-test-file-name second) (expand-file-name "b.el" directory))
          (should (equal
                   (condition-case failure
                       (let ((qg-elisp-child--selected-files nil))
                         (qg-elisp-child--selected-tests (list first second)))
                     (error (list 'error failure)))
                   (list first second)))
          (let ((qg-elisp-child--selected-files []))
            (should-not (qg-elisp-child--selected-tests (list first second))))
          (let ((qg-elisp-child--selected-files ["a.el"])
                (default-directory directory))
            (should (equal (qg-elisp-child--selected-tests (list first second))
                           (list first)))))
      (qg-elisp-tests--delete directory)))
  (let* ((directory (file-name-as-directory (qg-elisp-tests--temporary-directory)))
         (suite (qg-elisp-tests--write
                 directory "suite.el"
                 (concat "(require 'ert)\n"
                         "(defconst fixture-root (file-name-directory load-file-name))\n"
                         "(load (expand-file-name \"first.el\" fixture-root) nil t)\n"
                         "(load (expand-file-name \"second.el\" fixture-root) nil t)\n"
                         "(ert-run-tests-batch-and-exit t)\n")))
         (result (expand-file-name "result.json" directory))
         (ready (expand-file-name "ready.json" directory))
         (selected ["first.el"]))
    (unwind-protect
        (progn
          (qg-elisp-tests--write
           directory "first.el"
           "(require 'ert)\n(ert-deftest qg-first () (should t))\n")
          (qg-elisp-tests--write
           directory "second.el"
           "(require 'ert)\n(ert-deftest qg-second () (should nil))\n")
          (qg-elisp-child--run
           directory nil (file-relative-name suite directory) result
           (list 0 1 ready) nil selected)
          (let ((report (qg-elisp-tests--read result)))
            (should (equal (alist-get 'selected_ids report) ["qg-first"]))
            (should (= (alist-get 'selected report) 1))))
      (qg-elisp-tests--delete directory))))

(ert-deftest qg-elisp-tests-child-excluded-files ()
  "Keep every ERT case outside the excluded files, also one without a file."
  (let ((excluded (make-ert-test :name 'qg-excluded :body #'ignore))
        (other (make-ert-test :name 'qg-other :body #'ignore))
        (generated (make-ert-test :name 'qg-generated :body #'ignore))
        (default-directory (file-name-as-directory temporary-file-directory)))
    (setf (ert-test-file-name excluded) (expand-file-name "a.el"))
    (setf (ert-test-file-name other) (expand-file-name "b.el"))
    (let ((qg-elisp-child--selected-files '(not . ["a.el"])))
      (should (equal (condition-case failure
                         (qg-elisp-child--selected-tests
                          (list excluded other generated))
                       (error (list 'error failure)))
                     (list other generated))))))

(provide 'qg-elisp-tests-child)
;;; qg-elisp-tests-child.el ends here
