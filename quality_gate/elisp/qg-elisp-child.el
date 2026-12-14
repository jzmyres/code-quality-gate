;;; qg-elisp-child.el --- Measure ERT tests in a child Emacs  -*- lexical-binding: t; -*-

;;; Commentary:

;;; Code:

(require 'cl-lib)
(require 'edebug)
(require 'ert)
(require 'json)
(require 'subr-x)

(defvar qg-elisp-child--counts nil
  "Visit counts for the instrumented definition that is running.")

(defvar qg-elisp-child--shard nil
  "Worker index, worker limit and selection handoff path for a staged suite.")

(defvar qg-elisp-child--only nil
  "Name of the test to run alone in a staged suite.")

(defvar qg-elisp-child--assignment nil
  "Test positions, worker index and worker count for the active shard.")

(defun qg-elisp-child--enter (name _args body)
  "Run BODY of instrumented definition NAME, counting its stop points."
  (let ((qg-elisp-child--counts (get name 'edebug-freq-count)))
    (setcar (get name 'qg-elisp-child-entry) t)
    (funcall body)))

(defun qg-elisp-child--before (index)
  "Count a visit to stop point INDEX."
  (cl-incf (aref qg-elisp-child--counts index))
  index)

(defun qg-elisp-child--after (_before index value)
  "Count a visit to stop point INDEX and return VALUE."
  (cl-incf (aref qg-elisp-child--counts index))
  value)

(add-to-list 'edebug-behavior-alist
             '(qg-elisp-child qg-elisp-child--enter
                              qg-elisp-child--before qg-elisp-child--after))

(defun qg-elisp-child--instrument-file (root file)
  "Evaluate FILE under ROOT with the context supplied by `load'."
  (condition-case failure
      (let ((absolute (expand-file-name file root)))
        (with-current-buffer (find-file-noselect absolute)
          (let ((load-file-name absolute)
                (load-true-file-name (file-truename absolute)))
            (eval-buffer nil nil absolute))))
    (error (error "Instrumenting %s: %s" file (error-message-string failure)))))

(defun qg-elisp-child--instrument (root files)
  "Instrument FILES under ROOT and return all definition names, including lambdas."
  (let ((names nil)
        (edebug-all-defs t))
    (let ((edebug-new-definition-function
           (lambda (name)
             (let ((entry (list nil)))
               (put name 'qg-elisp-child-entry entry)
               (push (list name (car (get name 'edebug))
                           (get name 'edebug-freq-count) entry) names))
             (put name 'edebug-behavior 'qg-elisp-child))))
      (dolist (file files)
        (qg-elisp-child--instrument-file root file)))
    names))

(defun qg-elisp-child--run-tests (root suite &optional run)
  "Load SUITE under ROOT, intercepting one batch invocation with RUN."
  (let ((calls 0) stats)
    (cl-letf (((symbol-function 'ert-run-tests-batch-and-exit)
               (lambda (&optional selector)
                 (cl-incf calls)
                 (when (> calls 1)
                   (error "ert-run-tests-batch-and-exit called more than once"))
                 (setq stats (funcall (or run #'ert-run-tests-batch) selector)))))
      (condition-case failure
          (load (expand-file-name suite root) nil t)
        (error (error "Loading suite %s: %s" suite (error-message-string failure)))))
    (unless (= calls 1)
      (error "Suite %s: expected ert-run-tests-batch-and-exit exactly once, called %d times"
             suite calls))
    stats))

(defun qg-elisp-child--condition (result)
  "Print RESULT's condition as ERT's batch reporter does."
  (if (ert-test-result-with-condition-p result)
      (with-temp-buffer
        (insert "    ")
        (let ((print-escape-newlines t)
              (print-level ert-batch-print-level)
              (print-length ert-batch-print-length))
          (ert--pp-with-indentation-and-newline
           (ert-test-result-with-condition-condition result)))
        (string-trim-right (buffer-string)))
    (ert-string-for-test-result result nil)))

(defun qg-elisp-child--result-position (test position positions)
  "Return TEST's original POSITION from POSITIONS when sharding."
  (if positions (gethash test positions -1) position))

(defun qg-elisp-child--result-ids (tests ids)
  "Return the full selection IDS.
When IDS is nil, derive it from TESTS."
  (or ids (vconcat (mapcar #'qg-elisp-child--test-id tests))))

(defun qg-elisp-child--result-rows (stats positions)
  "Return a vector of ERT result rows from STATS using original POSITIONS."
  (let ((tests (ert--stats-tests stats))
        (results (ert--stats-test-results stats))
        (starts (ert--stats-test-start-times stats))
        (ends (ert--stats-test-end-times stats)))
    (vconcat (cl-loop for test across tests
                      for result across results
                      for start across starts
                      for end across ends
                      for position from 0
                      when (ert-test-result-p result)
                      collect (qg-elisp-child--test-result
                               test result (qg-elisp-child--result-position
                                            test position positions)
                               start end)))))

(defun qg-elisp-child--test-results (stats &optional ids positions)
  "Return full selection IDS and result rows from STATS using POSITIONS."
  (let ((tests (ert--stats-tests stats))
        (results (ert--stats-test-results stats)))
    (unless (and (vectorp tests) (vectorp results)
                 (= (length tests) (length results) (ert-stats-total stats)))
      (error "ERT selected-test and result vectors disagree with the selection total"))
    `((selected_ids . ,(qg-elisp-child--result-ids tests ids))
      (test_results . ,(qg-elisp-child--result-rows stats positions)))))

(defun qg-elisp-child--test-id (test)
  "Return the selected TEST's symbol name."
  (let ((name (and (ert-test-p test) (ert-test-name test))))
    (unless (and name (symbolp name))
      (error "Invalid selected ERT test: %S" test))
    (symbol-name name)))

(defvar qg-elisp-child--cpu-times nil
  "CPU seconds measured for each test in the active worker.")

(defun qg-elisp-child--waited-cpu ()
  "Return the cumulative CPU time of children reaped by this Emacs."
  (alist-get 'ctime (process-attributes (emacs-pid))))

(defun qg-elisp-child--cpu-delta (start end children-start children-end)
  "Return CPU seconds from START and END and CHILDREN-START and CHILDREN-END."
  (when (and start end (<= 0 (car start) (car end)) children-start children-end)
    (+ (/ (- (car end) (car start)) (float (cdr end)))
       (float-time (time-subtract children-end children-start)))))

(defvar qg-elisp-child--should-counts nil
  "Executed `should' assertion counts for tests in the active worker.")

(defun qg-elisp-child--timed-test (run test)
  "Run TEST via RUN and record CPU seconds when both counters are available.
Record executed `should' forms from TEST's result, helpers included:
`ert-run-test' binds its own execution observer while running TEST, so an
outer observer binding never sees those executions."
  (let* ((children-start (qg-elisp-child--waited-cpu))
         (start (and (fboundp 'current-cpu-time) (current-cpu-time)))
         (result (funcall run test))
         (assertions (if (ert-test-result-p result)
                         (length (ert-test-result-should-forms result)) 0))
         (end (and start (current-cpu-time)))
         (children-end (qg-elisp-child--waited-cpu)))
    (puthash test (qg-elisp-child--cpu-delta start end children-start children-end)
             qg-elisp-child--cpu-times)
    (when qg-elisp-child--should-counts
      (puthash test assertions qg-elisp-child--should-counts))
    result))

(defun qg-elisp-child--test-file (test)
  "Return the file defining TEST relative to `default-directory', or nil."
  (when-let* ((file (ert-test-file-name test)))
    (file-relative-name file)))

(defun qg-elisp-child--test-result (test result position start end)
  "Return TEST's native RESULT, POSITION, START and END as a JSON object."
  (let ((id (qg-elisp-child--test-id test)))
    (let ((expected (ert-test-result-expected-p test result)))
      `((position . ,position)
        (id . ,id)
        (outcome . ,(symbol-name (type-of result)))
        (expected . ,(if expected t :json-false))
        (assertions . ,(if qg-elisp-child--should-counts
                          (gethash test qg-elisp-child--should-counts 0) 0))
        (duration_seconds . ,(ert-test-result-duration result))
        ,@(when-let* ((cpu (and qg-elisp-child--cpu-times
                                (gethash test qg-elisp-child--cpu-times))))
            `((cpu_seconds . ,cpu)))
        (file . ,(qg-elisp-child--test-file test))
        (worker_pid . ,(emacs-pid))
        (started_at . ,(float-time start))
        (ended_at . ,(float-time end))
        ,@(unless expected
            `((condition . ,(qg-elisp-child--condition result))))))))

(defun qg-elisp-child--definition (root definition &optional sharded)
  "Return DEFINITION's coverage relative to ROOT, with visit counts if SHARDED."
  (pcase-let ((`(,name ,position ,counts ,entry) definition))
    `((symbol . ,(symbol-name name))
      (file . ,(file-relative-name (buffer-file-name (marker-buffer position)) root))
      (position . ,(marker-position position))
      (stop_points . ,(length counts))
      (reached . ,(cl-count-if (lambda (count) (> count 0)) counts))
      (entered . ,(if (car entry) t :json-false))
      ,@(when sharded `((visits . ,counts))))))

(defun qg-elisp-child--write (file document)
  "Write DOCUMENT as JSON to FILE."
  (let ((create-lockfiles nil))
    (with-temp-file file
      (insert (json-encode document)))))

(defun qg-elisp-child--worker-count (index limit selection ready)
  "Return the shard count from LIMIT, publishing it to READY for INDEX zero."
  (if (= index 0)
      (let ((workers (max 1 (min limit (length selection))))
            (staged (concat ready ".tmp")))
        (qg-elisp-child--write staged workers)
        (rename-file staged ready)
        workers)
    limit))

(defun qg-elisp-child--positions (selection)
  "Index each test in SELECTION by its original position."
  (let ((positions (make-hash-table :test 'eq)))
    (cl-loop for test in selection for position from 0
             do (puthash test position positions))
    positions))

(defun qg-elisp-child--assigned-p (test)
  "Return whether TEST belongs to the active shard."
  (pcase-let ((`(,positions ,index ,workers) qg-elisp-child--assignment))
    (when-let* ((position (gethash test positions)))
      (= (% position workers) index))))

(defun qg-elisp-child--execution-selector (selector selection workers)
  "Restrict SELECTOR to this worker, reusing SELECTION with one of WORKERS."
  (if (= workers 1)
      `(member ,@selection)
    (list 'and selector '(satisfies qg-elisp-child--assigned-p))))

(defun qg-elisp-child--run-shard (selector report)
  "Run this shard of SELECTOR and record its selection details in REPORT."
  (pcase-let* ((`(,index ,limit ,ready) qg-elisp-child--shard)
               (selection (ert-select-tests selector t))
               (positions (qg-elisp-child--positions selection))
               (workers (qg-elisp-child--worker-count index limit selection ready))
               (qg-elisp-child--assignment (list positions index workers)))
    (aset report 0 (vconcat (mapcar #'qg-elisp-child--test-id selection)))
    (aset report 1 positions)
    (aset report 2 (> workers 1))
    (ert-run-tests-batch (qg-elisp-child--execution-selector selector selection workers))))

(defun qg-elisp-child--run-alone (selector)
  "Run the staged test alone if it belongs to SELECTOR."
  (let ((test (cl-find qg-elisp-child--only (ert-select-tests selector t)
                       :test #'equal :key #'qg-elisp-child--test-id)))
    (unless test
      (error "Suite selector did not select test %s" qg-elisp-child--only))
    (ert-run-tests-batch (list 'member test))))

(defun qg-elisp-child--suite-report (root suite)
  "Load SUITE under ROOT and return its statistics and selection details."
  (let* ((report (vector nil nil nil))
         (run (cond (qg-elisp-child--only #'qg-elisp-child--run-alone)
                    (qg-elisp-child--shard
                     (lambda (selector)
                       (qg-elisp-child--run-shard selector report)))
                    (t #'ert-run-tests-batch))))
    (let ((run-test (symbol-function 'ert-run-test)))
      (cl-letf (((symbol-function 'ert-run-test)
                 (lambda (test) (qg-elisp-child--timed-test run-test test))))
        (cons (qg-elisp-child--run-tests root suite
                                        (lambda (selector) (funcall run (or selector t))))
              (append report nil))))))

(defun qg-elisp-child-run (root files suite result-file)
  "Instrument FILES under ROOT, run SUITE and write JSON to RESULT-FILE.
ROOT is a staged copy.  Run one batch suite and report its results and
Edebug stop-point counts."
  (let ((default-directory root)
        (qg-elisp-child--cpu-times (make-hash-table :test 'eq))
        (qg-elisp-child--should-counts (make-hash-table :test 'eq)))
    (condition-case failure
        (let ((names (qg-elisp-child--instrument root files)))
          (pcase-let ((`(,stats ,ids ,positions ,sharded)
                       (qg-elisp-child--suite-report root suite)))
            (qg-elisp-child--write
             result-file
             `((emacs_version . ,emacs-version)
               (selected . ,(ert-stats-total stats))
               (passed . ,(ert-stats-completed-expected stats))
               (failed . ,(ert-stats-completed-unexpected stats))
               (skipped . ,(ert-stats-skipped stats))
               ,@(qg-elisp-child--test-results stats ids positions)
               (definitions . ,(vconcat (mapcar (lambda (name)
                                                 (qg-elisp-child--definition root name sharded))
                                               names)))))))
      (error
       (qg-elisp-child--write result-file `((error . ,(error-message-string failure))))
       (kill-emacs 1)))))

(defun qg-elisp-child-temporary-file (prefix)
  "Create a temporary fixture with PREFIX in this child's scratch directory."
  (make-temp-file prefix))

(provide 'qg-elisp-child)
;;; qg-elisp-child.el ends here
