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

(defvar qg-elisp-child--assignment nil
  "Test positions, worker index and worker count for the active shard.")

(defvar qg-elisp-child--functions nil
  "Alist mapping each driver symbol to its definition at driver load time.")

(defvar qg-elisp-child--suite-functions nil
  "Instrumented driver functions to use while suite code executes.")

(defun qg-elisp-child--with-functions (functions thunk)
  "Call THUNK with driver symbols bound by FUNCTIONS.
Restore their previous definitions afterwards."
  (if (null functions)
      (funcall thunk)
    (let ((previous (mapcar (lambda (pair)
                              (cons (car pair) (symbol-function (car pair))))
                            functions)))
      (unwind-protect
          (progn
            (dolist (pair functions)
              (fset (car pair) (cdr pair)))
            (funcall thunk))
        (dolist (pair previous)
          (fset (car pair) (cdr pair)))))))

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

(defvar qg-elisp-child--hook-counts-symbol (make-symbol "qg-elisp-child-hook-counts")
  "Uninterned dynamic variable holding visit counts for hook definitions.")

(defconst qg-elisp-child--hook-names
  '(qg-elisp-child--enter qg-elisp-child--before qg-elisp-child--after)
  "Definitions that implement the Edebug behavior hooks.")

(let ((hooks (mapcar #'symbol-function qg-elisp-child--hook-names))
      (counts-symbol qg-elisp-child--hook-counts-symbol))
  (unless (assoc 'qg-elisp-child edebug-behavior-alist)
    (add-to-list 'edebug-behavior-alist (cons 'qg-elisp-child hooks)))
  (unless (assoc 'qg-elisp-child-hook edebug-behavior-alist)
    (set counts-symbol nil)
    (add-to-list
     'edebug-behavior-alist
     (list 'qg-elisp-child-hook
           (lambda (name _args body)
             (let ((previous (symbol-value counts-symbol)))
               (set counts-symbol (get name 'edebug-freq-count))
               (setcar (get name 'qg-elisp-child-entry) t)
               (unwind-protect
                   (funcall body)
                 (set counts-symbol previous))))
           (lambda (index)
             (cl-incf (aref (symbol-value counts-symbol) index))
             index)
           (lambda (_before index value)
             (cl-incf (aref (symbol-value counts-symbol) index))
             value)))))

(defun qg-elisp-child--instrument (root files)
  "Instrument FILES under ROOT and return every definition name.
Generated lambdas are included."
  (let ((names nil)
        (edebug-all-defs t))
    (let ((edebug-new-definition-function
           (lambda (name)
             (let ((entry (list nil)))
               (put name 'qg-elisp-child-entry entry)
               (push (list name (car (get name 'edebug))
                           (get name 'edebug-freq-count) entry) names))
             (put name 'edebug-behavior
                  (if (memq name qg-elisp-child--hook-names)
                      'qg-elisp-child-hook
                    'qg-elisp-child)))))
      (dolist (file files)
        (condition-case failure
            (let ((absolute (expand-file-name file root)))
              (with-current-buffer (find-file-noselect absolute)
                (let ((load-file-name absolute)
                      (load-true-file-name (file-truename absolute)))
                  (eval-buffer nil nil absolute))))
          (error (error "Instrumenting %s: %s" file (error-message-string failure))))))
    names))

(defun qg-elisp-child--snapshot-functions (functions)
  "Capture current function bindings for each symbol in FUNCTIONS."
  (mapcar (lambda (pair) (cons (car pair) (symbol-function (car pair))))
          functions))

(defun qg-elisp-child--run-tests (root suite &optional run)
  "Load SUITE under ROOT, intercepting one batch invocation with RUN."
  (let ((calls 0)
        (driver-functions (qg-elisp-child--snapshot-functions qg-elisp-child--functions))
        (suite-functions qg-elisp-child--suite-functions)
        (swap (symbol-function 'qg-elisp-child--with-functions))
        stats)
    (cl-letf (((symbol-function 'ert-run-tests-batch-and-exit)
               (lambda (&optional selector)
                 (cl-incf calls)
                 (when (> calls 1)
                   (error "ert-run-tests-batch-and-exit called more than once"))
                 (setq stats
                       (if run
                           (let ((qg-elisp-child--suite-functions
                                  (qg-elisp-child--snapshot-functions driver-functions)))
                             (funcall swap driver-functions
                                      (lambda () (funcall run selector))))
                         (ert-run-tests-batch selector))))))
      (condition-case failure
          (funcall swap suite-functions
                   (lambda () (load (expand-file-name suite root) nil t)))
        (error (error "Loading suite %s: %s" suite (error-message-string failure)))))
    (unless (= calls 1)
      (error "Suite %s: expected ert-run-tests-batch-and-exit exactly once, called %d times"
             suite calls))
    stats))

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
                               test result (if positions (gethash test positions -1) position)
                               start end)))))

(defun qg-elisp-child--test-results (stats &optional ids positions)
  "Return full selection IDS and result rows from STATS using POSITIONS."
  (let ((tests (ert--stats-tests stats))
        (results (ert--stats-test-results stats)))
    (unless (and (vectorp tests) (vectorp results)
                 (= (length tests) (length results) (ert-stats-total stats)))
      (error "ERT selected-test and result vectors disagree with the selection total"))
    `((selected_ids . ,(or ids (vconcat (mapcar #'qg-elisp-child--test-id tests))))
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

(defun qg-elisp-child--timed-test (run test waited-cpu cpu-delta cpu-times)
  "Run TEST via RUN and record its CPU seconds in CPU-TIMES.
WAITED-CPU reads reaped child CPU time and CPU-DELTA computes the delta."
  (let* ((children-start (funcall waited-cpu))
         (start (and (fboundp 'current-cpu-time) (current-cpu-time)))
         (result (funcall run test))
         (end (and start (current-cpu-time)))
         (children-end (funcall waited-cpu)))
    (puthash test (funcall cpu-delta start end children-start children-end)
             cpu-times)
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
        (assertions . ,(length (ert-test-result-should-forms result)))
        (duration_seconds . ,(ert-test-result-duration result))
        ,@(when-let* ((cpu (and qg-elisp-child--cpu-times
                                (gethash test qg-elisp-child--cpu-times))))
            `((cpu_seconds . ,cpu)))
        (file . ,(qg-elisp-child--test-file test))
        (worker_pid . ,(emacs-pid))
        (started_at . ,(float-time start))
        (ended_at . ,(float-time end))
        ,@(unless expected
            `((condition . ,(if (ert-test-result-with-condition-p result)
                                (with-temp-buffer
                                  (insert "    ")
                                  (let ((print-escape-newlines t)
                                        (print-level ert-batch-print-level)
                                        (print-length ert-batch-print-length))
                                    (ert--pp-with-indentation-and-newline
                                     (ert-test-result-with-condition-condition result)))
                                  (string-trim-right (buffer-string)))
                              (ert-string-for-test-result result nil)))))))))

(defun qg-elisp-child--definition (root definition)
  "Return DEFINITION's coverage relative to ROOT, with per-stop visit counts."
  (pcase-let ((`(,name ,position ,counts ,entry) definition))
    `((symbol . ,(symbol-name name))
      (file . ,(file-relative-name (buffer-file-name (marker-buffer position)) root))
      (position . ,(marker-position position))
      (stop_points . ,(length counts))
      (reached . ,(cl-count-if (lambda (count) (> count 0)) counts))
      (entered . ,(if (car entry) t :json-false))
      (visits . ,counts))))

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

(defun qg-elisp-child--execution-selector (selection workers)
  "Restrict SELECTION to this worker, reusing all of it for one of WORKERS."
  (if (= workers 1)
      `(member ,@selection)
    `(member ,@(cl-remove-if-not #'qg-elisp-child--assigned-p selection))))

(defun qg-elisp-child--run-alone (selector only active swap)
  "Run the single test named ONLY if it belongs to SELECTOR.
Use ACTIVE bindings through SWAP when running the test."
  (let ((test (cl-find only (ert-select-tests selector t)
                       :test #'equal :key #'qg-elisp-child--test-id)))
    (unless test
      (error "Suite selector did not select test %s" only))
    (funcall swap active (lambda () (ert-run-tests-batch (list 'member test))))))

(defun qg-elisp-child--suite-report (root suite shard ready only)
  "Load SUITE under ROOT and return its statistics and selection details.
SHARD is the worker index and worker limit, READY is the shard handoff path
and ONLY selects one test to run alone."
  (let* ((report (vector nil nil nil))
         (swap (symbol-function 'qg-elisp-child--with-functions))
         (timed-test (symbol-function 'qg-elisp-child--timed-test))
         (waited-cpu (symbol-function 'qg-elisp-child--waited-cpu))
         (cpu-delta (symbol-function 'qg-elisp-child--cpu-delta))
         (cpu-times qg-elisp-child--cpu-times)
         (run (cond
               (only
                (lambda (selector)
                  (qg-elisp-child--run-alone
                   selector only qg-elisp-child--suite-functions swap)))
               (shard
                (lambda (selector)
                  (pcase-let* ((`(,index ,limit) shard)
                               (selection (ert-select-tests selector t))
                               (positions (qg-elisp-child--positions selection))
                               (workers (qg-elisp-child--worker-count
                                         index limit selection ready))
                               (qg-elisp-child--assignment (list positions index workers))
                               (execution (qg-elisp-child--execution-selector selection workers))
                               (active qg-elisp-child--suite-functions))
                    (aset report 0
                          (vconcat (mapcar #'qg-elisp-child--test-id selection)))
                    (aset report 1 positions)
                    (aset report 2 (> workers 1))
                    (funcall swap active
                             (lambda () (ert-run-tests-batch execution)))))))))
    (let ((run-test (symbol-function 'ert-run-test)))
      (cl-letf (((symbol-function 'ert-run-test)
                 (lambda (test)
                   (funcall timed-test run-test test waited-cpu cpu-delta cpu-times))))
        (cons (qg-elisp-child--run-tests root suite
                                        (and run (lambda (selector) (funcall run (or selector t)))))
              (append report nil))))))

(defun qg-elisp-child--run (root files suite result-file shard ready only)
  "Instrument FILES under ROOT, run SUITE and write JSON to RESULT-FILE.
ROOT is the repository root.  Run one batch suite and report its results and
Edebug stop-point counts.  SHARD is the worker index and worker limit, READY is
the shard handoff path and ONLY selects a single test."
  (let* ((driver-functions qg-elisp-child--functions)
         (swap (cdr (assq 'qg-elisp-child--with-functions driver-functions))))
    (funcall
     swap driver-functions
     (lambda ()
       (let ((default-directory root)
             (cpu-times (make-hash-table :test 'eq)))
         (condition-case failure
             (let* ((instrument (cdr (assq 'qg-elisp-child--instrument driver-functions)))
                    (names (funcall instrument root files))
                    (instrumented
                     (cl-loop for symbol in (mapcar #'car driver-functions)
                              collect (cons symbol (symbol-function symbol)))))
               (dolist (pair driver-functions)
                 (fset (car pair) (cdr pair)))
               (let ((qg-elisp-child--suite-functions instrumented)
                     (qg-elisp-child--functions driver-functions)
                     (qg-elisp-child--cpu-times cpu-times))
                 (pcase-let ((`(,stats ,ids ,positions ,_sharded)
                              (qg-elisp-child--suite-report root suite shard ready only)))
                   (let ((qg-elisp-child--cpu-times cpu-times))
                     (qg-elisp-child--write
                      result-file
                      `((emacs_version . ,emacs-version)
                        (selected . ,(ert-stats-total stats))
                        (passed . ,(ert-stats-completed-expected stats))
                        (failed . ,(ert-stats-completed-unexpected stats))
                        (skipped . ,(ert-stats-skipped stats))
                        ,@(qg-elisp-child--test-results stats ids positions)
                        (definitions . ,(vconcat (mapcar (lambda (name)
                                                           (qg-elisp-child--definition root name))
                                                         names)))))))))
           (error
            (dolist (pair driver-functions)
              (fset (car pair) (cdr pair)))
            (qg-elisp-child--write result-file `((error . ,(error-message-string failure))))
            (kill-emacs 1))))))))

(defun qg-elisp-child-temporary-file (prefix)
  "Create a temporary fixture with PREFIX in this child's scratch directory."
  (make-temp-file prefix))


(defun qg-elisp-child--probe-request (request)
  "Return the requested cases from JSON file REQUEST or nil."
  (with-temp-buffer
    (insert-file-contents request)
    (gethash "tests" (json-parse-buffer))))

(defun qg-elisp-child--probe-collect (selector origins tests)
  "Return ERT cases chosen by SELECTOR.
Record each defining file in ORIGINS and each case in TESTS."
  (let ((selected (ert-select-tests selector t)))
    (dolist (test selected)
      (let* ((id (qg-elisp-child--test-id test))
             (file (gethash id origins)))
        (unless file (error "No defining source file for %s" id))
        (puthash id file tests)))
    selected))

(defun qg-elisp-child--probe-assertion-head-p (head)
  "Return whether HEAD names an ERT assertion form."
  (memq head '(should should-not should-error)))

(defun qg-elisp-child--probe-nested-assertions (form)
  "Collect assertions from each element of list FORM."
  (let (found)
    (while (consp form)
      (setq found (nconc found (qg-elisp-child--probe-assertions (pop form)))))
    found))

(defun qg-elisp-child--probe-assertions (form)
  "Collect assertion forms nested in FORM."
  (when (consp form)
    (let ((head (car form)))
      (cond ((qg-elisp-child--probe-assertion-head-p head) (list form))
            ((eq head 'quote) nil)
            (t (qg-elisp-child--probe-nested-assertions form))))))

(defun qg-elisp-child--probe-failure (condition)
  "Classify the ERT failure CONDITION as assertion or missing name."
  (pcase condition
    (`(ert-test-failed . ,_) [["assertion" nil nil]])
    (`(,(or 'void-function 'void-variable) ,(and name (pred symbolp)))
     (vector (vector "missing_definition" (symbol-name name) nil)))
    (_ [["other" nil nil]])))

(defun qg-elisp-child--probe-result-outcome (test result)
  "Return the outcome string for ERT RESULT of TEST, or nil."
  (when (ert-test-result-p result)
    (cond ((ert-test-skipped-p result) "skipped")
          ((ert-test-result-expected-p test result) "passed")
          (t "failed"))))

(defun qg-elisp-child--probe-record-result (test result outcomes failures)
  "Record OUTCOMES and FAILURES for ERT RESULT of TEST."
  (let ((id (qg-elisp-child--test-id test)))
    (let ((outcome (qg-elisp-child--probe-result-outcome test result)))
      (when outcome (puthash id outcome outcomes)))
    (when (ert-test-result-with-condition-p result)
      (puthash id (qg-elisp-child--probe-failure
                   (ert-test-result-with-condition-condition result))
               failures))))

(defun qg-elisp-child--probe-outcomes (selected outcomes failures)
  "Run ERT cases in SELECTED, storing results in OUTCOMES and FAILURES."
  (when selected
    (let ((stats (qg-elisp-child--with-functions
                     qg-elisp-child--suite-functions
                   (lambda () (ert-run-tests-batch (cons 'member selected))))))
      (cl-loop for test across (ert--stats-tests stats)
               for result across (ert--stats-test-results stats)
               do (qg-elisp-child--probe-record-result test result outcomes failures)))))

(defun qg-elisp-child--probe-record-definition (id form definitions assertions)
  "Record definition text and assertion digest for ERT ID and FORM.
Store results in DEFINITIONS and ASSERTIONS."
  (let ((print-length nil) (print-level nil) (print-circle t))
    (puthash id (prin1-to-string (cons 'ert-deftest form)) definitions)
    (puthash id (secure-hash 'sha256 (prin1-to-string
                                     (qg-elisp-child--probe-assertions (cddr form))))
             assertions)))

(defun qg-elisp-child--probe-definitions-report (tests forms definitions assertions)
  "Record definition rows from FORMS into DEFINITIONS and ASSERTIONS.
TESTS supplies the discovered ERT cases."
  (maphash (lambda (id _file)
             (when-let* ((form (gethash id forms)))
               (qg-elisp-child--probe-record-definition id form definitions assertions)))
           tests))

(defun qg-elisp-child--probe-entry
    (requested origins tests forms definitions assertions outcomes failures)
  "Return the selector callback for REQUESTED and ORIGINS.
The tables TESTS, FORMS, DEFINITIONS, ASSERTIONS,
OUTCOMES and FAILURES hold results."
  (lambda (selector)
    (let ((selected (qg-elisp-child--probe-collect (or selector t) origins tests)))
      (if (hash-table-p requested)
          (qg-elisp-child--probe-outcomes
           (cl-remove-if-not
            (lambda (test)
              (let ((id (qg-elisp-child--test-id test)))
                (equal (gethash id requested) (gethash id tests))))
            selected)
           outcomes failures)
        (qg-elisp-child--probe-definitions-report
         tests forms definitions assertions)))))

(defun qg-elisp-child--probe-record-form (definition forms expand)
  "Record ERT DEFINITION in FORMS and expand it with EXPAND."
  (puthash (symbol-name (car definition)) definition forms)
  (apply expand definition))

(defun qg-elisp-child--probe-record-origin (name test origins register root)
  "Record the file of ERT NAME in ORIGINS and register TEST with REGISTER."
  (when load-file-name
    (puthash (symbol-name name) (file-relative-name load-file-name root) origins))
  (funcall register name test))

(defun qg-elisp-child--probe-record-startup (failure errors collection-failures)
  "Record suite startup FAILURE in ERRORS and COLLECTION-FAILURES."
  (puthash "<suite startup>" (error-message-string failure) errors)
  (puthash "<suite startup>" (qg-elisp-child--probe-failure failure) collection-failures))

(defun qg-elisp-child--probe-execute
    (root suite requested origins tests forms definitions assertions
          outcomes failures errors collection-failures)
  "Run SUITE under ROOT for REQUESTED, filling the table arguments."
  (let ((expand (cdr (symbol-function 'ert-deftest)))
        (register (symbol-function 'ert-set-test)))
    (cl-letf (((symbol-function 'ert-deftest)
               (cons 'macro
                     (lambda (&rest definition)
                       (qg-elisp-child--probe-record-form definition forms expand))))
              ((symbol-function 'ert-set-test)
               (lambda (name test)
                 (qg-elisp-child--probe-record-origin
                  name test origins register root))))
      (condition-case failure
          (qg-elisp-child--run-tests
           root suite
           (qg-elisp-child--probe-entry
            requested origins tests forms definitions assertions outcomes failures))
        (error (qg-elisp-child--probe-record-startup
                failure errors collection-failures))))))

(defun qg-elisp-child--probe-run (root suite report request)
  "Probe SUITE under ROOT and write the report for REQUEST."
  (let* ((driver-functions (qg-elisp-child--snapshot-functions qg-elisp-child--functions))
         (qg-elisp-child--suite-functions
          (or qg-elisp-child--suite-functions driver-functions))
         (requested (qg-elisp-child--probe-request request))
         (origins (make-hash-table :test 'equal))
         (errors (make-hash-table :test 'equal))
         (tests (make-hash-table :test 'equal))
         (forms (make-hash-table :test 'equal))
         (definitions (make-hash-table :test 'equal))
         (assertions (make-hash-table :test 'equal))
         (outcomes (make-hash-table :test 'equal))
         (failures (make-hash-table :test 'equal))
         (collection-failures (make-hash-table :test 'equal)))
    (qg-elisp-child--probe-execute
     root suite requested origins tests forms definitions assertions
     outcomes failures errors collection-failures)
    (qg-elisp-child--write report
                           `((tests . ,tests) (outcomes . ,outcomes)
                             (collection_errors . ,errors) (definitions . ,definitions)
                             (assertions . ,assertions) (failures . ,failures)
                             (collection_failures . ,collection-failures)))))


(unless qg-elisp-child--functions
  (setq qg-elisp-child--functions
        (cl-loop for symbol being the symbols
                 when (and (fboundp symbol)
                           (string-prefix-p "qg-elisp-child--" (symbol-name symbol)))
                 collect (cons symbol (symbol-function symbol)))))

(provide 'qg-elisp-child)
;;; qg-elisp-child.el ends here
