;;; qg-elisp-child.el --- Measure ERT tests in a child Emacs  -*- lexical-binding: t; -*-

;;; Commentary:

;;; Code:

(require 'cl-lib)
(require 'edebug)
(require 'ert)
(require 'json)
(require 'qg-elisp-mask
         (expand-file-name "qg-elisp-mask"
                           (file-name-directory (or load-file-name byte-compile-current-file))))
(require 'subr-x)

(defvar qg-elisp-child--shard nil
  "Worker index, worker limit and selection handoff path for the active shard.")

(defvar qg-elisp-child--selected-files nil
  "Vector of repository-relative files whose ERT cases run, or nil for all.
A cons (not . FILES) runs the cases defined outside the vector FILES.")

(defvar qg-elisp-child--assignment nil
  "Test positions, worker index and worker count for the active shard.")

(defconst qg-elisp-child--cells
  (list '(fboundp symbol-function fset)
        '(boundp symbol-value set)
        (list #'featurep #'featurep
              (lambda (feature present)
                (setq features (if present
                                   (cons feature features)
                                 (remq feature features))))))
  "Predicate, reader and writer of each thing a symbol can name.")

(defun qg-elisp-child--crossing ()
  "Return a function to call code on the other side.
The driver and the code it measures each keep their own functions,
variables and features under the driver's names, because the measured
code can be another copy of the driver.  Its side starts empty."
  (let ((kinds qg-elisp-child--cells)
        (cells nil))
    (mapatoms
     (lambda (symbol)
       (when (string-match-p "\\`qg-elisp-child\\(?:-\\|\\'\\)"
                             (symbol-name symbol))
         (pcase-dolist (`(,present ,read ,write) kinds)
           (when (funcall present symbol)
             (push (list read write symbol nil) cells))))))
    (lambda (thunk)
      (let ((exchange (lambda ()
                        (dolist (cell cells)
                          (pcase-let ((`(,read ,write ,symbol ,other) cell))
                            (setf (nth 3 cell) (funcall read symbol))
                            (funcall write symbol other))))))
        (funcall exchange)
        (unwind-protect (funcall thunk)
          (funcall exchange))))))

(defun qg-elisp-child--hooks ()
  "Return new Edebug hooks that count visits to instrumented definitions."
  (let ((counts nil))
    (list (lambda (name _args body)
            (let ((caller counts))
              (setcar (get name 'qg-elisp-child-entry) t)
              (setq counts (get name 'edebug-freq-count))
              (unwind-protect (funcall body)
                (setq counts caller))))
          (lambda (index)
            (cl-incf (aref counts index))
            index)
          (lambda (_before index value)
            (cl-incf (aref counts index))
            value))))

(cl-defun qg-elisp-child--instrument (root files &optional (cross (qg-elisp-child--crossing)))
  "Instrument FILES under ROOT and return all definition names, including lambdas.
CROSS evaluates the files on the measured side."
  (let ((names nil)
        (behavior (make-symbol "qg-elisp-child"))
        (edebug-all-defs t))
    (push (cons behavior (qg-elisp-child--hooks)) edebug-behavior-alist)
    (let ((edebug-new-definition-function
           (lambda (name)
             (let ((entry (list nil)))
               (put name 'qg-elisp-child-entry entry)
               (push (list name (car (get name 'edebug))
                           (get name 'edebug-freq-count) entry) names))
             (put name 'edebug-behavior behavior))))
      (dolist (file files)
        (condition-case failure
            (let ((absolute (expand-file-name file root)))
              (with-current-buffer (find-file-noselect absolute)
                (let ((edebug-all-forms
                       (seq-some (lambda (entry) (eq (car-safe (car entry)) 'progn))
                                 (qg-elisp-mask-entries (point-min) (point-max))))
                      (load-file-name absolute)
                      (load-true-file-name (file-truename absolute)))
                  (funcall cross (lambda () (eval-buffer nil nil absolute))))))
          (error (error "Instrumenting %s: %s" file (error-message-string failure))))))
    names))

(cl-defun qg-elisp-child--run-tests
    (root suite &optional (run #'ert-run-tests-batch) (cross (qg-elisp-child--crossing)))
  "Load SUITE under ROOT, intercepting one batch invocation with RUN.
CROSS loads the suite and calls each test on the measured side, where
a test that runs ERT itself reaches the original `ert-run-test'."
  (let ((calls 0)
        (run-test (symbol-function 'ert-run-test))
        stats)
    (cl-letf (((symbol-function 'ert-run-test)
               (lambda (test)
                 (cl-letf (((symbol-function 'ert-run-test) run-test))
                   (funcall cross (lambda () (funcall run-test test))))))
              ((symbol-function 'ert-run-tests-batch-and-exit)
               (lambda (&optional selector)
                 (cl-incf calls)
                 (when (> calls 1)
                   (error "ert-run-tests-batch-and-exit called more than once"))
                 (setq stats (funcall cross (lambda () (funcall run selector)))))))
      (condition-case failure
          (funcall cross (lambda () (load (expand-file-name suite root) nil t)))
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

(defun qg-elisp-child--journal-event (journal event id)
  "Append EVENT for test ID with its wall time to JOURNAL."
  (when journal
    (let ((create-lockfiles nil))
      (write-region
       (concat (qg-elisp-mask-json-encode (list event id (float-time))) "\n")
       nil journal t 'silent))))

(defun qg-elisp-child--timed-test (run test &optional journal)
  "Run TEST via RUN, record CPU seconds and JOURNAL events when available."
  (let* ((id (and journal (qg-elisp-child--test-id test)))
         (children-start (qg-elisp-child--waited-cpu))
         (start (and (fboundp 'current-cpu-time) (current-cpu-time))))
    (qg-elisp-child--journal-event journal "started" id)
    (unwind-protect
        (let* ((result (funcall run test))
               (end (and start (current-cpu-time)))
               (children-end (qg-elisp-child--waited-cpu)))
          (puthash test (qg-elisp-child--cpu-delta start end children-start children-end)
                   qg-elisp-child--cpu-times)
          result)
      (qg-elisp-child--journal-event journal "ended" id))))

(defun qg-elisp-child--test-file (test)
  "Return the file defining TEST relative to `default-directory', or nil."
  (when-let* ((file (ert-test-file-name test)))
    (file-relative-name file)))

(defun qg-elisp-child--condition-fields (result expected)
  "Report memory exhaustion even when RESULT was EXPECTED."
  (let ((condition (when (ert-test-result-with-condition-p result)
                     (ert-test-result-with-condition-condition result))))
    (append
     (when (eq condition memory-signal-data)
       '((memory_exhausted . t)))
     (unless expected
       `((condition . ,(if condition
                           (with-temp-buffer
                             (insert "    ")
                             (let ((print-escape-newlines t)
                                   (print-level ert-batch-print-level)
                                   (print-length ert-batch-print-length))
                               (ert--pp-with-indentation-and-newline condition))
                             (string-trim-right (buffer-string)))
                         (ert-string-for-test-result result nil))))))))

(defun qg-elisp-child--test-result (test result position start end)
  "Return TEST's native RESULT, POSITION, START and END as a JSON object."
  (let ((id (qg-elisp-child--test-id test))
        (expected (ert-test-result-expected-p test result)))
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
      ,@(qg-elisp-child--condition-fields result expected))))

(defun qg-elisp-child--definition (root definition)
  "Return DEFINITION's coverage relative to ROOT, with per-stop visit counts."
  (pcase-let ((`(,name ,position ,counts ,entry) definition))
    `((symbol . ,(symbol-name name))
      (file . ,(file-relative-name (buffer-file-name (marker-buffer position)) root))
      (position . ,(marker-position position))
      (stop_points . ,(length counts))
      (reached . ,(cl-count-if (lambda (count) (> count 0)) counts))
      (entered . ,(if (car entry) t :json-false))
      (visits . ,(copy-sequence counts)))))

(defun qg-elisp-child--write (file document)
  "Write DOCUMENT as JSON to FILE."
  (let ((create-lockfiles nil))
    (with-temp-file file
      (insert (qg-elisp-mask-json-encode document)))))

(defun qg-elisp-child--worker-count (index limit selection ready)
  "Return the shard count SELECTION needs within LIMIT.
The worker with INDEX zero publishes it to READY."
  (let ((workers (max 1 (min limit (length selection))))
        (staged (concat ready ".tmp")))
    (when (= index 0)
      (qg-elisp-child--write staged workers)
      (rename-file staged ready))
    workers))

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

(defun qg-elisp-child--selected-tests (selection)
  "Return SELECTION's ERT cases that `qg-elisp-child--selected-files' chooses."
  (pcase-let ((`(,remove . ,files)
               (pcase qg-elisp-child--selected-files
                 ('nil '(cl-remove-if . []))
                 (`(not . ,excluded) (cons #'cl-remove-if excluded))
                 (chosen (cons #'cl-remove-if-not chosen)))))
    (funcall remove
             (lambda (test)
               (seq-contains-p files (qg-elisp-child--test-file test)))
             selection)))

(cl-defun qg-elisp-child--suite-report
    (root suite &optional (cross (qg-elisp-child--crossing)) journal)
  "Load SUITE under ROOT and return its statistics and selection details.
CROSS calls the measured code and JOURNAL receives test events."
  (let* ((report (vector nil nil nil))
         (run (lambda (selector)
                (pcase-let* ((`(,index ,limit ,ready) qg-elisp-child--shard)
                             (selection (qg-elisp-child--selected-tests
                                         (ert-select-tests selector t)))
                             (positions (qg-elisp-child--positions selection))
                             (workers (qg-elisp-child--worker-count
                                       index limit selection ready))
                             (qg-elisp-child--assignment
                              (list positions index workers)))
                  (aset report 0
                        (vconcat (mapcar #'qg-elisp-child--test-id selection)))
                  (aset report 1 positions)
                  (aset report 2 (> workers 1))
                  (ert-run-tests-batch
                   (qg-elisp-child--execution-selector
                    selector selection workers))))))
    (cons (qg-elisp-child--run-tests
           root suite
           (lambda (selector)
             (let ((run-test (symbol-function 'ert-run-test)))
               (cl-letf (((symbol-function 'ert-run-test)
                          (lambda (test)
                            (qg-elisp-child--timed-test run-test test journal))))
                 (funcall run (or selector t)))))
           cross)
          (append report nil))))

(defun qg-elisp-child--run
    (root files suite result-file shard selected-files)
  "Instrument FILES under ROOT, run SUITE and write JSON to RESULT-FILE.
ROOT is a staged copy.  Run one batch suite and report its results and
Edebug stop-point counts.  SHARD lists the worker index, the worker limit
and the path that receives the worker count.
SELECTED-FILES is a vector of the repository-relative test files whose
tests run, (not . FILES) for the tests outside FILES, or nil for every test."
  (let ((default-directory root)
        (cross (qg-elisp-child--crossing))
        (qg-elisp-child--shard shard)
        (qg-elisp-child--selected-files selected-files)
        (journal (concat (file-name-sans-extension result-file) ".jsonl"))
        (qg-elisp-child--cpu-times (make-hash-table :test 'eq)))
    (condition-case failure
        (let ((names (qg-elisp-child--instrument root files cross)))
          (pcase-let ((`(,stats ,ids ,positions ,_sharded)
                       (qg-elisp-child--suite-report root suite cross journal)))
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
                                               names)))))))
      (error
       (qg-elisp-child--write result-file `((error . ,(error-message-string failure))))
       (kill-emacs 1)))))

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
        (when (consp file)
          (error "ERT test %s has more than one registration: %s"
                 id (string-join (reverse file) ", ")))
        (when (gethash id tests)
          (error "Duplicate selected ERT test %s" id))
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

(defun qg-elisp-child--probe-failure-rows (condition phase)
  "Return the failure rows for CONDITION raised in PHASE, with its message."
  (vconcat (mapcar (lambda (row)
                     (vconcat row (vector phase (error-message-string condition) [])))
                   (qg-elisp-child--probe-failure condition))))

(defun qg-elisp-child--probe-result-outcome (test result)
  "Return the outcome string for ERT RESULT of TEST, or nil."
  (when (ert-test-result-p result)
    (cond ((ert-test-skipped-p result) "skipped")
          ((not (ert-test-result-expected-p test result)) "failed")
          ((ert-test-result-with-condition-p result) "expected failure")
          (t "passed"))))

(defun qg-elisp-child--probe-record-result (test result outcomes failures)
  "Record OUTCOMES and FAILURES for ERT RESULT of TEST.
Each entry in FAILURES is the count of executed assertions before the
failure rows."
  (let ((id (qg-elisp-child--test-id test))
        (outcome (qg-elisp-child--probe-result-outcome test result)))
    (when outcome
      (puthash id outcome outcomes)
      (puthash id (cons (length (ert-test-result-should-forms result))
                        (if (ert-test-result-with-condition-p result)
                            (qg-elisp-child--probe-failure-rows
                             (ert-test-result-with-condition-condition result)
                             "body")
                          []))
               failures))))

(defun qg-elisp-child--probe-outcomes (selected outcomes failures)
  "Run ERT cases in SELECTED, storing results in OUTCOMES and FAILURES."
  (when selected
    (let ((pending (qg-elisp-child--positions selected))
          (stats (ert-run-tests-batch (cons 'member selected))))
      (cl-loop for test across (ert--stats-tests stats)
               for result across (ert--stats-test-results stats)
               for start across (ert--stats-test-start-times stats)
               unless (and start (gethash test pending))
               do (error "ERT result without a start for %s" (qg-elisp-child--test-id test))
               do (remhash test pending)
               do (qg-elisp-child--probe-record-result test result outcomes failures)))))

(defun qg-elisp-child--probe-record-definition (id form definitions assertions)
  "Record definition text and assertion digest for ERT ID and FORM.
The text holds one element of FORM per line.  Store results in DEFINITIONS
and ASSERTIONS."
  (let ((print-length nil) (print-level nil) (print-circle t))
    (let ((print-escape-newlines t))
      (puthash id (mapconcat #'prin1-to-string (cons 'ert-deftest form) "\n") definitions))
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
  "Record the file of ERT NAME in ORIGINS and register TEST with REGISTER.
ROOT is the directory that the file is relative to.  A further
registration makes the entry a list of every file."
  (when load-file-name
    (let* ((id (symbol-name name))
           (file (file-relative-name load-file-name root))
           (known (gethash id origins)))
      (puthash id (if known (cons file (ensure-list known)) file) origins)))
  (funcall register name test))

(defun qg-elisp-child--probe-record-startup (failure errors collection-failures)
  "Record suite startup FAILURE in ERRORS and COLLECTION-FAILURES."
  (puthash "<suite startup>" (error-message-string failure) errors)
  (puthash "<suite startup>" (qg-elisp-child--probe-failure-rows failure "load")
           collection-failures))

(defun qg-elisp-child--probe-execute
    (root suite requested origins tests forms definitions assertions
          outcomes failures errors collection-failures)
  "Run SUITE under ROOT for REQUESTED, filling the table arguments.
The suite calls the recorders where the probe's names are not its own."
  (let ((expand (cdr (symbol-function 'ert-deftest)))
        (register (symbol-function 'ert-set-test))
        (record-form (symbol-function 'qg-elisp-child--probe-record-form))
        (record-origin (symbol-function 'qg-elisp-child--probe-record-origin)))
    (cl-letf (((symbol-function 'ert-deftest)
               (cons 'macro
                     (lambda (&rest definition)
                       (funcall record-form definition forms expand))))
              ((symbol-function 'ert-set-test)
               (lambda (name test)
                 (funcall record-origin name test origins register root))))
      (condition-case failure
          (qg-elisp-child--run-tests
           root suite
           (qg-elisp-child--probe-entry
            requested origins tests forms definitions assertions outcomes failures))
        (error
         (clrhash outcomes)
         (qg-elisp-child--probe-record-startup failure errors collection-failures))))))

(defun qg-elisp-child--probe-key (id suite tests)
  "Return the key of case ID as SUITE collects it.
The table TESTS maps it to its file."
  (vector id (gethash id tests) suite 1 1 ""))

(defun qg-elisp-child--probe-run (root suite report request)
  "Probe SUITE under ROOT and write the report for REQUEST.
A replay selects each requested case by its ID and file."
  (let* ((rows (qg-elisp-child--probe-request request))
         (requested
          (when (vectorp rows)
            (let ((files (make-hash-table :test 'equal)))
              (cl-loop for row across rows
                       when (equal (seq-drop row 2) (vector suite 1 1 ""))
                       do (puthash (aref row 0) (aref row 1) files))
              files)))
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
    (qg-elisp-child--write
     report
     `((tests . ,(cl-loop for id being the hash-keys of tests
                          vconcat (list (vector (qg-elisp-child--probe-key id suite tests)
                                                (gethash id definitions)
                                                (gethash id assertions)))))
       (receipts . ,(cl-loop for id being the hash-keys of outcomes using (hash-values outcome)
                             for (executed . failed) = (gethash id failures)
                             vconcat (list (vector (qg-elisp-child--probe-key id suite tests)
                                                   outcome executed failed))))
       (collection_errors . ,errors)
       (collection_failures . ,collection-failures)
       (input_missing . :json-false)))))

(provide 'qg-elisp-child)
;;; qg-elisp-child.el ends here
