;;; qg-elisp-probe.el --- Probe ERT suites for outcomes and definitions  -*- lexical-binding: t; -*-
;;; Commentary:
;;; Code:

(require 'cl-lib)
(require 'ert)
(require 'json)

(declare-function qg-elisp-stage--test-id "qg-elisp-child" (test))
(declare-function qg-elisp-stage--run-tests "qg-elisp-child" (root suite &optional run))
(declare-function qg-elisp-stage--write "qg-elisp-child" (file document))

(defun qg-elisp-probe--request (request)
  "Return the requested cases from JSON file REQUEST or nil."
  (with-temp-buffer
    (insert-file-contents request)
    (gethash "tests" (json-parse-buffer))))

(defun qg-elisp-probe--collect (selector origins tests)
  "Return ERT cases chosen by SELECTOR.
Record each defining file in ORIGINS and each case in TESTS."
  (let ((selected (ert-select-tests selector t)))
    (dolist (test selected)
      (let* ((id (qg-elisp-stage--test-id test))
             (file (gethash id origins)))
        (unless file (error "No defining source file for %s" id))
        (puthash id file tests)))
    selected))

(defun qg-elisp-probe--assertion-head-p (head)
  "Return whether HEAD names an ERT assertion form."
  (memq head '(should should-not should-error)))

(defun qg-elisp-probe--nested-assertions (form)
  "Collect assertions from each element of list FORM."
  (let (found)
    (while (consp form)
      (setq found (nconc found (qg-elisp-probe--assertions (pop form)))))
    found))

(defun qg-elisp-probe--assertions (form)
  "Collect assertion forms nested in FORM."
  (when (consp form)
    (let ((head (car form)))
      (cond ((qg-elisp-probe--assertion-head-p head) (list form))
            ((eq head 'quote) nil)
            (t (qg-elisp-probe--nested-assertions form))))))

(defun qg-elisp-probe--failure (condition)
  "Classify the ERT failure CONDITION as assertion or missing name."
  (pcase condition
    (`(ert-test-failed . ,_) [["assertion" nil nil]])
    (`(,(or 'void-function 'void-variable) ,(and name (pred symbolp)))
     (vector (vector "missing_definition" (symbol-name name) nil)))
    (_ [["other" nil nil]])))

(defun qg-elisp-probe--result-outcome (test result)
  "Return the outcome string for ERT RESULT of TEST, or nil."
  (when (ert-test-result-p result)
    (cond ((ert-test-skipped-p result) "skipped")
          ((ert-test-result-expected-p test result) "passed")
          (t "failed"))))

(defun qg-elisp-probe--record-result (test result outcomes failures)
  "Record OUTCOMES and FAILURES for ERT RESULT of TEST."
  (let ((id (qg-elisp-stage--test-id test)))
    (let ((outcome (qg-elisp-probe--result-outcome test result)))
      (when outcome (puthash id outcome outcomes)))
    (when (ert-test-result-with-condition-p result)
      (puthash id (qg-elisp-probe--failure
                   (ert-test-result-with-condition-condition result))
               failures))))

(defun qg-elisp-probe--outcomes (selected outcomes failures)
  "Run ERT cases in SELECTED, storing results in OUTCOMES and FAILURES."
  (when selected
    (let ((stats (ert-run-tests-batch (cons 'member selected))))
      (cl-loop for test across (ert--stats-tests stats)
               for result across (ert--stats-test-results stats)
               do (qg-elisp-probe--record-result test result outcomes failures)))))

(defun qg-elisp-probe--record-definition (id form definitions assertions)
  "Record definition text and assertion digest for ERT ID and FORM.
Store results in DEFINITIONS and ASSERTIONS."
  (let ((print-length nil) (print-level nil) (print-circle t))
    (puthash id (prin1-to-string (cons 'ert-deftest form)) definitions)
    (puthash id (secure-hash 'sha256 (prin1-to-string
                                     (qg-elisp-probe--assertions (cddr form))))
             assertions)))

(defun qg-elisp-probe--definitions-report (tests forms definitions assertions)
  "Record definition rows from FORMS into DEFINITIONS and ASSERTIONS.
TESTS supplies the discovered ERT cases."
  (maphash (lambda (id _file)
             (when-let* ((form (gethash id forms)))
               (qg-elisp-probe--record-definition id form definitions assertions)))
           tests))

(defun qg-elisp-probe--entry
    (requested origins tests forms definitions assertions outcomes failures)
  "Return the selector callback for REQUESTED and ORIGINS.
The tables TESTS, FORMS, DEFINITIONS, ASSERTIONS,
OUTCOMES and FAILURES hold results."
  (lambda (selector)
    (let ((selected (qg-elisp-probe--collect (or selector t) origins tests)))
      (if (hash-table-p requested)
          (qg-elisp-probe--outcomes
           (cl-remove-if-not
            (lambda (test)
              (let ((id (qg-elisp-stage--test-id test)))
                (equal (gethash id requested) (gethash id tests))))
            selected)
           outcomes failures)
        (qg-elisp-probe--definitions-report
         tests forms definitions assertions)))))

(defun qg-elisp-probe--record-form (definition forms expand)
  "Record ERT DEFINITION in FORMS and expand it with EXPAND."
  (puthash (symbol-name (car definition)) definition forms)
  (apply expand definition))

(defun qg-elisp-probe--record-origin (name test origins register root)
  "Record the file of ERT NAME in ORIGINS and register TEST with REGISTER."
  (when load-file-name
    (puthash (symbol-name name) (file-relative-name load-file-name root) origins))
  (funcall register name test))

(defun qg-elisp-probe--record-startup (failure errors collection-failures)
  "Record suite startup FAILURE in ERRORS and COLLECTION-FAILURES."
  (puthash "<suite startup>" (error-message-string failure) errors)
  (puthash "<suite startup>" (qg-elisp-probe--failure failure) collection-failures))

(defun qg-elisp-probe--execute
    (root suite requested origins tests forms definitions assertions
          outcomes failures errors collection-failures)
  "Run SUITE under ROOT for REQUESTED, filling the table arguments."
  (let ((expand (cdr (symbol-function 'ert-deftest)))
        (register (symbol-function 'ert-set-test)))
    (cl-letf (((symbol-function 'ert-deftest)
               (cons 'macro
                     (lambda (&rest definition)
                       (qg-elisp-probe--record-form definition forms expand))))
              ((symbol-function 'ert-set-test)
               (lambda (name test)
                 (qg-elisp-probe--record-origin
                  name test origins register root))))
      (condition-case failure
          (qg-elisp-stage--run-tests
           root suite
           (qg-elisp-probe--entry
            requested origins tests forms definitions assertions outcomes failures))
        (error (qg-elisp-probe--record-startup
                failure errors collection-failures))))))

(defun qg-elisp-probe--run (root suite report request)
  "Probe SUITE under ROOT and write the report for REQUEST."
  (let* ((requested (qg-elisp-probe--request request))
         (origins (make-hash-table :test 'equal))
         (errors (make-hash-table :test 'equal))
         (tests (make-hash-table :test 'equal))
         (forms (make-hash-table :test 'equal))
         (definitions (make-hash-table :test 'equal))
         (assertions (make-hash-table :test 'equal))
         (outcomes (make-hash-table :test 'equal))
         (failures (make-hash-table :test 'equal))
         (collection-failures (make-hash-table :test 'equal)))
    (qg-elisp-probe--execute
     root suite requested origins tests forms definitions assertions
     outcomes failures errors collection-failures)
    (qg-elisp-stage--write report
                           `((tests . ,tests) (outcomes . ,outcomes)
                             (collection_errors . ,errors) (definitions . ,definitions)
                             (assertions . ,assertions) (failures . ,failures)
                             (collection_failures . ,collection-failures)))))

(provide 'qg-elisp-probe)
;;; qg-elisp-probe.el ends here
