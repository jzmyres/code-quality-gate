((qg-elisp-generality--assign "(setq sample 2)" "write")
                       (qg-elisp-generality--set "(set 'sample 2)" "write")
                       (qg-elisp-generality--settings
                        "(custom-set-variables '(sample 2))" "write")
                       (qg-elisp-generality--invoke "(funcall #'sample 2)" "call")
                       (qg-elisp-generality-class "(defclass sample () ())" "abstraction")
                       (qg-elisp-generality-custom "(defcustom sample 2 \"Fixture.\")" "custom")
                       (qg-elisp-generality-generic "(cl-defgeneric sample (value))" "function")
                       (qg-elisp-generality-method
                        "(cl-defmethod sample ((value integer)) value)" "method")
                       (qg-elisp-generality-variable "(defconst sample 2)" "binding"))