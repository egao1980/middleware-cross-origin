(defsystem "middleware-cross-origin"
  :version "0.1.0"
  :description "middleware-protocol mixin CROSS-ORIGIN-HANDLER: 403 for a request a browser sent from another origin (Fetch Metadata, then Origin against Host) and for a Host that is not the server's (DNS rebinding), decided on policy-protocol"
  :author "Nikolai Matiushev"
  :license "MIT"
  :depends-on ((:version "middleware-protocol" "0.4.0")
               (:version "middleware-backend-clack" "0.2.0")
               ;; ORIGIN-GUARD-HANDLER decides the Host names
               (:version "middleware-cors" "0.4.0")
               (:version "policy-protocol" "0.4.1")
               (:version "logic-protocol" "0.5.0")
               (:version "logic-backend-datalog" "0.5.0")
               (:version "ip-protocol" "0.3.0"))
  :pathname "src"
  :serial t
  :components ((:file "package")
               (:file "cross-origin"))
  :in-order-to ((test-op (test-op "middleware-cross-origin/tests"))))

(defsystem "middleware-cross-origin/tests"
  :depends-on ("middleware-cross-origin"
               (:version "middleware-token-gate" "0.1.0")
               (:version "crypto-backend-ironclad" "0.2.2")
               (:version "rove" "0.15.1")
               (:version "rove-fixtures" "0.1.2"))
  :pathname "tests"
  :serial t
  :components ((:file "package")
               (:file "support")
               (:file "origin-test")
               (:file "host-test")
               (:file "handler-test"))
  :perform (test-op (o c)
             (unless (symbol-call :rove :run c)
               (error "tests failed for ~A" (component-name c)))))
