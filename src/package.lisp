(defpackage #:middleware-cross-origin
  (:use #:cl #:middleware-protocol #:middleware-backend-clack)
  (:nicknames #:stack-middleware-cross-origin)
  (:documentation "CROSS-ORIGIN-HANDLER, the cross-origin mixin of middleware-protocol for
Clack requests, on policy-protocol (file header of cross-origin.lisp).")
  (:export #:cross-origin-handler
           #:cross-origin-handler-trusted-origins
           #:cross-origin-handler-allowed-hosts
           #:wrap-cross-origin
           ;; option types
           #:trusted-origins
           #:allowed-hosts
           ;; the policy and the decision
           #:cross-origin-policy
           #:cross-origin-decision
           #:cross-origin-refusal
           ;; extension points
           #:cross-origin-answer
           #:cross-origin-forbidden
           #:cross-origin-handler-public-paths
           #:public-paths))
