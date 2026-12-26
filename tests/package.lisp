(defpackage #:middleware-cross-origin/tests
  (:use #:cl #:rove #:middleware-protocol #:middleware-backend-clack #:middleware-cross-origin)
  (:documentation "Rove suite of middleware-cross-origin. Specification: the file header of
src/cross-origin.lisp."))

(in-package #:middleware-cross-origin/tests)
