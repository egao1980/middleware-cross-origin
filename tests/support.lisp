;;;; Test support: Clack envs and a guarded app.

(in-package #:middleware-cross-origin/tests)

(defvar *inner-calls* 0)

(defun inner-app (env)
  (declare (ignore env))
  (incf *inner-calls*)
  (list 200 (list :content-type "text/plain") (list "inner")))

(defun env (&key (method :post) fetch-site fetch-mode origin host cookie (uri "/page")
              (remote-addr "127.0.0.1") (port 8080))
  "A Clack env; a NIL header or REMOTE-ADDR is left out."
  (let ((headers (make-hash-table :test #'equal))
        (q (position #\? uri)))
    (loop for (name value) in (list (list "sec-fetch-site" fetch-site)
                                    (list "sec-fetch-mode" fetch-mode) (list "origin" origin)
                                    (list "host" host) (list "cookie" cookie))
          when value do (setf (gethash name headers) value))
    (append (list :request-method method
                  :request-uri uri
                  :path-info (subseq uri 0 (or q (length uri)))
                  :query-string (and q (subseq uri (1+ q)))
                  :url-scheme "http"
                  :server-port port
                  :headers headers)
            (and remote-addr (list :remote-addr remote-addr)))))

(defun request (&rest keys)
  (make-instance 'clack-request :env (apply #'env keys)))

(defun guard (&rest keys)
  "A cross-origin handler in front of INNER-APP."
  (apply #'make-handler '(cross-origin-handler clack-handler) :app #'inner-app keys))

(defun outcome (app env)
  "→ (values status ran-p body) of APP on ENV."
  (let* ((before *inner-calls*)
         (response (funcall app env)))
    (values (first response) (/= before *inner-calls*) (first (third response)))))

(defun rule-of (decision)
  (let ((rule (stack-policy:decision-rule decision)))
    (and rule (stack-policy:policy-rule-id rule))))
