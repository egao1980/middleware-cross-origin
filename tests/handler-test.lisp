;;;; The mixin: composition, extension points, other requests.

(in-package #:middleware-cross-origin/tests)

(defclass own-answer (cross-origin-handler) ())

(defmethod cross-origin-forbidden ((handler own-answer) request decision)
  (declare (ignore request))
  (list 403 '(:content-type "text/html") (list (format nil "no: ~(~a~)" (cross-origin-refusal decision)))))

(deftest a-subclass-gives-its-own-403
  (let ((app (clack-app (make-handler '(own-answer clack-handler) :app #'inner-app))))
    (ok (equal "no: origin" (nth-value 2 (outcome app (env :fetch-site "cross-site")))))
    (ok (equal "no: host" (nth-value 2 (outcome app (env :host "attacker.example")))))))

(deftest an-allowed-request-has-no-answer
  (ok (null (cross-origin-answer (guard) (request :fetch-site "same-origin"))))
  (ok (null (cross-origin-answer (guard) (request :method :get :host "localhost"))))
  (ok (= 403 (first (cross-origin-answer (guard) (request :fetch-site "same-site"))))))

(defclass plain-handler (handler) ())
(defmethod handle ((handler plain-handler) request)
  (declare (ignore request))
  :handled)

(deftest another-request-class-passes
  (ok (eq :handled (handle (make-handler '(cross-origin-handler plain-handler))
                           (make-instance 'middleware-protocol:request)))))

(defparameter +token+ "Tk_0123456789abcdefghijklmnopqrstuvwxyz-ABC")

(defun gate-cookie (app)
  "The gate's session cookie, by the one-time URL."
  (let ((cookie (getf (second (funcall app (env :method :get :host "localhost:8080"
                                                :uri (stack-middleware-token-gate:token-gate-url
                                                      "/page" +token+))))
                      :set-cookie)))
    (subseq cookie 0 (position #\; cookie))))

(deftest the-token-gate-needs-this-mixin
  ;; middleware-token-gate#2: a page on another port is same-site, so its POST
  ;; carries the SameSite=Strict cookie.
  (flet ((posted (mixins)
           (let* ((app (clack-app (make-handler mixins :app #'inner-app :token-gate-token +token+)))
                  (cookie (gate-cookie app)))
             (list (outcome app (env :cookie cookie :host "localhost:8080"
                                     :fetch-site "same-site" :origin "http://localhost:3000"))
                   (outcome app (env :cookie cookie :host "localhost:8080"
                                     :fetch-site "same-origin" :origin "http://localhost:8080"))))))
    (ok (equal '(200 200) (posted '(stack-middleware-token-gate:token-gate-handler clack-handler)))
        "the gate alone lets the other port in")
    (ok (equal '(403 200) (posted '(stack-middleware-token-gate:token-gate-handler
                                    cross-origin-handler clack-handler)))
        "the pair refuses it")))
