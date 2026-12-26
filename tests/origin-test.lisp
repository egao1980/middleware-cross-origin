;;;; The Origin rule, moved with its table from rpc-backend-htmx 0.9.0
;;;; (tests/cross-origin-test.lisp, tests/policy-test.lisp).

(in-package #:middleware-cross-origin/tests)

(deftest-parametrize origin-rule
    ((method fetch-site origin host allowed)
     :ids ("post-no-headers" "same-origin" "none" "same-site" "cross-site" "fetch-site-wins-over-origin"
           "same-origin-wins-over-a-foreign-origin" "unknown-fetch-site" "fetch-site-is-exact"
           "origin-matches-host" "origin-with-port" "origin-host-any-case" "foreign-origin"
           "other-port" "null-origin" "origin-without-host" "origin-without-scheme"
           "get-is-safe" "get-cross-site-is-safe" "put" "patch" "delete")
     (:post nil nil nil t)
     (:post "same-origin" nil nil t)
     (:post "none" nil nil t)
     (:post "same-site" nil nil nil)
     (:post "cross-site" nil nil nil)
     (:post "cross-site" "http://localhost" "localhost" nil)
     (:post "same-origin" "https://evil.example" "localhost" t)
     (:post "sideways" nil nil nil)
     (:post "Same-Origin" nil nil nil)
     (:post nil "http://localhost" "localhost" t)
     (:post nil "http://localhost:8080" "localhost:8080" t)
     (:post nil "http://LOCALHOST" "localhost" t)
     (:post nil "https://evil.example" "localhost" nil)
     (:post nil "http://localhost:8080" "localhost" nil)
     (:post nil "null" "localhost" nil)
     (:post nil "http://localhost" nil nil)
     (:post nil "localhost" "localhost" nil)
     (:get nil "https://evil.example" "localhost" t)
     (:get "cross-site" nil nil t)
     (:put "cross-site" nil nil nil)
     (:patch "same-site" nil nil nil)
     (:delete nil "http://localhost:3000" "localhost:8080" nil))
  (multiple-value-bind (status ran body)
      (outcome (wrap-cross-origin #'inner-app)
               (env :method method :fetch-site fetch-site :origin origin :host host))
    (ok (= (if allowed 200 403) status))
    (ok (eq allowed ran) "the app runs only for an allowed request")
    (ok (equal (if allowed "inner" "Cross-origin request") body))))

(defun %go-verdict (method fetch-site fetch-mode origin host)
  "The rule as a COND (rpc-backend-htmx 0.6.0), with the GET rule of 0.2.0: the
oracle."
  (let ((separator (and origin (search "://" origin)))
        (same-site-p (member fetch-site '("same-origin" "none") :test #'equal)))
    (cond ((member method '(:get :head :options))
           (if (and (not (eq method :options)) fetch-site (not same-site-p)
                    fetch-mode (string/= fetch-mode "navigate"))
               :refuse
               :allow))
          (fetch-site (if same-site-p :allow :refuse))
          ((null origin) :allow)
          ((and separator host
                (string-equal origin host :start1 (+ separator 3)))
           :allow)
          (t :refuse))))

(deftest origin-policy-matches-the-cond
  ;; :ANY: the Host rule is host-test.lisp's.
  (let ((handler (guard :cross-origin-allowed-hosts :any)) (cases 0) (mismatches '()))
    (dolist (method '(:get :head :options :post :put :delete :patch))
      (dolist (fetch-site '(nil "" "same-origin" "none" "same-site" "cross-site"
                            "Same-Origin" "NONE" "sideways"))
        (dolist (fetch-mode '(nil "navigate" "no-cors"))
          (dolist (origin '(nil "" "null" "localhost" "http://localhost" "http://LOCALHOST"
                            "https://localhost" "http://localhost:8080" "https://evil.example"))
            (dolist (host '(nil "" "localhost" "localhost:8080" "LocalHost"))
              (incf cases)
              (let ((old (%go-verdict method fetch-site fetch-mode origin host))
                    (new (if (cross-origin-refusal
                              (cross-origin-decision
                               handler (request :method method :fetch-site fetch-site
                                                :fetch-mode fetch-mode :origin origin :host host)))
                             :refuse
                             :allow)))
                (unless (eq old new)
                  (push (list method fetch-site fetch-mode origin host old new) mismatches))))))))
    (ok (= 8505 cases))
    (ok (null mismatches) (format nil "mismatches: ~s" (reverse mismatches)))))

(deftest-parametrize cross-origin-get
    ((method fetch-site fetch-mode uri origin options allowed)
     :ids '("link" "img" "fetch" "websocket" "sibling-port-fetch" "head" "options"
            "unknown-mode" "no-mode" "no-metadata" "same-origin-fetch" "typed-url"
            "trusted-fetch" "trusted-img-sends-no-origin" "any-origin"
            "public-prefix" "public-path" "public-path-is-whole" "public-prefix-only"
            "public-dot-dot" "public-is-for-get")
     :rows '((:get "cross-site" "navigate" "/x" nil () t)
             (:get "cross-site" "no-cors" "/x?id=1" nil () nil)
             (:get "cross-site" "cors" "/x" "https://evil.example" () nil)
             (:get "cross-site" "websocket" "/x" "https://evil.example" () nil)
             (:get "same-site" "cors" "/x" "http://localhost:3000" () nil)
             (:head "cross-site" "no-cors" "/x" nil () nil)
             (:options "cross-site" "cors" "/x" "https://evil.example" () t)
             (:get "cross-site" "Navigate" "/x" nil () nil)
             (:get "cross-site" nil "/x" nil () t)
             (:get nil nil "/x" nil () t)
             (:get "same-origin" "cors" "/x" nil () t)
             (:get "none" "navigate" "/x" nil () t)
             (:get "cross-site" "cors" "/x" "https://app.example"
                   (:trusted-origins ("https://app.example")) t)
             (:get "cross-site" "no-cors" "/x" nil (:trusted-origins ("https://app.example")) nil)
             (:get "cross-site" "no-cors" "/x" nil (:trusted-origins t) t)
             (:get "cross-site" "no-cors" "/assets/a.js?v=1" nil (:public-paths ("/assets/")) t)
             (:get "cross-site" "no-cors" "/logo.png" nil (:public-paths ("/assets/" "/logo.png")) t)
             (:get "cross-site" "no-cors" "/logo.png/x" nil (:public-paths ("/logo.png")) nil)
             (:get "cross-site" "no-cors" "/assets" nil (:public-paths ("/assets/")) nil)
             (:get "cross-site" "no-cors" "/assets/../x" nil (:public-paths ("/assets/")) nil)
             (:post "cross-site" "no-cors" "/assets/a.js" nil (:public-paths ("/assets/")) nil)))
  (multiple-value-bind (status ran)
      (outcome (apply #'wrap-cross-origin #'inner-app options)
               (env :method method :fetch-site fetch-site :fetch-mode fetch-mode :uri uri
                    :origin origin :host "localhost"))
    (ok (= (if allowed 200 403) status))
    (ok (eq allowed ran))))

(deftest cross-origin-get-explains-itself
  (let ((d (cross-origin-decision (guard) (request :method :get :fetch-site "cross-site"
                                                   :fetch-mode "no-cors"))))
    (ok (eq :origin (cross-origin-refusal d)))
    (ok (equal "cross-origin-fetch" (rule-of d)))
    (ok (search "not a navigation" (stack-policy:decision-feedback d)))))

(deftest public-paths-option
  (ok (null (cross-origin-handler-public-paths (guard))) "none by default")
  (ok (equal '("/assets/") (cross-origin-handler-public-paths
                            (guard :cross-origin-public-paths '("/assets/")))))
  (dolist (bad '("/assets/" ("assets/") ("") (:any) t ("/a" . "b")))
    (ok (not (typep bad 'public-paths)) (format nil "type ~s" bad))
    (ok (signals (guard :cross-origin-public-paths bad) 'type-error) (format nil "~s" bad))))

(deftest origin-refusal-explains-itself
  (let ((d (cross-origin-decision (guard) (request :origin "https://evil.example" :host "localhost"))))
    (ok (eq :origin (cross-origin-refusal d)))
    (ok (equal "origin-not-host" (rule-of d)))
    (ok (search "Origin's host is not the Host header" (stack-policy:decision-feedback d))))
  (let ((d (cross-origin-decision (guard) (request :fetch-site "cross-site"))))
    (ok (eq :origin (cross-origin-refusal d)))
    (ok (equal "fetch-site-not-same-origin" (rule-of d)))
    (ok (plusp (length (stack-policy:policy-explain d)))))
  (ok (null (cross-origin-refusal (cross-origin-decision (guard) (request))))))

(deftest-parametrize trusted-origins-let-through
    ((trusted fetch-site origin allowed)
     :ids '("listed" "listed-any-case" "listed-no-fetch-metadata" "second" "other-origin"
            "longer-name" "other-port" "other-scheme" "no-origin" "null" "any" "any-null")
     :rows '((("https://app.example") "cross-site" "https://app.example" t)
             (("https://App.example") "cross-site" "https://app.example" t)
             (("https://app.example") nil "https://app.example" t)
             (("https://a.example" "http://localhost:3000") "same-site" "http://localhost:3000" t)
             (("https://app.example") "cross-site" "https://evil.example" nil)
             (("https://app.example") nil "https://app.example.evil.example" nil)
             (("https://app.example") "cross-site" "https://app.example:8443" nil)
             (("https://app.example") "cross-site" "http://app.example" nil)
             (("https://app.example") "cross-site" nil nil)
             (("https://app.example") "cross-site" "null" nil)
             (t "cross-site" "https://evil.example" t)
             (t nil "null" t)))
  (multiple-value-bind (status ran)
      (outcome (wrap-cross-origin #'inner-app :trusted-origins trusted)
               (env :fetch-site fetch-site :origin origin :host "localhost"))
    (ok (= (if allowed 200 403) status))
    (ok (eq allowed ran))))

(deftest trusted-origins-option
  (ok (null (cross-origin-handler-trusted-origins (guard))) "none by default")
  (ok (equal '("https://a.example")
             (cross-origin-handler-trusted-origins
              (guard :cross-origin-trusted-origins '("https://a.example")))))
  (dolist (bad '("https://a.example" ("a.example") ("null") ("*") ("https://") ("https://a.example/")
                 ("https://a.example/x") ("https://u@a.example") ("https://*.example") ("https://a b")
                 (:any) ("https://a.example" . "x") :any))
    (ok (not (typep bad 'trusted-origins)) (format nil "type ~s" bad))
    (ok (signals (guard :cross-origin-trusted-origins bad) 'type-error) (format nil "~s" bad))
    (ok (signals (wrap-cross-origin #'inner-app :trusted-origins bad) 'type-error)
        (format nil "wrap ~s" bad))))
