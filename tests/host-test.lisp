;;;; The Host rule: DNS rebinding (rpc-backend-htmx#45).

(in-package #:middleware-cross-origin/tests)

(deftest-parametrize host-rule-by-default
    ((method host remote-addr allowed)
     :ids ("rebound-get" "rebound-post" "rebound-head" "rebound-options" "rebound-ipv6-peer"
           "rebound-mapped-peer" "rebound-other-127" "rebound-peer-unknown" "rebound-peer-unreadable"
           "look-alike" "look-alike-127" "malformed" "empty"
           "localhost" "localhost-any-case" "127.0.0.1" "ipv6" "forwarded-port" "no-port"
           "no-host-header" "lan-peer")
     (:get "attacker.example:8080" "127.0.0.1" nil)
     (:post "attacker.example:8080" "127.0.0.1" nil)
     (:head "attacker.example:8080" "127.0.0.1" nil)
     (:options "attacker.example:8080" "127.0.0.1" nil)
     (:get "attacker.example:8080" "::1" nil)
     (:get "attacker.example:8080" "::ffff:127.0.0.1" nil)
     (:get "attacker.example:8080" "127.0.0.2" nil)
     (:get "attacker.example:8080" nil nil)
     (:get "attacker.example:8080" "unix:" nil)
     (:get "localhost.attacker.example:8080" "127.0.0.1" nil)
     (:get "127.0.0.1.attacker.example" "127.0.0.1" nil)
     (:get "localhost:80:80" "127.0.0.1" nil)
     (:get "" "127.0.0.1" nil)
     (:get "localhost:8080" "127.0.0.1" t)
     (:get "LOCALHOST:8080" "127.0.0.1" t)
     (:post "127.0.0.1:8080" "127.0.0.1" t)
     (:post "[::1]:8080" "::1" t)
     (:get "localhost:9000" "127.0.0.1" t)
     (:get "localhost" "127.0.0.1" t)
     (:get nil "127.0.0.1" t)
     (:get "app.example" "192.168.1.20" t))
  (multiple-value-bind (status ran body)
      (outcome (wrap-cross-origin #'inner-app)
               ;; what a rebound page sends: Origin names the Host, both headers agree
               (env :method method :host host :remote-addr remote-addr
                    :origin (and host (concatenate 'string "http://" host))
                    :fetch-site "same-origin"))
    (ok (= (if allowed 200 403) status))
    (ok (eq allowed ran))
    (ok (equal (if allowed "inner" "Host not allowed") body))))

(deftest-parametrize host-rule-with-names
    ((allowed-hosts host remote-addr allowed)
     :ids '("listed" "listed-any-port" "listed-lan-peer" "loopback-names-stay" "other-name"
            "other-name-lan-peer" "subdomain" "with-port" "with-another-port" "any")
     :rows '((("mini.local") "mini.local:8080" "127.0.0.1" t)
             (("mini.local") "mini.local:9000" "127.0.0.1" t)
             (("mini.local") "mini.local:8080" "192.168.1.20" t)
             (("mini.local") "localhost:8080" "127.0.0.1" t)
             (("mini.local") "attacker.example:8080" "127.0.0.1" nil)
             (("mini.local") "attacker.example:8080" "192.168.1.20" nil)
             (("mini.local") "x.mini.local:8080" "127.0.0.1" nil)
             (("mini.local:8080") "mini.local:8080" "127.0.0.1" t)
             (("mini.local:8080") "mini.local:9000" "127.0.0.1" nil)
             (:any "attacker.example:8080" "127.0.0.1" t)))
  (multiple-value-bind (status ran)
      (outcome (wrap-cross-origin #'inner-app :allowed-hosts allowed-hosts)
               (env :method :get :host host :remote-addr remote-addr))
    (ok (= (if allowed 200 403) status))
    (ok (eq allowed ran))))

(deftest host-rule-is-apart-from-the-origins
  (testing "trusted origins do not name hosts"
    (dolist (trusted '(t ("http://attacker.example:8080")))
      (ok (= 403 (outcome (wrap-cross-origin #'inner-app :trusted-origins trusted)
                          (env :host "attacker.example:8080"
                               :origin "http://attacker.example:8080"))))))
  (testing "an allowed host does not trust a foreign origin"
    (ok (= 403 (outcome (wrap-cross-origin #'inner-app :allowed-hosts '("mini.local"))
                        (env :host "localhost:8080" :origin "http://mini.local:8080")))))
  (let ((d (cross-origin-decision (guard) (request :host "attacker.example"
                                                   :fetch-site "cross-site"))))
    (ok (eq :host (cross-origin-refusal d)) "the Host is checked first")
    (ok (equal "host-not-allowed" (rule-of d)))
    (ok (search ":cross-origin-allowed-hosts" (stack-policy:decision-feedback d))
        "the feedback names the option")))

(deftest allowed-hosts-option
  (ok (null (cross-origin-handler-allowed-hosts (guard))) "NIL by default")
  (ok (equal '("mini.local")
             (cross-origin-handler-allowed-hosts (guard :cross-origin-allowed-hosts '("mini.local")))))
  (dolist (bad '("mini.local" t ("bad host!") (42) ("a" . "b") ("a:b") ("http://a")))
    (ok (not (typep bad 'allowed-hosts)) (format nil "type ~s" bad))
    (ok (signals (guard :cross-origin-allowed-hosts bad) 'type-error) (format nil "~s" bad))))
