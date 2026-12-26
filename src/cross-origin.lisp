;;;; middleware-cross-origin: refuses a request a browser sent from another
;;;; origin, as a middleware-protocol mixin. The Origin rule moved out of
;;;; rpc-backend-htmx 0.9.0 (middleware-token-gate#2), same behaviour and tests;
;;;; the Host rule is new (rpc-backend-htmx#45).
;;;;
;;;; Why. A page the user visits can post a form to any address the browser
;;;; reaches, 127.0.0.1 included, with no script and no CORS preflight. A cookie
;;;; does not stop it: SameSite looks at the site, not the origin, so a page on
;;;; another port of the same host or on a sibling subdomain still sends the
;;;; cookie. And a page whose own name is made to resolve to 127.0.0.1 (DNS
;;;; rebinding) is same-origin for the browser: Origin, Host and Sec-Fetch-Site
;;;; all agree, and it can read the answers.
;;;;
;;;; CROSS-ORIGIN-HANDLER (a mixin, subclass of HANDLER)
;;;;   Initargs and readers:
;;;;   :CROSS-ORIGIN-TRUSTED-ORIGINS, CROSS-ORIGIN-HANDLER-TRUSTED-ORIGINS, of
;;;;     type TRUSTED-ORIGINS, else TYPE-ERROR:
;;;;       NIL (default) — only the server's own origin;
;;;;       a list of origins as a browser sends them, "https://app.example" or
;;;;         "http://localhost:3000" (no path, no wildcard, no default port),
;;;;         compared whole with the Origin header, any case;
;;;;       T — no Origin rule: any web page the user visits can post here.
;;;;   :CROSS-ORIGIN-ALLOWED-HOSTS, CROSS-ORIGIN-HANDLER-ALLOWED-HOSTS, of type
;;;;     ALLOWED-HOSTS, else TYPE-ERROR:
;;;;       NIL (default) — a loopback peer must ask for a loopback name
;;;;         ("localhost", "127.0.0.1", "[::1]"); for another peer the Host is
;;;;         not checked;
;;;;       a list of "name" (any port) or "name:port" — every request must ask
;;;;         for one of these or a loopback name;
;;;;       :ANY — no Host rule.
;;;;   :CROSS-ORIGIN-PUBLIC-PATHS, CROSS-ORIGIN-HANDLER-PUBLIC-PATHS, of type
;;;;     PUBLIC-PATHS, else TYPE-ERROR: a list (default NIL) of paths other sites may
;;;;     load with GET, such as assets: "/logo.png" is that path, "/assets/" is
;;;;     everything under it (a path with ".." never is). Compared with :PATH-INFO.
;;;;
;;;; Per request, HANDLE :AROUND on (CROSS-ORIGIN-HANDLER CLACK-REQUEST) returns
;;;; (CROSS-ORIGIN-ANSWER handler request) when that is not NIL (refused, nothing
;;;; inside runs), else (CALL-NEXT-METHOD). Another request class passes: it does
;;;; not come from a browser. The first rule that refuses decides:
;;;;   Host, every method:
;;;;   0. A "host" header that is not allowed (above) → refused, as is a
;;;;      malformed one. The names are ORIGIN-GUARD-HANDLER's to decide
;;;;      (middleware-cors, ORIGIN-GUARD-DECISION, its :HOST check), asked without
;;;;      the server's port: rebinding changes the name, and a forwarded port
;;;;      (ssh -L) is legitimate. No Host header → allowed: every browser sends
;;;;      one (over HTTP/2, :authority, which a server may not copy to Host).
;;;;      The peer is the env's :REMOTE-ADDR. A server that listens on loopback
;;;;      has only loopback peers, and the app cannot learn the listen address
;;;;      (:SERVER-NAME is the Host header). No or an unreadable :REMOTE-ADDR
;;;;      counts as loopback.
;;;;   Origin, the rule of Go's net/http CrossOriginProtection (Go 1.25), and one
;;;;   more for GET (0.2.0, rpc-backend-htmx#43):
;;;;   1. :REQUEST-METHOD :GET, :HEAD or :OPTIONS (safe) → allowed, except a GET or
;;;;      HEAD with a "sec-fetch-mode" other than "navigate" and a
;;;;      "sec-fetch-site" that rule 3 refuses, from an origin rule 2 does not
;;;;      trust, to a path that is not public → refused: an <img>, a script's fetch
;;;;      or a WebSocket on another page. Links, window.open, a GET form and an
;;;;      <iframe> are navigations and pass, so a handler that changes something
;;;;      must still not answer a GET. No Fetch Metadata → allowed. An <img> sends
;;;;      no Origin: a listed origin does not let it through, a public path does.
;;;;   2. The "origin" header is one of TRUSTED-ORIGINS (STRING-EQUAL), or that is
;;;;      T → allowed.
;;;;   3. A "sec-fetch-site" header → allowed when it is exactly "same-origin" or
;;;;      "none" (a typed URL, a bookmark); any other value → refused.
;;;;   4. No Sec-Fetch-Site and no "origin" header → allowed: not a browser (every
;;;;      current one sends Origin on a cross-origin POST), or one from before
;;;;      Fetch Metadata, which sends neither on a same-origin request. A Referer
;;;;      is not read.
;;;;   5. An Origin and no Sec-Fetch-Site (browsers send Fetch Metadata only to
;;;;      https and loopback addresses) → allowed when its host, the text after
;;;;      its first "://", is STRING-EQUAL to the "host" header; anything else
;;;;      ("null", no "://", no Host header, another host or port) → refused. The
;;;;      scheme is not compared (Host carries none): HSTS covers it.
;;;; A reverse proxy that rewrites Host needs the public origin in
;;;; TRUSTED-ORIGINS (rule 5); one on the same machine that passes the public Host
;;;; on needs that name in ALLOWED-HOSTS (rule 0).
;;;;
;;;; Rules 0, 1, 3 and 5 are the policy-protocol policy CROSS-ORIGIN-POLICY, ids
;;;; "host-not-allowed", "cross-origin-fetch", "fetch-site-not-same-origin",
;;;; "origin-not-host"; the rest is its default permit. Header values never become
;;;; facts (policy names are case-folded; rule 3 is not): each test is made here,
;;;; only its result is one.
;;;;
;;;; (CROSS-ORIGIN-DECISION handler request) → the policy decision for REQUEST.
;;;; (CROSS-ORIGIN-REFUSAL decision) → NIL (allowed), :HOST or :ORIGIN.
;;;; CROSS-ORIGIN-ANSWER handler request → NIL or a response. Generic: a subclass
;;;;   may wrap it (an :AROUND turning a condition into an error response).
;;;; CROSS-ORIGIN-FORBIDDEN handler request decision → the refusal. Default: 403,
;;;;   text/plain, "Host not allowed" or "Cross-origin request". It never echoes a
;;;;   header value.
;;;; (WRAP-CROSS-ORIGIN app &key trusted-origins allowed-hosts public-paths) → a
;;;;   Clack app: APP behind a CROSS-ORIGIN-HANDLER with these options.

(in-package #:middleware-cross-origin)

;;; Options

(defun %proper-list-p (object)
  (and (listp object) (ignore-errors (list-length object)) t))

(defun %origin-char-p (char)
  ;; ASCII ranges on purpose: ALPHANUMERICP is true for "é".
  (or (char<= #\a char #\z) (char<= #\A char #\Z) (char<= #\0 char #\9)
      (find char "-_.")))

(defun %origin-string-p (object)
  "True for an origin as a browser sends it: scheme://host or scheme://host:port,
no path, no userinfo, no wildcard."
  (and (stringp object)
       (let ((separator (search "://" object)))
         (and separator
              (plusp separator)
              (< (+ separator 3) (length object))
              (every (lambda (char) (or (%origin-char-p char) (char= char #\+)))
                     (subseq object 0 separator))
              (every (lambda (char) (or (%origin-char-p char) (find char ":[]")))
                     (subseq object (+ separator 3)))))))

(defun %trusted-origins-p (object)
  (or (eq object t)
      (and (%proper-list-p object) (every #'%origin-string-p object))))

(deftype trusted-origins ()
  "NIL, T or a list of origins, each scheme://host or scheme://host:port."
  '(satisfies %trusted-origins-p))

(defun %host-guard (allowed-hosts)
  "The ORIGIN-GUARD-HANDLER that decides Host names. It never handles a request."
  (make-instance 'stack-middleware-cors:origin-guard-handler
                 :origin-guard-allowed-hosts allowed-hosts))

(defun %allowed-hosts-p (object)
  (handler-case (and (%host-guard object) t)
    (stack-middleware-cors:origin-guard-option-error () nil)))

(deftype allowed-hosts ()
  "NIL, :ANY or a list of \"name\" / \"name:port\" strings."
  '(satisfies %allowed-hosts-p))

(defun %public-paths-p (object)
  (and (%proper-list-p object)
       (every (lambda (path)
                (and (stringp path) (plusp (length path)) (char= #\/ (char path 0))))
              object)))

(deftype public-paths ()
  "A list of paths, each starting with \"/\"."
  '(satisfies %public-paths-p))

(defclass cross-origin-handler (handler)
  ((%trusted-origins :initarg :cross-origin-trusted-origins :initform nil
                     :reader cross-origin-handler-trusted-origins)
   (%allowed-hosts :initarg :cross-origin-allowed-hosts :initform nil
                   :reader cross-origin-handler-allowed-hosts)
   (%public-paths :initarg :cross-origin-public-paths :initform nil
                  :reader cross-origin-handler-public-paths)
   (%host-guard :initform nil :reader %handler-host-guard))
  (:documentation "Mixin refusing (403) a Clack request from another origin or for a
Host that is not the server's (file header)."))

(defmethod initialize-instance :after ((handler cross-origin-handler) &key)
  (with-slots ((origins %trusted-origins) (hosts %allowed-hosts) (paths %public-paths)
               (guard %host-guard))
      handler
    (check-type origins trusted-origins
                "NIL, T or a list of origins, each scheme://host or scheme://host:port")
    (check-type hosts allowed-hosts "NIL, :ANY or a list of \"name\" / \"name:port\" strings")
    (check-type paths public-paths "a list of paths, each starting with \"/\"")
    (setf guard (%host-guard hosts))))

;;; The Host rule

(defun %header (env name)
  (let ((headers (getf env :headers)))
    (and (hash-table-p headers) (values (gethash name headers)))))

(defun %loopback-peer-p (env)
  "True unless ENV's peer is known to be another machine (file header, rule 0)."
  (let ((address (getf env :remote-addr)))
    (or (not (stringp address))
        (handler-case (stack-ip:ip-loopback-p (stack-ip:parse-ip address))
          ;; Translate only: a peer that cannot be read is checked.
          (stack-ip:ip-error () t)))))

(defun %host-refused-p (handler env)
  (let ((host (%header env "host"))
        (allowed (cross-origin-handler-allowed-hosts handler)))
    (and host
         (not (eq allowed :any))
         (or allowed (%loopback-peer-p env))
         ;; Only the Host: no Origin, no port the server is bound to.
         (let ((headers (make-hash-table :test 'equal)))
           (setf (gethash "host" headers) host)
           (eq :host (stack-middleware-cors:origin-guard-decision-refusal
                      (stack-middleware-cors:origin-guard-decision
                       (%handler-host-guard handler)
                       (make-instance 'clack-request
                                      :env (list :url-scheme (getf env :url-scheme)
                                                 :headers headers)))))))))

;;; The policy

(stack-policy:defpolicy cross-origin-policy (:default :permit)
  ;; The facts make the forbids exclusive, so the header's order is kept.
  (forbid :id "host-not-allowed" :when (host-refused)
          :feedback "the Host header is not a name of this server (:cross-origin-allowed-hosts)")
  (forbid :id "fetch-site-not-same-origin"
          :when (and (not (host-refused)) (unsafe-method) (not (origin-trusted))
                     (fetch-site) (not (fetch-site-trusted)))
          :feedback "Sec-Fetch-Site is neither same-origin nor none")
  (forbid :id "cross-origin-fetch"
          :when (and (not (host-refused)) (not-navigation) (not (origin-trusted))
                     (fetch-site) (not (fetch-site-trusted)))
          :feedback "a GET from another origin that is not a navigation (Sec-Fetch-Mode)")
  (forbid :id "origin-not-host"
          :when (and (not (host-refused)) (unsafe-method) (not (origin-trusted))
                     (not (fetch-site)) (origin) (not (origin-host-matches)))
          :feedback "no Sec-Fetch-Site, and the Origin's host is not the Host header"))

(defun %safe-method-p (method)
  (member method '(:get :head :options)))

(defun %public-path-p (handler path)
  "True when PATH, a request's :PATH-INFO, is under one of HANDLER's public paths
(file header)."
  (and (stringp path)
       (not (search ".." path))
       (some (lambda (public)
               (if (char= #\/ (char public (1- (length public))))
                   (and (<= (length public) (length path))
                        (string= public path :end2 (length public)))
                   (string= public path)))
             (cross-origin-handler-public-paths handler))))

(defun %facts (handler env)
  "The policy's context facts for ENV (file header)."
  (let* ((method (getf env :request-method))
         (fetch-site (%header env "sec-fetch-site"))
         (fetch-mode (%header env "sec-fetch-mode"))
         (origin (%header env "origin"))
         (host (%header env "host"))
         (trusted (cross-origin-handler-trusted-origins handler))
         (separator (and origin (search "://" origin))))
    (append
     (when (%host-refused-p handler env) (list '(host-refused)))                ; 0.
     (unless (%safe-method-p method) (list '(unsafe-method)))                   ; 1.
     (when (and (member method '(:get :head))
                fetch-mode (string/= fetch-mode "navigate")
                (not (%public-path-p handler (getf env :path-info))))
       (list '(not-navigation)))
     (when (or (eq trusted t)                                                   ; 2.
               (and origin (member origin trusted :test #'string-equal)))
       (list '(origin-trusted)))
     (when fetch-site (list '(fetch-site)))                                     ; 3.
     (when (and fetch-site (or (string= fetch-site "same-origin")
                               (string= fetch-site "none")))
       (list '(fetch-site-trusted)))
     (when origin (list '(origin)))                                             ; 4.
     (when (and separator host                                                  ; 5.
                (string-equal origin host :start1 (+ separator 3)))
       (list '(origin-host-matches))))))

(defun %decide (facts)
  (stack-policy:evaluate-policy 'cross-origin-policy (list :action "request" :context facts)))

(defun cross-origin-decision (handler request)
  "CROSS-ORIGIN-POLICY's decision for REQUEST (file header)."
  (check-type handler cross-origin-handler)
  (check-type request clack-request)
  (%decide (%facts handler (clack-request-env request))))

(defun cross-origin-refusal (decision)
  "NIL when DECISION allows the request, else what was refused: :HOST or :ORIGIN."
  (cond ((not (eq :forbid (stack-policy:decision-effect decision))) nil)
        ((equal "host-not-allowed"
                (stack-policy:policy-rule-id (stack-policy:decision-rule decision)))
         :host)
        (t :origin)))

;;; The protocol

(defgeneric cross-origin-answer (handler request)
  (:documentation "NIL when REQUEST may go on, else the refusal (file header)."))

(defgeneric cross-origin-forbidden (handler request decision)
  (:documentation "The refusal of REQUEST (file header)."))

(defmethod cross-origin-forbidden ((handler cross-origin-handler) request decision)
  (declare (ignore request))
  (list 403 (list :content-type "text/plain; charset=utf-8")
        (list (ecase (cross-origin-refusal decision)
                (:host "Host not allowed")
                (:origin "Cross-origin request")))))

(defmethod cross-origin-answer ((handler cross-origin-handler) (request clack-request))
  (let ((facts (%facts handler (clack-request-env request))))
    ;; None of these facts: allowed without a policy run (a followed link, a
    ;; GET with no Fetch Metadata).
    (when (intersection '((host-refused) (unsafe-method) (not-navigation)) facts :test #'equal)
      (let ((decision (%decide facts)))
        (when (cross-origin-refusal decision)
          (cross-origin-forbidden handler request decision))))))

(defmethod handle :around ((handler cross-origin-handler) (request clack-request))
  "The refusal, else the inner layers (file header)."
  (or (cross-origin-answer handler request)
      (call-next-method)))

(defun wrap-cross-origin (app &key trusted-origins allowed-hosts public-paths)
  "A Clack app: APP behind a CROSS-ORIGIN-HANDLER (file header)."
  (clack-app (make-handler '(cross-origin-handler clack-handler)
                           :app app
                           :cross-origin-trusted-origins trusted-origins
                           :cross-origin-allowed-hosts allowed-hosts
                           :cross-origin-public-paths public-paths)))
