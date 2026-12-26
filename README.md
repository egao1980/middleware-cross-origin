# middleware-cross-origin

`cross-origin-handler`, a [middleware-protocol](https://github.com/egao1980/middleware-protocol) mixin that answers 403 to a request a browser sent from another origin, and to a Host that is not the server's. Nothing inside runs.

A page the user visits can post a form to any address the browser reaches, 127.0.0.1 included. A cookie does not stop it: SameSite looks at the site, so a page on another port of the same host still sends it.

- **Origin.** POST, PUT, PATCH, DELETE: Sec-Fetch-Site must be `same-origin` or `none`; without it, Origin must name the Host. Neither header: not a browser, allowed. The rule of Go's `CrossOriginProtection`.
- **Host**, every method: DNS rebinding makes a foreign page same-origin, so the name itself is checked. By default only for a loopback peer, which must ask for `localhost`, `127.0.0.1` or `[::1]`.
- **GET and HEAD** (0.2.0): refused when another origin sent it and it is not a navigation, that is Sec-Fetch-Mode is present and not `navigate`: an `<img>`, a script's `fetch`, a WebSocket. Until 0.1.0 every GET passed, so `<img src="http://127.0.0.1:8080/delete?id=1">` on any page ran the handler. Links, `window.open`, a GET form and an `<iframe>` still pass: a handler that changes something must not answer a GET. A request without Fetch Metadata passes as before.

```lisp
(asdf:load-system "middleware-cross-origin")

(stack-middleware-cross-origin:wrap-cross-origin #'my-clack-app)
```

With a session and the [token gate](https://github.com/egao1980/middleware-token-gate):

```lisp
(stack-middleware-clack:clack-app
 (stack-middleware:make-handler '(stack-middleware-token-gate:token-gate-handler
                                  stack-middleware-cross-origin:cross-origin-handler
                                  stack-middleware-clack:clack-handler)
                                :app #'my-clack-app
                                :token-gate-token token))
```

## Options

| Option | Value |
|---|---|
| `:cross-origin-trusted-origins` | `NIL` (default), a list of origins (`"https://app.example"`), or `T`: no Origin check |
| `:cross-origin-allowed-hosts` | `NIL` (default): loopback names for a loopback peer, any name for another peer. A list (`"name"` or `"name:port"`): these and the loopback names, for every peer. `:any`: no Host check |
| `:cross-origin-public-paths` | `NIL` (default) or a list of paths other sites may load with GET: `"/logo.png"`, or `"/assets/"` for everything under it |

`wrap-cross-origin` takes them as `:trusted-origins`, `:allowed-hosts` and `:public-paths`. A wrong value is a `type-error`.

- **Behind a proxy on the same machine** that passes the public Host on, list that name in `:allowed-hosts`.
- **On a LAN address**, list the names: the default does not check a peer that is not loopback.
- `cross-origin-decision` gives the policy decision (rules `host-not-allowed`, `cross-origin-fetch`, `fetch-site-not-same-origin`, `origin-not-host`), `cross-origin-refusal` says `:host` or `:origin`. A subclass gives its own 403 with a `cross-origin-forbidden` method.
- **Images, fonts, scripts for other sites**: list them in `:public-paths`. `:trusted-origins` does not cover an `<img>`, which sends no Origin.
- Clack requests only; another request class passes through.
- The Host names are checked by `origin-guard-handler` of [middleware-cors](https://github.com/egao1980/middleware-cors). That guard alone suits an API server with known names: it checks Host and Origin on every method.

The file header of `src/cross-origin.lisp` is the specification. Brief: [cl-stack middleware.md](https://github.com/egao1980/cl-stack/blob/main/docs/capabilities/middleware.md).

```sh
cl-repo test --system middleware-cross-origin
```

## License

MIT, see [LICENSE](LICENSE).
