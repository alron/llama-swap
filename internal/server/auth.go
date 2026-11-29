package server

import (
	"fmt"
	"net"
	"net/http"
	"strings"

	"github.com/mostlygeek/llama-swap/internal/auth"
	"github.com/mostlygeek/llama-swap/internal/auth/basic"
	"github.com/mostlygeek/llama-swap/internal/auth/form"
	"github.com/mostlygeek/llama-swap/internal/chain"
	"github.com/mostlygeek/llama-swap/internal/config"
	"github.com/mostlygeek/llama-swap/internal/logmon"
	"github.com/mostlygeek/llama-swap/internal/swaputil"
	"github.com/mostlygeek/llama-swap/internal/tailcat"
)

// CreateAuthMiddleware returns middleware that lets a request through when
// the handlers in auth.use allow it; see package auth. A config that only sets
// apiKeys uses the basic handler with those keys, and one with neither lets
// every request through.
func CreateAuthMiddleware(cfg config.Config) chain.Middleware {
	return authMiddleware(newAuthChain(cfg, nil), nil)
}

// authMiddleware is c's middleware behind throttle's gate, which also strips
// llama-swap's session cookies in every mode. A cookie left over from form
// mode is a credential that upstreams and peers never need.
func authMiddleware(c *auth.Chain, throttle *authThrottle) chain.Middleware {
	return func(next http.Handler) http.Handler {
		return throttle.gate(c.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			checkDone(r)
			form.StripSessionCookies(r.Header)
			next.ServeHTTP(w, r)
		})))
	}
}

// newAuthChain builds the handlers named in auth.use, in order, the way New
// picks a router from routing.router.use.
func newAuthChain(cfg config.Config, report auth.Reporter) *auth.Chain {
	a := cfg.EffectiveAuth()
	var handlers []auth.CheckHandler
	for _, name := range a.Use {
		switch name {
		case config.AuthBasic:
			handlers = append(handlers, basic.New(a.Settings.Basic, report))
		case config.AuthForm:
			handlers = append(handlers, form.New(a.Settings.Form, report))
		case config.AuthDeny:
			handlers = append(handlers, auth.Deny{})
		}
	}
	return auth.NewChain(handlers...)
}

// CreateRequestContextMiddleware returns middleware that extracts model and
// auth info from the request into the context. Requests where no model can be
// identified are rejected with a 404, and bodies over the size cap with a 413.
//
// JSON and multipart bodies without a Content-Length are first read here, so
// this is where their size cap is usually hit.
func CreateRequestContextMiddleware(cfg config.Config) chain.Middleware {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			r = markInflightStart(r)
			data, err := swaputil.FetchContext(r, cfg)
			if err != nil {
				if bodyErr := bodyTooLargeFrom(err); bodyErr != nil {
					swaputil.SendResponse(w, r, bodyErr.status, bodyErr.message)
					return
				}
				swaputil.SendError(w, r, swaputil.ErrNoModelInContext)
				return
			}
			_ = data
			next.ServeHTTP(w, r)
		})
	}
}

// authLogger writes auth events to the proxy log, which reaches stdout by
// default, as single lines with a fixed "auth: <event>" prefix so a tool such
// as fail2ban can match them. addr is the connection's address, or with
// security.trustedProxies the client a trusted proxy relayed for, which is
// then logged as proxy. A forwarded address that was not believed is what
// the client or a proxy claims, so it is logged apart from addr. Every value
// a client sent is quoted and clipped, and a key is never logged, only its
// name.
func authLogger(log *logmon.Monitor) auth.Reporter {
	return func(r *http.Request, e auth.Event) {
		var b strings.Builder
		addr, proxy := requestAddr(r)
		fmt.Fprintf(&b, "auth: %s addr=%s", e.Kind, addr)
		if proxy != "" {
			fmt.Fprintf(&b, " proxy=%s", proxy)
		}
		if forwarded, ok := unverifiedClaim(r); ok {
			fmt.Fprintf(&b, " forwarded=%q", clip(forwarded))
		}
		if node, ok := tailcat.NodeKeyFromContext(r.Context()); ok {
			fmt.Fprintf(&b, " tailcat=%s", node)
		}
		if e.Who != "" {
			fmt.Fprintf(&b, " key=%s", e.Who)
		}
		if e.Model != "" {
			fmt.Fprintf(&b, " model=%q", clip(e.Model))
		}
		fmt.Fprintf(&b, " method=%q path=%q", clip(r.Method), clip(r.URL.Path))
		switch e.Kind {
		case auth.Login, auth.Logout:
			log.Infof("%s", b.String())
		default:
			log.Warnf("%s", b.String())
		}
	}
}

// clip shortens a value a client sent to what an auth log line needs, so one
// request cannot write a huge line or fill the log history.
func clip(s string) string {
	const max = 200
	if len(s) <= max {
		return s
	}
	return s[:max] + "..."
}

// connectionHost is the host of the connection's own remote address.
func connectionHost(r *http.Request) string {
	if host, _, err := net.SplitHostPort(r.RemoteAddr); err == nil {
		return host
	}
	return r.RemoteAddr
}
