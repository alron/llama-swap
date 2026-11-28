package server

import (
	"net/http"

	"github.com/mostlygeek/llama-swap/internal/auth"
	"github.com/mostlygeek/llama-swap/internal/auth/basic"
	"github.com/mostlygeek/llama-swap/internal/auth/form"
	"github.com/mostlygeek/llama-swap/internal/chain"
	"github.com/mostlygeek/llama-swap/internal/config"
	"github.com/mostlygeek/llama-swap/internal/swaputil"
)

// CreateAuthMiddleware returns middleware that lets a request through when
// the handlers in auth.use allow it; see package auth. A config that only sets
// apiKeys uses the basic handler with those keys, and one with neither lets
// every request through.
func CreateAuthMiddleware(cfg config.Config) chain.Middleware {
	return authMiddleware(newAuthChain(cfg))
}

// authMiddleware is c's middleware, which also strips llama-swap's session
// cookies in every mode. A cookie left over from form mode is a credential
// that upstreams and peers never need.
func authMiddleware(c *auth.Chain) chain.Middleware {
	return func(next http.Handler) http.Handler {
		return c.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			form.StripSessionCookies(r.Header)
			next.ServeHTTP(w, r)
		}))
	}
}

// newAuthChain builds the handlers named in auth.use, in order, the way New
// picks a router from routing.router.use.
func newAuthChain(cfg config.Config) *auth.Chain {
	a := cfg.EffectiveAuth()
	var handlers []auth.CheckHandler
	for _, name := range a.Use {
		switch name {
		case config.AuthBasic:
			handlers = append(handlers, basic.New(a.Settings.Basic))
		case config.AuthForm:
			handlers = append(handlers, form.New(a.Settings.Form))
		case config.AuthDeny:
			// Every chain ends by denying what no handler allowed.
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
