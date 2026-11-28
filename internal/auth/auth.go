// Package auth decides whether a request may proceed.
//
// Each way of authenticating is a CheckHandler in its own package under
// internal/auth. The config's auth.use lists the handlers in effect, in the
// order they are asked; the first to allow a request lets it through, and a
// request none of them allows is denied. An empty list allows everything.
//
// Allow only answers yes or no. A handler that also needs to shape what
// happens around that answer implements one of the optional interfaces,
// which the chain discovers by type assertion:
//
//   - Denier writes the response to a request the chain denied, such as a
//     Basic challenge or a redirect to a login page.
//   - Admitter wraps the requests its handler allowed, to set response
//     headers or cookies or bound the request's context.
//   - RouteProvider registers routes the handler needs, such as a login page.
//
// Allow also names the identity it let in, such as a named key, and the
// config's auth.access limits identities by those names. Authentication (who
// a request is, decided here) and authorization (what that identity may do,
// decided after the request's model is known) stay separate, so a new
// handler gets access rules without implementing any.
//
// Adding a handler, such as OAuth, takes:
//
//   - a package internal/auth/<name> with a type implementing CheckHandler,
//     and whichever optional interfaces it needs (a login redirect is a
//     Denier, a callback a RouteProvider, a session an Admitter);
//   - its name and settings in config.AuthSettings, validated with the rest
//     of auth.use, and its identities in config's AuthConfig.identities so
//     auth.access can name them;
//   - a case for it in the server's newAuthChain.
package auth

import (
	"context"
	"crypto/subtle"
	"net/http"

	"github.com/mostlygeek/llama-swap/internal/config"
	"github.com/mostlygeek/llama-swap/internal/swaputil"
)

// CheckHandler is one way of authenticating a request.
type CheckHandler interface {
	// Allow reports whether r may proceed. When it may, who names the
	// identity it authenticated, such as a key's name, or is empty for an
	// anonymous one; it is never a credential. auth.access limits identities
	// by these names, whichever handler reports them. A non-nil error denies
	// r at once, without asking the handlers after this one, and a *Denial
	// carries the status and message to answer with.
	Allow(r *http.Request) (allowed bool, who string, err error)
}

// Denier answers a request the chain denied. The chain asks the first
// handler in auth.use that implements it. err is the error that stopped the
// chain, or nil when no handler allowed the request.
type Denier interface {
	Deny(w http.ResponseWriter, r *http.Request, err error)
}

// Admitter wraps next for the requests its own handler allowed.
type Admitter interface {
	Admit(next http.Handler) http.Handler
}

// RouteProvider registers routes its handler needs. They are served without
// passing through the chain, so they must check requests themselves.
type RouteProvider interface {
	Routes(mux *http.ServeMux)
}

// Deny is the handler for auth.use's deny: it allows nothing. A chain ends by
// denying what no handler allowed anyway, so deny only matters on its own,
// where it denies every request instead of leaving the chain empty, which
// would allow everything.
type Deny struct{}

func (Deny) Allow(*http.Request) (bool, string, error) { return false, "", nil }

// Denial is an error that denies a request with a specific status, such as a
// 403 for credentials sent from another site.
type Denial struct {
	Status  int
	Message string
}

func (d *Denial) Error() string { return d.Message }

// Chain asks its handlers, in order, whether a request may proceed.
type Chain struct {
	handlers []CheckHandler
}

// NewChain returns a chain asking handlers in the given order. With no
// handlers it allows every request.
func NewChain(handlers ...CheckHandler) *Chain {
	return &Chain{handlers: handlers}
}

// Middleware returns next guarded by the chain.
func (c *Chain) Middleware(next http.Handler) http.Handler {
	if len(c.handlers) == 0 {
		return next
	}
	admitted := make([]http.Handler, len(c.handlers))
	for i, h := range c.handlers {
		admitted[i] = next
		if a, ok := h.(Admitter); ok {
			admitted[i] = a.Admit(next)
		}
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		for i, h := range c.handlers {
			allowed, who, err := h.Allow(r)
			if err != nil {
				c.deny(w, r, err)
				return
			}
			if allowed {
				admitted[i].ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), whoKey{}, who)))
				return
			}
		}
		c.deny(w, r, nil)
	})
}

// Routes registers the routes of every handler that has some.
func (c *Chain) Routes(mux *http.ServeMux) {
	for _, h := range c.handlers {
		if p, ok := h.(RouteProvider); ok {
			p.Routes(mux)
		}
	}
}

func (c *Chain) deny(w http.ResponseWriter, r *http.Request, err error) {
	for _, h := range c.handlers {
		if d, ok := h.(Denier); ok {
			d.Deny(w, r, err)
			return
		}
	}
	WriteDenial(w, r, err)
}

// WriteDenial is the default answer to a denied request: a *Denial's status
// and message, or a plain 401.
func WriteDenial(w http.ResponseWriter, r *http.Request, err error) {
	if d, ok := err.(*Denial); ok {
		swaputil.SendResponse(w, r, d.Status, d.Message)
		return
	}
	swaputil.SendResponse(w, r, http.StatusUnauthorized, "unauthorized: invalid or missing API key")
}

type whoKey struct{}

// Who returns the identity the chain's handler let the request in as, or ""
// for an anonymous one, when no chain ran, or when it allows everything.
func Who(ctx context.Context) string {
	who, _ := ctx.Value(whoKey{}).(string)
	return who
}

// MatchKey returns the key in keys whose value equals provided, comparing in
// constant time so response timing does not reveal how much of a guess was
// right.
func MatchKey(keys config.Keys, provided string) (config.Key, bool) {
	if provided == "" {
		return config.Key{}, false
	}
	for _, key := range keys {
		if subtle.ConstantTimeCompare([]byte(provided), []byte(key.Value)) == 1 {
			return key, true
		}
	}
	return config.Key{}, false
}
