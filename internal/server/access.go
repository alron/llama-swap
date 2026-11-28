package server

import (
	"fmt"
	"net/http"
	"strings"

	"github.com/mostlygeek/llama-swap/internal/auth"
	"github.com/mostlygeek/llama-swap/internal/chain"
	"github.com/mostlygeek/llama-swap/internal/config"
	"github.com/mostlygeek/llama-swap/internal/swaputil"
)

// auth.access is the second half of auth. The auth chain decides who a
// request is (auth.Who); the middleware here decides what that identity may
// do. A key without an access entry may do everything, so without auth.access
// both middlewares are left out entirely.

// accessFor returns the access entry limiting the identity r was let in as.
func accessFor(cfg config.Config, r *http.Request) (config.AccessConfig, bool) {
	return cfg.EffectiveAuth().AccessFor(auth.Who(r.Context()))
}

func passThrough(next http.Handler) http.Handler { return next }

// createAccessModelMiddleware lets a limited key through only for the models
// its entry lists. It reads the model the client named, before profiles and
// selectors rewrite the request to the model they pick, so granting a
// selector or a profile pin grants whatever it picks.
func createAccessModelMiddleware(cfg config.Config) chain.Middleware {
	if len(cfg.EffectiveAuth().Access) == 0 {
		return passThrough
	}
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			entry, limited := accessFor(cfg, r)
			if !limited {
				next.ServeHTTP(w, r)
				return
			}
			model, err := requestedModel(r, cfg)
			if bodyErr := bodyTooLargeFrom(err); bodyErr != nil {
				swaputil.SendResponse(w, r, bodyErr.status, bodyErr.message)
				return
			}
			if err != nil || !entry.AllowsModel(cfg, model) {
				swaputil.SendResponse(w, r, http.StatusForbidden, fmt.Sprintf("forbidden: this key may not use model %q", model))
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}

// requestedModel returns the model r names, from an /upstream/<model>/ path
// or from the body or query.
func requestedModel(r *http.Request, cfg config.Config) (string, error) {
	if strings.HasPrefix(r.URL.Path, "/upstream/") {
		data, err := swaputil.FetchContext(r, cfg)
		return data.Model, err
	}
	return swaputil.ExtractModel(r)
}

// createAccessRefuseMiddleware refuses limited keys on every route that is
// not for using a model: the web UI, the /api/ endpoints, logs, /unload and
// the rest. A limited key is for an API client of its models.
func createAccessRefuseMiddleware(cfg config.Config) chain.Middleware {
	if len(cfg.EffectiveAuth().Access) == 0 {
		return passThrough
	}
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if _, limited := accessFor(cfg, r); limited {
				swaputil.SendResponse(w, r, http.StatusForbidden, "forbidden: this key may only use the models auth.access lists for it")
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}
