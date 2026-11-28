package server

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"

	"github.com/mostlygeek/llama-swap/internal/auth"
	"github.com/mostlygeek/llama-swap/internal/chain"
	"github.com/mostlygeek/llama-swap/internal/config"
	"github.com/mostlygeek/llama-swap/internal/swaputil"
	"github.com/tidwall/gjson"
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
func createAccessModelMiddleware(cfg config.Config, report auth.Reporter) chain.Middleware {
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
			model, err := requestedModel(r)
			if bodyErr := bodyTooLargeFrom(err); bodyErr != nil {
				swaputil.SendResponse(w, r, bodyErr.status, bodyErr.message)
				return
			}
			if errors.Is(err, errAmbiguousModel) {
				swaputil.SendResponse(w, r, http.StatusBadRequest, "bad request: "+err.Error())
				return
			}
			if err != nil || !entry.AllowsModel(cfg, model) {
				report.Report(r, auth.Event{Kind: auth.AccessDenied, Who: auth.Who(r.Context()), Model: model})
				swaputil.SendResponse(w, r, http.StatusForbidden, fmt.Sprintf("forbidden: this key may not use model %q", model))
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}

// errAmbiguousModel refuses a request naming more than one model.
var errAmbiguousModel = errors.New("the request names more than one model")

// requestedModel returns the model r names. llama-swap routes on the first
// model it finds, but an upstream or peer may read another: the last of
// repeated JSON keys, or the form field rather than ?model=. So the check
// requires every model r carries, in its query, JSON body or form fields, to
// be the same one.
func requestedModel(r *http.Request) (string, error) {
	model, err := swaputil.ExtractModel(r)
	if err != nil {
		return "", err
	}
	names := map[string]bool{}
	add := func(name string) {
		if name != "" {
			names[name] = true
		}
	}
	add(model)
	for _, name := range r.URL.Query()["model"] {
		add(name)
	}
	// ExtractModel parsed a form body into r.Form, query values included.
	for _, name := range r.Form["model"] {
		add(name)
	}
	if strings.Contains(r.Header.Get("Content-Type"), "application/json") {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			return "", err
		}
		r.Body = io.NopCloser(bytes.NewReader(body))
		gjson.ParseBytes(body).ForEach(func(key, value gjson.Result) bool {
			if key.String() == "model" {
				add(value.String())
			}
			return true
		})
	}
	if len(names) > 1 {
		return "", errAmbiguousModel
	}
	return model, nil
}

// createAccessRefuseMiddleware refuses limited keys on every route that is
// not for using a model: the web UI, the /api/ endpoints, /upstream/, logs,
// /unload and the rest. A limited key is for an API client of its models.
func createAccessRefuseMiddleware(cfg config.Config, report auth.Reporter) chain.Middleware {
	if len(cfg.EffectiveAuth().Access) == 0 {
		return passThrough
	}
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if _, limited := accessFor(cfg, r); limited {
				report.Report(r, auth.Event{Kind: auth.AccessDenied, Who: auth.Who(r.Context())})
				swaputil.SendResponse(w, r, http.StatusForbidden, "forbidden: this key may only use the models auth.access lists for it")
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}
