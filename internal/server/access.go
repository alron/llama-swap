package server

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/mostlygeek/llama-swap/internal/auth"
	"github.com/mostlygeek/llama-swap/internal/chain"
	"github.com/mostlygeek/llama-swap/internal/config"
	"github.com/mostlygeek/llama-swap/internal/process"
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
			who := auth.Who(r.Context())
			// A realtime session names models in its events, which llama-swap
			// reads only the first of and then relays, so it cannot hold a
			// limited key to its models.
			if r.URL.Path == "/v1/realtime" {
				report.Report(r, auth.Event{Kind: auth.AccessDenied, Who: who})
				swaputil.SendResponse(w, r, http.StatusForbidden, "forbidden: this key may only use the models auth.access lists for it, and not over /v1/realtime")
				return
			}
			// After a 101 llama-swap sees nothing more, so a client could send
			// the upstream any request over an upgraded connection. The offer
			// is dropped rather than refused, as a server declining it would,
			// since some clients make it on every request.
			dropUpgrade(r.Header)
			model, err := checkedModel(r)
			if bodyErr := bodyTooLargeFrom(err); bodyErr != nil {
				swaputil.SendResponse(w, r, bodyErr.status, bodyErr.message)
				return
			}
			var unclear *unclearModelError
			if errors.As(err, &unclear) {
				report.Report(r, auth.Event{Kind: auth.UnclearModel, Who: who})
				swaputil.SendResponse(w, r, http.StatusBadRequest, "bad request: "+err.Error())
				return
			}
			if err != nil || !entry.AllowsModel(cfg, model) {
				report.Report(r, auth.Event{Kind: auth.AccessDenied, Who: who, Model: model})
				swaputil.SendResponse(w, r, http.StatusForbidden, fmt.Sprintf("forbidden: this key may not use model %q", model))
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}

// createAccessLoadMiddleware keeps a key with load: false to models already
// running. It runs once the request's model is resolved, after profiles and
// selectors, so a selector picking a stopped model is refused too. A request
// for a stopped model gets the 409 upstream.ignorePaths gives, instead of
// starting it and swapping others out. Peers load models by their own rules.
//
// The model can still stop between this check and the router's decision, so
// the request is also marked as one that may not start a model, which the
// router refuses the same way.
func createAccessLoadMiddleware(s *Server, report auth.Reporter) chain.Middleware {
	limitsLoading := false
	for _, entry := range s.cfg.EffectiveAuth().Access {
		limitsLoading = limitsLoading || !entry.MayLoad()
	}
	if !limitsLoading {
		return passThrough
	}
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			entry, limited := accessFor(s.cfg, r)
			data, ok := swaputil.ReadContext(r.Context())
			if !limited || entry.MayLoad() || !ok || !s.local.Handles(data.ModelID) {
				next.ServeHTTP(w, r)
				return
			}
			if state, running := s.local.RunningModels()[data.ModelID]; !running || state != process.StateReady {
				report.Report(r, auth.Event{Kind: auth.AccessDenied, Who: auth.Who(r.Context()), Model: data.ModelID})
				swaputil.SendResponse(w, r, http.StatusConflict, fmt.Sprintf("model %s is not loaded, and this key may only use models that are", data.ModelID))
				return
			}
			next.ServeHTTP(w, r.WithContext(swaputil.WithoutModelStart(r.Context())))
		})
	}
}

// unclearModelError refuses a limited key's request whose model an upstream
// or peer could read differently from llama-swap.
type unclearModelError struct{ reason string }

func (e *unclearModelError) Error() string { return e.reason }

func unclear(reason string) error { return &unclearModelError{reason} }

// checkedModel returns the one model a limited key's request names, making
// sure whatever reads the request after llama-swap can find no other.
//
// llama-swap routes on the first model it reads, and forwards the request.
// An upstream or peer parses it again, and may read a different one: the
// last of two JSON keys, a key in another case, an object behind junk or in
// another encoding, a form part Go skipped, or a query parameter after a
// semicolon. So the request must be plain enough that every reading agrees:
// one Content-Type, no Content-Encoding, a valid JSON object with exactly
// one model key under any case, and a form body, which is rebuilt from what
// Go parsed so nothing else reaches the upstream.
func checkedModel(r *http.Request) (string, error) {
	// url.ParseQuery fails on a ';' or a bad escape, pairs a lenient reader
	// would still find.
	query, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil {
		return "", unclear("a limited key's query must decode cleanly")
	}
	var names []string
	for key, values := range query {
		if strings.EqualFold(key, "model") {
			names = append(names, values...)
		}
	}

	model, err := swaputil.ExtractModel(r)
	if err != nil {
		return "", err
	}

	if r.Method == http.MethodGet || r.Method == http.MethodHead {
		if r.ContentLength != 0 || len(r.TransferEncoding) > 0 {
			return "", unclear("a limited key's " + r.Method + " request may not carry a body")
		}
	} else {
		if len(r.Header.Values("Content-Type")) > 1 {
			return "", unclear("a limited key's request may carry one Content-Type")
		}
		for _, line := range r.Header.Values("Content-Encoding") {
			for _, enc := range strings.Split(line, ",") {
				if enc = strings.TrimSpace(enc); enc != "" && !strings.EqualFold(enc, "identity") {
					return "", unclear("a limited key's request body may not be encoded")
				}
			}
		}
		raw := r.Header.Get("Content-Type")
		mediaType, _, err := mime.ParseMediaType(raw)
		if err != nil {
			return "", unclear("a limited key's request needs a valid Content-Type")
		}
		// llama-swap picks the body format by searching the header for these
		// names, so the parsed type must be the one it found.
		readAsJSON := strings.Contains(raw, "application/json")
		readAsMultipart := !readAsJSON && strings.Contains(raw, "multipart/form-data")
		// Filters such as stripParams rewrite JSON bodies only, so a JSON
		// endpoint takes nothing else from a limited key.
		if slices.Contains(modelPostJSONRoutes, r.URL.Path) && mediaType != "application/json" {
			return "", unclear("a limited key must send this endpoint a JSON body")
		}
		switch mediaType {
		case "application/json":
			bodyNames, err := jsonModels(r)
			if err != nil {
				return "", err
			}
			names = append(names, bodyNames...)
			// The body was checked as UTF-8 JSON; a charset parameter could
			// have the upstream decode it as something else.
			r.Header.Set("Content-Type", "application/json")
		case "multipart/form-data", "application/x-www-form-urlencoded":
			if readAsJSON || readAsMultipart != (mediaType == "multipart/form-data") {
				return "", unclear("a limited key's Content-Type must name one body format")
			}
			if r.MultipartForm != nil {
				for key := range r.MultipartForm.Value {
					if !plainName(key) {
						return "", unclear("a limited key's form names must be valid UTF-8 without control characters")
					}
				}
				for key, files := range r.MultipartForm.File {
					if strings.EqualFold(key, "model") {
						return "", unclear("a limited key's request may not send model as a file")
					}
					for _, fh := range files {
						if !plainName(key) || !plainName(fh.Filename) {
							return "", unclear("a limited key's form names must be valid UTF-8 without control characters")
						}
					}
				}
			}
			for key, values := range r.PostForm {
				if strings.EqualFold(key, "model") {
					names = append(names, values...)
				}
			}
			if err := swaputil.ReencodeFormBody(r); err != nil {
				return "", err
			}
		default:
			return "", unclear("a limited key's request body must be JSON or a form")
		}
	}

	if len(names) == 0 {
		return "", unclear("the request names no model")
	}
	for _, name := range names {
		if name == "" || name != model {
			return "", unclear("the request names more than one model")
		}
	}
	return model, nil
}

// jsonModels returns the values of every top-level key of a JSON body that
// matches model in any case, refusing a body some parser could read
// differently: anything but one valid JSON object, or a model that is not a
// string.
func jsonModels(r *http.Request) ([]string, error) {
	body, err := io.ReadAll(r.Body)
	if err != nil {
		return nil, err
	}
	r.Body = io.NopCloser(bytes.NewReader(body))
	if !json.Valid(body) || !gjson.ParseBytes(body).IsObject() {
		return nil, unclear("a limited key's request body must be one valid JSON object")
	}
	var names []string
	var notString bool
	gjson.ParseBytes(body).ForEach(func(key, value gjson.Result) bool {
		if strings.EqualFold(key.String(), "model") {
			names = append(names, value.String())
			notString = notString || value.Type != gjson.String
		}
		return true
	})
	if notString {
		return nil, unclear("the request's model must be a string")
	}
	return names, nil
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
			if entry, limited := accessFor(cfg, r); limited && !(entry.UI && uiRoute(r)) {
				report.Report(r, auth.Event{Kind: auth.AccessDenied, Who: auth.Who(r.Context())})
				swaputil.SendResponse(w, r, http.StatusForbidden, "forbidden: this key may only use the models auth.access lists for it")
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}

// dropUpgrade removes an offer to upgrade the connection from h.
func dropUpgrade(h http.Header) {
	h.Del("Upgrade")
	h.Del("HTTP2-Settings")
	var kept []string
	for _, line := range h.Values("Connection") {
		for _, token := range strings.Split(line, ",") {
			token = strings.TrimSpace(token)
			if token != "" && !strings.EqualFold(token, "upgrade") && !strings.EqualFold(token, "HTTP2-Settings") {
				kept = append(kept, token)
			}
		}
	}
	h.Del("Connection")
	if len(kept) > 0 {
		h.Set("Connection", strings.Join(kept, ", "))
	}
}

// plainName reports whether a form name or filename is valid UTF-8 without
// control characters. A line break decoded from an RFC 2231 name could start
// a header of its own, and some parsers drop a whole form over an invalid
// byte, leaving the upstream to fall back to its default model.
func plainName(s string) bool {
	return utf8.ValidString(s) && strings.IndexFunc(s, unicode.IsControl) < 0
}

// uiRoute reports whether r is one of the routes the web UI needs to show a
// limited key with ui: true its own models and requests. Their handlers
// narrow what they return to that key. Everything else the UI can do, such
// as logs, controls and the Help agent, is for keys without limits.
func uiRoute(r *http.Request) bool {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		return false
	}
	switch p := r.URL.Path; {
	case p == "/api/version", p == "/api/events", p == "/api/metrics/activity", p == "/api/metrics/stats":
		return true
	case strings.HasPrefix(p, "/ui/"), strings.HasPrefix(p, "/api/captures/"):
		return true
	}
	return false
}
