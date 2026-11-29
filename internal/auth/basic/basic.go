// Package basic is the auth handler llama-swap has always had: a request
// carrying one of a list of API keys may proceed. Clients send the key as
// Authorization: Bearer, x-api-key, or the password of HTTP Basic auth.
package basic

import (
	"net/http"
	"net/url"
	"strings"

	"github.com/mostlygeek/llama-swap/internal/auth"
	"github.com/mostlygeek/llama-swap/internal/config"
	"github.com/mostlygeek/llama-swap/internal/swaputil"
)

// Handler allows requests that carry one of its keys.
type Handler struct {
	keys   config.Keys
	report auth.Reporter
}

// New returns a handler accepting keys, auth.settings.basic, that sends its
// audit events to report.
func New(keys config.Keys, report auth.Reporter) *Handler {
	return &Handler{keys: keys, report: report}
}

var crossSite = &auth.Denial{Status: http.StatusForbidden, Message: "forbidden: cross-site request with browser credentials"}

// PresentedKey returns the key Allow judges r by: Basic's password, a Bearer
// token or x-api-key.
func (h *Handler) PresentedKey(r *http.Request) string {
	return swaputil.ExtractAPIKey(r)
}

// Allow allows a request carrying one of the keys, as that key's name,
// unless the key came in a browser's Basic login on a request another site
// started.
func (h *Handler) Allow(r *http.Request) (bool, string, error) {
	key, ok := auth.MatchKey(h.keys, swaputil.ExtractAPIKey(r))
	if !ok {
		return false, "", nil
	}
	if IsCrossSiteBasicAuth(r) {
		h.report.Report(r, auth.Event{Kind: auth.CrossSite, Who: key.Name})
		return false, "", crossSite
	}
	return true, key.Name, nil
}

// Deny answers with a Basic challenge, so a browser shows its login dialog.
func (h *Handler) Deny(w http.ResponseWriter, r *http.Request, err error) {
	if err == nil {
		if swaputil.ExtractAPIKey(r) != "" {
			h.report.Report(r, auth.Event{Kind: auth.KeyRejected})
		}
		w.Header().Set("WWW-Authenticate", `Basic realm="llama-swap"`)
	}
	auth.WriteDenial(w, r, err)
}

// IsCrossSiteBasicAuth reports a request that carries Basic credentials and
// that another site started (GHSA-g4gp-qf3f-4x4w). After a user logs in
// through the browser's Basic-auth prompt, the browser attaches those
// credentials to every request to this host, including image loads and form
// posts started by any other web page. CORS keeps that page from reading
// responses, but the request still runs (unload, pause, a generation).
//
// Bearer and x-api-key credentials cannot be attached by another page without
// a CORS preflight, so they are not affected, nor are non-browser clients,
// which send neither Sec-Fetch-Site nor Origin.
func IsCrossSiteBasicAuth(r *http.Request) bool {
	scheme, _, _ := strings.Cut(r.Header.Get("Authorization"), " ")
	if !strings.EqualFold(scheme, "basic") {
		return false
	}

	switch r.Header.Get("Sec-Fetch-Site") {
	case "same-origin", "none":
		return false
	case "cross-site", "same-site":
		// A link from another site to the UI is fine; it only renders pages.
		if r.Method == http.MethodGet && r.Header.Get("Sec-Fetch-Mode") == "navigate" &&
			(r.URL.Path == "/ui" || strings.HasPrefix(r.URL.Path, "/ui/")) {
			return false
		}
		return true
	}

	// Browsers without Fetch Metadata: compare Origin with Host on requests
	// that change state.
	origin := r.Header.Get("Origin")
	if origin == "" || r.Method == http.MethodGet || r.Method == http.MethodHead {
		return false
	}
	u, err := url.Parse(origin)
	return err != nil || !strings.EqualFold(u.Host, r.Host)
}
