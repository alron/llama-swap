// Package form is the auth handler that gives browsers a login page instead
// of HTTP Basic auth, which password managers often fail to fill. The page
// takes one of the form keys and exchanges it for a signed session cookie;
// API clients keep sending a key as with basic, and still get a Basic
// challenge when they send none. Browsers never see Basic auth here, so form
// replaces basic in auth.use rather than joining it.
package form

import (
	"context"
	"net/http"
	"strings"

	"github.com/mostlygeek/llama-swap/internal/auth"
	"github.com/mostlygeek/llama-swap/internal/auth/basic"
	"github.com/mostlygeek/llama-swap/internal/config"
	"github.com/mostlygeek/llama-swap/internal/swaputil"
)

// Handler allows requests carrying one of its keys or a session cookie from
// its login page.
type Handler struct {
	sessions *sessionAuth
}

// New returns a handler for auth.settings.form that sends its audit events
// to report.
func New(settings config.FormAuthSettings, report auth.Reporter) *Handler {
	sessions := newSessionAuth(settings)
	sessions.report = report
	return &Handler{sessions: sessions}
}

var (
	refused = &auth.Denial{Status: http.StatusForbidden, Message: "forbidden: the request did not come from this llama-swap's own pages"}
	// crossSite matches the basic handler's own refusal.
	crossSite = &auth.Denial{Status: http.StatusForbidden, Message: "forbidden: cross-site request with browser credentials"}
)

// Allow allows a session cookie on a request from this llama-swap's own
// pages, or a request carrying one of the keys, as the name of the key used.
//
// A valid session decides its request, and a key beside it is not judged
// at all: it is not llama-swap's to judge but, say, a key a web UI under
// /upstream/ sends its own server, and it passes through to the upstream.
// Judging it would turn that UI's requests away. Falling back to the session
// only when the key is wrong would be worse: anyone logged in could try
// keys, telling a right one by what it may see, with no wrong one refused,
// counted or logged. With the session deciding, right and wrong keys alike
// are let in as the session, so there is nothing to tell apart, and its
// access is the session's, whatever key it carries.
//
// Where a session does not count, a key is judged on its own: a request
// with no cookie, one from another site, and /unload.
func (h *Handler) Allow(r *http.Request) (bool, string, error) {
	state, sess := sessionNone, session{}
	if !headerKeyOnly(r) {
		if state, sess = h.sessions.check(r); state == sessionValid {
			return true, sess.name, nil
		}
	}
	presented := presentedKey(r)
	if key, ok := auth.MatchKey(h.sessions.keys, presented); ok {
		if basic.IsCrossSiteBasicAuth(r) {
			h.sessions.report.Report(r, auth.Event{Kind: auth.CrossSite, Who: key.Name})
			return false, "", crossSite
		}
		return true, key.Name, nil
	}
	if presented != "" {
		return false, "", nil
	}
	switch state {
	case sessionRefused:
		// 403, not 401: the browser is logged in, and a 401 would send the UI
		// back to the login page in a loop.
		h.sessions.report.Report(r, auth.Event{Kind: auth.CrossSite, Who: sess.name})
		return false, "", refused
	}
	return false, "", nil
}

// PresentedKey returns the key Allow judges r by: none when a valid session
// decides r, and otherwise the key r carries, as presentedKey reads it.
func (h *Handler) PresentedKey(r *http.Request) string {
	if !headerKeyOnly(r) {
		if state, _ := h.sessions.check(r); state == sessionValid {
			return ""
		}
	}
	return presentedKey(r)
}

// presentedKey returns the key r carries, as this handler reads it. A
// browser re-sends Basic credentials it cached from the native dialog,
// perhaps from before form was enabled, which would keep it logged in after
// logging out. A browser logs in through the form instead; Bearer and
// x-api-key are always sent on purpose, so they still count.
func presentedKey(r *http.Request) string {
	if isBrowserRequest(r) {
		return deliberateAPIKey(r)
	}
	return swaputil.ExtractAPIKey(r)
}

// headerKeyOnly reports a route that takes a key in a header but never the
// session cookie: /unload acts on a plain GET or HEAD, which a page on another
// site or port can make a browser send. The UI unloads via POST /api/... .
func headerKeyOnly(r *http.Request) bool {
	return r.URL.Path == "/unload"
}

// Deny answers a browser with the login page, or a bare 401 for a script's
// request, and never with a Basic challenge, which would bring back the
// native dialog form replaces. An API client gets the challenge as before.
func (h *Handler) Deny(w http.ResponseWriter, r *http.Request, err error) {
	browser := isBrowserRequest(r)
	if browser {
		refuseFraming(w)
	}
	// A browser's Basic login is ignored here, not rejected, so a stale one
	// cached from before form was enabled is not reported as a bad key.
	if err == nil && presentedKey(r) != "" {
		h.sessions.report.Report(r, auth.Event{Kind: auth.KeyRejected})
	}
	switch {
	case err != nil:
		auth.WriteDenial(w, r, err)
	case browser && deliberateAPIKey(r) != "":
		// A request that sent a key is a client, not a user who needs the
		// login page. That includes another llama-swap proxying a browser's
		// page load here with a wrong peer key, where a redirect would loop
		// through its own login page.
		swaputil.SendResponse(w, r, http.StatusUnauthorized, "unauthorized: invalid API key")
	case browser && headerKeyOnly(r):
		// The login page would only send the browser back here, where the
		// session does not count, in a loop.
		swaputil.SendResponse(w, r, http.StatusUnauthorized, "unauthorized: this endpoint takes an API key in the Authorization or x-api-key header")
	case browser:
		// Marks this as llama-swap's own "log in" answer, so the UI can tell it
		// from a 401 an upstream or peer passes through, and a llama-swap
		// proxying here as a peer can tell it apart.
		w.Header().Set(swaputil.LoginRequiredHeader, "required")
		if isPageLoad(r) {
			redirectRelative(w, loginRedirect(r), http.StatusSeeOther)
			return
		}
		swaputil.SendResponse(w, r, http.StatusUnauthorized, "unauthorized: log in or provide an API key")
	default:
		w.Header().Set("WWW-Authenticate", `Basic realm="llama-swap"`)
		swaputil.SendResponse(w, r, http.StatusUnauthorized, "unauthorized: invalid or missing API key")
	}
}

// Admit wraps next for the requests Allow let in. A request without a key
// was let in by its session.
//
// A request let in by its session ends when the session does, so a
// long-lived one such as the event stream cannot outlast it; the UI notices
// the stream close and goes to the login page. Its session is renewed when
// the request is the person at the browser doing something (see isActivity)
// that the headers prove came from this instance's own pages. A page load is
// accepted from anywhere, but over plain HTTP one sent by a page on another
// port looks the same as one the user typed, and must not keep a session
// alive.
func (h *Handler) Admit(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if isBrowserRequest(r) {
			r = r.WithContext(swaputil.WithFormLoginBrowser(r.Context()))
			refuseFraming(w)
		}
		// Allow let r in by its session if the session is valid, whatever
		// key it carries; or, if no key matched, by a session that has
		// expired since, whose zero expiry ends the request at once.
		state, sess := h.sessions.check(r)
		bySession := state == sessionValid && !headerKeyOnly(r)
		if !bySession {
			_, byKey := auth.MatchKey(h.sessions.keys, presentedKey(r))
			bySession = !byKey
		}
		if bySession {
			if state == sessionValid && isActivity(r) && sameOriginRequest(r) {
				if renewed, ok := h.sessions.renew(sess); ok {
					sess = renewed
					http.SetCookie(w, h.sessions.cookie(r, sess))
				}
			}
			ctx, cancel := context.WithDeadline(r.Context(), sess.expiry)
			defer cancel()
			r = r.WithContext(ctx)
		}
		// The session cookie is llama-swap's credential; upstreams and peers
		// never need it.
		StripSessionCookies(r.Header)
		next.ServeHTTP(w, r)
	})
}

// refuseFraming stops other sites framing the response. Over plain HTTP a
// framed page load cannot be told from a top-level one, so without this a
// page on another port could load the UI hidden and let its own requests run.
// It covers llama-swap's own answers and proxied pages alike: the proxies
// drop an upstream's X-Frame-Options so this one is the only value.
func refuseFraming(w http.ResponseWriter) {
	h := w.Header()
	h.Set("X-Frame-Options", "SAMEORIGIN")
	h.Add("Content-Security-Policy", "frame-ancestors 'self'")
}

// Routes registers the login page. It lives under /ui/ so its relative
// redirects survive a prefix-stripping reverse proxy.
func (h *Handler) Routes(mux *http.ServeMux) {
	mux.HandleFunc("GET /ui/login", h.sessions.handleLoginPage)
	mux.HandleFunc("POST /ui/login", h.sessions.handleLogin)
	mux.HandleFunc("POST /ui/logout", h.sessions.handleLogout)
	mux.HandleFunc("POST /ui/renew", h.sessions.handleRenew)
}

// deliberateAPIKey is swaputil.ExtractAPIKey without Basic auth: the key from
// Authorization: Bearer, or else from x-api-key.
func deliberateAPIKey(r *http.Request) string {
	if scheme, credentials, ok := strings.Cut(r.Header.Get("Authorization"), " "); ok && strings.EqualFold(scheme, "bearer") {
		return credentials
	}
	return r.Header.Get("x-api-key")
}
