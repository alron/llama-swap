package form

import (
	_ "embed"
	"html/template"
	"net/http"
	"strings"

	"github.com/mostlygeek/llama-swap/internal/auth"
	"github.com/mostlygeek/llama-swap/internal/swaputil"
)

//go:embed login.html
var loginPageHTML string

var loginPage = template.Must(template.New("login").Parse(loginPageHTML))

// MaxLoginFormBytes caps the login form body; it only ever carries a key and
// a return path. The throttle reads this much before holding a login.
const MaxLoginFormBytes = 64 << 10

// loginPageData is what login.html renders.
type loginPageData struct {
	Next  string
	Error string
}

// renderLogin writes the login page. It is a server-rendered form rather than
// part of the UI because the UI's own files sit behind auth, and because a
// plain HTML form with autocomplete hints is what password managers recognize
// most reliably.
func renderLogin(w http.ResponseWriter, status int, data loginPageData) {
	h := w.Header()
	h.Set("Content-Type", "text/html; charset=utf-8")
	h.Set("Cache-Control", "no-store")
	h.Set("X-Frame-Options", "DENY")
	h.Set("Content-Security-Policy", "form-action 'self'; frame-ancestors 'none'")
	w.WriteHeader(status)
	_ = loginPage.Execute(w, data)
}

// handleLoginPage serves the login form at <prefix>/ui/login. A browser that
// already holds a valid session goes straight on to where it was headed.
func (sa *sessionAuth) handleLoginPage(w http.ResponseWriter, r *http.Request) {
	next := r.URL.Query().Get("next")
	if state, _ := sa.check(r); state == sessionValid {
		redirectRelative(w, loginReturnPath(next), http.StatusSeeOther)
		return
	}
	renderLogin(w, http.StatusOK, loginPageData{Next: next})
}

// handleLogin checks the submitted API key and, when it matches one of the
// form keys, sets the session cookie and returns the browser to where it was
// headed. A submitted username is ignored, the same as the username of Basic
// auth.
func (sa *sessionAuth) handleLogin(w http.ResponseWriter, r *http.Request) {
	// These handlers sit outside the auth middleware, so they need their own
	// check that the form was posted from this llama-swap's login page.
	if !sameOriginRequest(r) {
		http.Error(w, "llama-swap: cross-origin login rejected", http.StatusForbidden)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, MaxLoginFormBytes)
	if err := r.ParseForm(); err != nil {
		http.Error(w, "llama-swap: invalid login form", http.StatusBadRequest)
		return
	}

	next := r.PostForm.Get("next")
	// Trimmed because a key pasted by hand often brings a stray newline. Header
	// keys are not trimmed, which is safe: the loader rejects keys with spaces.
	key, ok := auth.MatchKey(sa.keys, strings.TrimSpace(r.PostForm.Get("password")))
	if !ok {
		sa.report.Report(r, auth.Event{Kind: auth.LoginFailed})
		renderLogin(w, http.StatusUnauthorized, loginPageData{Next: next, Error: "That API key is not valid."})
		return
	}

	// A login replaces any other of this instance's sessions the browser
	// holds. Two would leave the cookies' order deciding who it is, which
	// matters once keys are named and some are limited.
	issued := sa.cookie(r, sa.start(key))
	sa.expireCookies(w, r, issued.Name)
	sa.report.Report(r, auth.Event{Kind: auth.Login, Who: key.Name})
	http.SetCookie(w, issued)
	redirectRelative(w, loginReturnPath(next), http.StatusSeeOther)
}

// handleLogout clears this instance's session cookies and returns the browser
// to the login page. The browser also sends the cookies of other instances on
// the same host, since cookies ignore the port; those are left alone.
func (sa *sessionAuth) handleLogout(w http.ResponseWriter, r *http.Request) {
	if !sameOriginRequest(r) {
		http.Error(w, "llama-swap: cross-origin logout rejected", http.StatusForbidden)
		return
	}
	if state, sess := sa.check(r); state != sessionNone {
		sa.report.Report(r, auth.Event{Kind: auth.Logout, Who: sess.name})
	}
	sa.expireCookies(w, r, "")
	redirectRelative(w, "login", http.StatusSeeOther)
}

// handleRenew renews the browser's session for activity the UI reports: a
// click or key press that makes no request a renewal could see, such as
// moving between the UI's pages, which fetch their data with GETs. GETs do
// not renew by themselves, since a page left open fetches in the background
// and would keep its session alive with nobody there. The UI sends this at
// most once a minute while someone uses it.
//
// Like a renewal by any other request, it needs a valid session on a request
// from this instance's own pages, and stops at sessionMaxLifetime. Without a
// session it answers as auth does, with the marker that sends the UI to the
// login page.
func (sa *sessionAuth) handleRenew(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if !sameOriginRequest(r) {
		http.Error(w, "llama-swap: cross-origin renewal rejected", http.StatusForbidden)
		return
	}
	state, sess := sa.check(r)
	if state != sessionValid {
		w.Header().Set(swaputil.LoginRequiredHeader, "required")
		http.Error(w, "llama-swap: log in", http.StatusUnauthorized)
		return
	}
	if renewed, ok := sa.renew(sess); ok {
		http.SetCookie(w, sa.cookie(r, renewed))
	}
	w.WriteHeader(http.StatusNoContent)
}

// expireCookies expires the session cookies of this instance r carries,
// except the one named keep.
func (sa *sessionAuth) expireCookies(w http.ResponseWriter, r *http.Request, keep string) {
	for _, c := range r.Cookies() {
		if _, ours := sa.byCookie[c.Name]; ours && c.Name != keep {
			http.SetCookie(w, &http.Cookie{
				Name:     c.Name,
				Value:    "",
				Path:     "/",
				MaxAge:   -1,
				HttpOnly: true,
				SameSite: http.SameSiteLaxMode,
				Secure:   requestIsHTTPS(r),
			})
		}
	}
}

// redirectRelative sends a redirect whose Location header stays relative to
// the URL the client requested, so the path prefix survives a prefix-stripping
// reverse proxy. Target must not start with "/". It matches the server's own.
func redirectRelative(w http.ResponseWriter, target string, code int) {
	w.Header().Set("Location", target)
	w.WriteHeader(code)
}
