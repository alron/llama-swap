package form

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/mostlygeek/llama-swap/internal/auth"
	"github.com/mostlygeek/llama-swap/internal/auth/basic"
	"github.com/mostlygeek/llama-swap/internal/config"
	"github.com/mostlygeek/llama-swap/internal/swaputil"
)

// formLoginConfig returns a config with form login enabled for keys, signing
// sessions with the per-process secret, lasting an hour unused.
func formLoginConfig(keys ...string) config.Config {
	ttl := 3600
	return config.Config{Auth: config.AuthConfig{
		Use:      []string{config.AuthForm},
		Settings: config.AuthSettings{Form: config.FormAuthSettings{Keys: config.KeysOf(keys...), SessionTTL: &ttl}},
	}}
}

// withSecret returns cfg signing sessions with secret.
func withSecret(cfg config.Config, secret string) config.Config {
	cfg.Auth.Settings.Form.SessionSecret = secret
	return cfg
}

// sessionsFor returns the sessions cfg's form handler would issue and check.
func sessionsFor(cfg config.Config) *sessionAuth {
	return newSessionAuth(cfg.Auth.Settings.Form)
}

// testMiddleware builds cfg's auth chain as the server does: form when cfg
// lists it, otherwise basic with the apiKeys.
func testMiddleware(cfg config.Config) func(http.Handler) http.Handler {
	a := cfg.EffectiveAuth()
	switch {
	case a.Uses(config.AuthForm):
		return auth.NewChain(New(a.Settings.Form, nil)).Middleware
	case a.Uses(config.AuthBasic):
		return auth.NewChain(basic.New(a.Settings.Basic, nil)).Middleware
	default:
		return auth.NewChain().Middleware
	}
}

// browserRequest builds a request carrying the Sec-Fetch-* headers a browser
// sends over HTTPS or to localhost. An empty value leaves that header out.
func browserRequest(method, target, site, mode, dest string) *http.Request {
	r := httptest.NewRequest(method, target, nil)
	for name, value := range map[string]string{"Sec-Fetch-Site": site, "Sec-Fetch-Mode": mode, "Sec-Fetch-Dest": dest} {
		if value != "" {
			r.Header.Set(name, value)
		}
	}
	return r
}

// plainHTTPRequest builds a request as a browser sends it over plain HTTP to
// an address other than localhost: no Sec-Fetch-* at all, so only Accept,
// Origin and Referer say where it came from. An empty value leaves that
// header out. httptest requests arrive for Host example.com.
func plainHTTPRequest(method, target, accept, origin, referer string) *http.Request {
	r := httptest.NewRequest(method, target, nil)
	for name, value := range map[string]string{"Accept": accept, "Origin": origin, "Referer": referer} {
		if value != "" {
			r.Header.Set(name, value)
		}
	}
	return r
}

// sessionCookieFor returns a cookie sa would issue for key, expiring at expiry.
func sessionCookieFor(sa *sessionAuth, key string, expiry time.Time) *http.Cookie {
	return sessionCookieSince(sa, key, time.Now(), expiry)
}

// sessionCookieSince is sessionCookieFor for a login made at login.
func sessionCookieSince(sa *sessionAuth, key string, login, expiry time.Time) *http.Cookie {
	c := sa.cookie(httptest.NewRequest(http.MethodGet, "/", nil), session{key: key, login: login, expiry: expiry})
	return &http.Cookie{Name: c.Name, Value: c.Value}
}

type authCase struct {
	name      string
	req       func() *http.Request
	wantCode  int
	challenge bool // whether WWW-Authenticate is expected
}

func runAuthCases(t *testing.T, cfg config.Config, tests []authCase) {
	t.Helper()
	final := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusOK) })
	mw := testMiddleware(cfg)(final)
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			w := httptest.NewRecorder()
			mw.ServeHTTP(w, tt.req())
			if w.Code != tt.wantCode {
				t.Errorf("status = %d, want %d", w.Code, tt.wantCode)
			}
			if got := w.Header().Get("WWW-Authenticate") != ""; got != tt.challenge {
				t.Errorf("WWW-Authenticate present = %v, want %v", got, tt.challenge)
			}
		})
	}
}

func TestForm_BasicIgnoresSession(t *testing.T) {
	cfg := config.Config{RequiredAPIKeys: []string{"secret"}}
	sa := sessionsFor(formLoginConfig("secret"))

	// A page load without credentials still gets the Basic challenge, and a
	// session cookie means nothing.
	runAuthCases(t, cfg, []authCase{{
		name: "page load with a session cookie",
		req: func() *http.Request {
			r := browserRequest(http.MethodGet, "/ui/", "none", "navigate", "document")
			r.AddCookie(sessionCookieFor(sa, "secret", time.Now().Add(time.Hour)))
			return r
		},
		wantCode:  http.StatusUnauthorized,
		challenge: true,
	}, {
		name: "browser with Basic auth",
		req: func() *http.Request {
			r := browserRequest(http.MethodGet, "/ui/", "none", "navigate", "document")
			r.SetBasicAuth("anyone", "secret")
			return r
		},
		wantCode: http.StatusOK,
	}})
}

// TestForm_WithFetchMetadata covers browsers that send Fetch
// Metadata, which they do over HTTPS and to localhost.
func TestForm_WithFetchMetadata(t *testing.T) {
	cfg := formLoginConfig("secret")
	sa := sessionsFor(cfg)
	valid := sessionCookieFor(sa, "secret", time.Now().Add(time.Hour))
	withCookie := func(r *http.Request, c *http.Cookie) *http.Request {
		r.AddCookie(c)
		return r
	}

	runAuthCases(t, cfg, []authCase{
		{
			name: "bearer key",
			req: func() *http.Request {
				r := httptest.NewRequest(http.MethodGet, "/v1/models", nil)
				r.Header.Set("Authorization", "Bearer secret")
				return r
			},
			wantCode: http.StatusOK,
		},
		{
			name: "basic auth still accepted",
			req: func() *http.Request {
				r := httptest.NewRequest(http.MethodGet, "/v1/models", nil)
				r.SetBasicAuth("anyone", "secret")
				return r
			},
			wantCode: http.StatusOK,
		},
		{
			// Possibly cached from the native dialog; logging out must work.
			name: "basic auth from a browser page load is ignored",
			req: func() *http.Request {
				r := browserRequest(http.MethodGet, "/ui/", "none", "navigate", "document")
				r.SetBasicAuth("anyone", "secret")
				return r
			},
			wantCode: http.StatusSeeOther,
		},
		{
			name: "basic auth on a browser fetch is ignored",
			req: func() *http.Request {
				r := browserRequest(http.MethodGet, "/api/version", "same-origin", "cors", "empty")
				r.SetBasicAuth("anyone", "secret")
				return r
			},
			wantCode: http.StatusUnauthorized,
		},
		{
			// A client that sent a key needs to hear the key is wrong, not to
			// be sent to a login page. Another llama-swap proxying a page load
			// here with a wrong peer key would otherwise loop.
			name: "wrong Bearer key on a browser page load",
			req: func() *http.Request {
				r := browserRequest(http.MethodGet, "/upstream/m1/", "none", "navigate", "document")
				r.Header.Set("Authorization", "Bearer wrong")
				return r
			},
			wantCode: http.StatusUnauthorized,
		},
		{
			name: "wrong x-api-key on a page load proxied by a peer",
			req: func() *http.Request {
				r := plainHTTPRequest(http.MethodGet, "/upstream/m1/", "text/html", "", "")
				r.Header.Set("x-api-key", "wrong")
				return r
			},
			wantCode: http.StatusUnauthorized,
		},
		{
			name: "bearer from a browser still accepted",
			req: func() *http.Request {
				r := browserRequest(http.MethodGet, "/v1/models", "cross-site", "cors", "empty")
				r.Header.Set("Authorization", "Bearer secret")
				return r
			},
			wantCode: http.StatusOK,
		},
		{
			name: "cookie on same-origin fetch",
			req: func() *http.Request {
				return withCookie(browserRequest(http.MethodPost, "/api/models/unload", "same-origin", "cors", "empty"), valid)
			},
			wantCode: http.StatusOK,
		},
		{
			name: "cookie on typed-in page load",
			req: func() *http.Request {
				return withCookie(browserRequest(http.MethodGet, "/ui/", "none", "navigate", "document"), valid)
			},
			wantCode: http.StatusOK,
		},
		{
			name: "cookie on page load linked from another port",
			req: func() *http.Request {
				return withCookie(browserRequest(http.MethodGet, "/ui/", "same-site", "navigate", "document"), valid)
			},
			wantCode: http.StatusOK,
		},
		{
			name: "cookie refused on an image request from another port",
			req: func() *http.Request {
				return withCookie(browserRequest(http.MethodGet, "/upstream/m1/", "same-site", "no-cors", "image"), valid)
			},
			wantCode: http.StatusForbidden,
		},
		{
			name: "cookie refused on cross-site POST",
			req: func() *http.Request {
				return withCookie(browserRequest(http.MethodPost, "/api/models/unload", "cross-site", "no-cors", "empty"), valid)
			},
			wantCode: http.StatusForbidden,
		},
		{
			name: "cookie refused when framed by another site",
			req: func() *http.Request {
				return withCookie(browserRequest(http.MethodGet, "/ui/", "cross-site", "navigate", "iframe"), valid)
			},
			wantCode: http.StatusForbidden,
		},
		{
			name: "expired cookie",
			req: func() *http.Request {
				return withCookie(browserRequest(http.MethodGet, "/api/version", "same-origin", "cors", "empty"),
					sessionCookieFor(sa, "secret", time.Now().Add(-time.Second)))
			},
			wantCode: http.StatusUnauthorized,
		},
		{
			name: "tampered expiry",
			req: func() *http.Request {
				c := sessionCookieFor(sa, "secret", time.Now().Add(-time.Second))
				parts := strings.Split(c.Value, ".")
				parts[1] = strconv.FormatInt(time.Now().Add(time.Hour).Unix(), 10)
				c.Value = strings.Join(parts, ".")
				return withCookie(browserRequest(http.MethodGet, "/api/version", "same-origin", "cors", "empty"), c)
			},
			wantCode: http.StatusUnauthorized,
		},
		{
			// The cap is measured from login, so moving it must invalidate
			// the cookie rather than buy a longer lifetime.
			name: "tampered login time",
			req: func() *http.Request {
				c := sessionCookieFor(sa, "secret", time.Now().Add(time.Hour))
				parts := strings.Split(c.Value, ".")
				parts[0] = strconv.FormatInt(time.Now().Add(24*time.Hour).Unix(), 10)
				c.Value = strings.Join(parts, ".")
				return withCookie(browserRequest(http.MethodGet, "/api/version", "same-origin", "cors", "empty"), c)
			},
			wantCode: http.StatusUnauthorized,
		},
		{
			name: "cookie for a key no longer configured",
			req: func() *http.Request {
				other := sessionsFor(formLoginConfig("removed"))
				return withCookie(browserRequest(http.MethodGet, "/api/version", "same-origin", "cors", "empty"),
					sessionCookieFor(other, "removed", time.Now().Add(time.Hour)))
			},
			wantCode: http.StatusUnauthorized,
		},
		{
			name: "browser page load without credentials",
			req: func() *http.Request {
				return browserRequest(http.MethodGet, "/ui/", "none", "navigate", "document")
			},
			wantCode: http.StatusSeeOther,
		},
		{
			name: "browser fetch without credentials",
			req: func() *http.Request {
				return browserRequest(http.MethodGet, "/api/version", "same-origin", "cors", "empty")
			},
			wantCode: http.StatusUnauthorized,
		},
		{
			name: "API client without credentials",
			req: func() *http.Request {
				return httptest.NewRequest(http.MethodGet, "/v1/models", nil)
			},
			wantCode:  http.StatusUnauthorized,
			challenge: true,
		},
	})
}

// TestForm_PlainHTTP covers browsers reaching llama-swap
// over plain HTTP at a LAN address, where they send no Sec-Fetch-* headers.
func TestForm_PlainHTTP(t *testing.T) {
	cfg := formLoginConfig("secret")
	sa := sessionsFor(cfg)
	valid := sessionCookieFor(sa, "secret", time.Now().Add(time.Hour))
	withCookie := func(r *http.Request) *http.Request {
		r.AddCookie(valid)
		return r
	}
	const self, otherPort = "http://example.com", "http://example.com:9000"

	runAuthCases(t, cfg, []authCase{
		{
			name: "UI fetch",
			req: func() *http.Request {
				return withCookie(plainHTTPRequest(http.MethodGet, "/api/version", "*/*", "", self+"/ui/"))
			},
			wantCode: http.StatusOK,
		},
		{
			name: "UI event stream",
			req: func() *http.Request {
				return withCookie(plainHTTPRequest(http.MethodGet, "/api/events", "text/event-stream", "", self+"/ui/"))
			},
			wantCode: http.StatusOK,
		},
		{
			name: "UI POST",
			req: func() *http.Request {
				return withCookie(plainHTTPRequest(http.MethodPost, "/api/models/unload", "*/*", self, self+"/ui/"))
			},
			wantCode: http.StatusOK,
		},
		{
			name:     "typed-in page load",
			req:      func() *http.Request { return withCookie(plainHTTPRequest(http.MethodGet, "/ui/", "text/html", "", "")) },
			wantCode: http.StatusOK,
		},
		{
			name: "page load linked from another port",
			req: func() *http.Request {
				return withCookie(plainHTTPRequest(http.MethodGet, "/ui/", "text/html", "", otherPort+"/"))
			},
			wantCode: http.StatusOK,
		},
		{
			name: "image request from another port",
			req: func() *http.Request {
				return withCookie(plainHTTPRequest(http.MethodGet, "/upstream/m1/", "image/*", "", otherPort+"/"))
			},
			wantCode: http.StatusForbidden,
		},
		{
			name: "image request with the referrer stripped",
			req: func() *http.Request {
				return withCookie(plainHTTPRequest(http.MethodGet, "/upstream/m1/", "image/*", "", ""))
			},
			wantCode: http.StatusForbidden,
		},
		{
			name: "POST from another port",
			req: func() *http.Request {
				return withCookie(plainHTTPRequest(http.MethodPost, "/api/models/unload", "*/*", otherPort, otherPort+"/"))
			},
			wantCode: http.StatusForbidden,
		},
		{
			name: "POST from an opaque origin",
			req: func() *http.Request {
				return withCookie(plainHTTPRequest(http.MethodPost, "/api/models/unload", "*/*", "null", self+"/ui/"))
			},
			wantCode: http.StatusForbidden,
		},
		{
			name: "behind a proxy that rewrites Host",
			req: func() *http.Request {
				r := withCookie(plainHTTPRequest(http.MethodPost, "/api/models/unload", "*/*", self, self+"/ui/"))
				r.Host = "127.0.0.1:8080"
				r.Header.Set("X-Forwarded-Host", "example.com")
				return r
			},
			wantCode: http.StatusOK,
		},
		{
			name: "X-Forwarded-Host does not admit another origin",
			req: func() *http.Request {
				r := withCookie(plainHTTPRequest(http.MethodPost, "/api/models/unload", "*/*", otherPort, ""))
				r.Header.Set("X-Forwarded-Host", "example.com")
				return r
			},
			wantCode: http.StatusForbidden,
		},
		{
			// The browser deletes the cookie when it expires, so the UI's
			// next request carries none. It must get a bare 401, not the
			// Basic challenge that would bring back the native dialog.
			name:     "UI fetch after the session expired",
			req:      func() *http.Request { return plainHTTPRequest(http.MethodGet, "/api/version", "*/*", "", self+"/ui/") },
			wantCode: http.StatusUnauthorized,
		},
		{
			name: "UI event stream after the session expired",
			req: func() *http.Request {
				return plainHTTPRequest(http.MethodGet, "/api/events", "text/event-stream", "", self+"/ui/")
			},
			wantCode: http.StatusUnauthorized,
		},
		{
			name:     "page load without credentials",
			req:      func() *http.Request { return plainHTTPRequest(http.MethodGet, "/ui/", "text/html", "", "") },
			wantCode: http.StatusSeeOther,
		},
		{
			name: "page load with cached Basic auth",
			req: func() *http.Request {
				r := plainHTTPRequest(http.MethodGet, "/ui/", "text/html", "", "")
				r.SetBasicAuth("anyone", "secret")
				return r
			},
			wantCode: http.StatusSeeOther,
		},
	})
}

// TestForm_StripsSessionCookie pins that the session cookie
// never reaches what the middleware wraps (upstreams, peers) in either mode,
// while cookies belonging to an upstream's own UI pass through.
func TestForm_StripsSessionCookie(t *testing.T) {
	sa := sessionsFor(formLoginConfig("secret"))

	// Basic mode strips it too; the server does that, see
	// TestServer_StripsSessionCookieInBasicMode.
	for name, cfg := range map[string]config.Config{"form": formLoginConfig("secret")} {
		t.Run(name, func(t *testing.T) {
			var forwarded string
			final := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				forwarded = r.Header.Get("Cookie")
				w.WriteHeader(http.StatusOK)
			})

			r := browserRequest(http.MethodGet, "/upstream/m1/", "same-origin", "cors", "empty")
			r.Header.Set("Authorization", "Bearer secret")
			r.AddCookie(&http.Cookie{Name: "comfy", Value: "1"})
			r.AddCookie(sessionCookieFor(sa, "secret", time.Now().Add(time.Hour)))
			r.AddCookie(&http.Cookie{Name: "theme", Value: "dark"})
			w := httptest.NewRecorder()
			testMiddleware(cfg)(final).ServeHTTP(w, r)

			if w.Code != http.StatusOK {
				t.Fatalf("status = %d, want 200", w.Code)
			}
			if forwarded != "comfy=1; theme=dark" {
				t.Errorf("forwarded Cookie = %q, want the session cookie removed and the rest kept", forwarded)
			}
		})
	}
}

func TestForm_SessionCookieName(t *testing.T) {
	secretA := strings.Repeat("a", config.MinSessionSecretLength)
	secretB := strings.Repeat("b", config.MinSessionSecretLength)
	sa := sessionsFor(withSecret(formLoginConfig("key-a", "key-b"), secretA))

	a, b := sa.cookieName("key-a"), sa.cookieName("key-b")
	if !strings.HasPrefix(a, sessionCookiePrefix) {
		t.Errorf("name %q lacks prefix %q", a, sessionCookiePrefix)
	}
	if a == b {
		t.Errorf("keys share cookie name %q", a)
	}
	if strings.Contains(a, "key-a") {
		t.Errorf("cookie name %q contains the key", a)
	}

	// Another instance on the same host, with its own secret, uses its own
	// cookie, so logging in to one never overwrites the other's login.
	other := sessionsFor(withSecret(formLoginConfig("key-a"), secretB))
	if other.cookieName("key-a") == a {
		t.Error("instances with different secrets share a cookie name")
	}
	if other.validCookie(sessionCookieFor(sa, "key-a", time.Now().Add(time.Hour))) {
		t.Error("a session from one secret is valid under another")
	}
}

// TestForm_SessionSurvivesConfigReload pins that a config reload, which
// builds a new Server and so a new sessionAuth, keeps browsers logged in.
// Without sessionSecret both share the per-process secret; with it, any
// instance given the same secret and key accepts the session, which is also
// what keeps logins across restarts and load-balanced processes.
func TestForm_SessionSurvivesConfigReload(t *testing.T) {
	before := sessionsFor(formLoginConfig("key-a"))
	after := sessionsFor(formLoginConfig("key-a"))
	if !after.validCookie(sessionCookieFor(before, "key-a", time.Now().Add(time.Hour))) {
		t.Error("without sessionSecret, a session does not survive a config reload")
	}

	secret := strings.Repeat("s", config.MinSessionSecretLength)
	issuer := sessionsFor(withSecret(formLoginConfig("key-a"), secret))
	shared := sessionsFor(withSecret(formLoginConfig("key-a"), secret))
	if !shared.validCookie(sessionCookieFor(issuer, "key-a", time.Now().Add(time.Hour))) {
		t.Error("instances sharing a sessionSecret do not share the login")
	}
}

func TestForm_LoginRedirect(t *testing.T) {
	tests := map[string]string{
		"/ui/":                   "../ui/login?next=%2Fui%2F",
		"/logs":                  "ui/login?next=%2Flogs",
		"/upstream/m1/":          "../../ui/login?next=%2Fupstream%2Fm1%2F",
		"/upstream/m1/x?a=1&b=2": "../../ui/login?next=%2Fupstream%2Fm1%2Fx%3Fa%3D1%26b%3D2",
		"/upstream/a%2Fb/":       "../../ui/login?next=%2Fupstream%2Fa%252Fb%2F",
	}
	for target, want := range tests {
		r := httptest.NewRequest(http.MethodGet, target, nil)
		if got := loginRedirect(r); got != want {
			t.Errorf("loginRedirect(%q) = %q, want %q", target, got, want)
		}

		// Whatever prefix a reverse proxy adds, the redirect resolves to the
		// login page under that same prefix.
		base, _ := url.Parse("https://host.example/prefix" + target)
		ref, _ := url.Parse(want)
		if got := base.ResolveReference(ref).Path; got != "/prefix/ui/login" {
			t.Errorf("%q resolves to %q, want /prefix/ui/login", target, got)
		}
	}
}

func TestForm_LoginReturnPath(t *testing.T) {
	tests := map[string]string{
		"":                     "./",
		"/ui/":                 "../ui/",
		"/ui/#/models":         "../ui/#/models",
		"/upstream/m1/?x=1":    "../upstream/m1/?x=1",
		"https://evil.example": "./",
		"//evil.example/":      "./",
		"/\\evil.example":      "./",
		"/\t/evil.example":     "./",
		"ui/":                  "./",
		"javascript:alert(1)":  "./",
	}
	for next, want := range tests {
		got := loginReturnPath(next)
		if got != want {
			t.Errorf("loginReturnPath(%q) = %q, want %q", next, got, want)
		}

		// Never leaves the login page's host.
		base, _ := url.Parse("https://host.example/prefix/ui/login")
		ref, _ := url.Parse(got)
		if resolved := base.ResolveReference(ref); resolved.Host != "host.example" {
			t.Errorf("loginReturnPath(%q) resolves to host %q", next, resolved.Host)
		}
	}
}

// TestForm_LoginRequiredHeader pins that only llama-swap's
// own "log in" answer to a browser carries the marker the UI acts on, so a
// 401 passed through from an upstream or peer never sends it to the login page.
func TestForm_LoginRequiredHeader(t *testing.T) {
	cfg := formLoginConfig("secret")
	sa := sessionsFor(cfg)
	final := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusOK) })
	mw := testMiddleware(cfg)(final)

	refused := plainHTTPRequest(http.MethodGet, "/upstream/m1/", "image/*", "", "http://example.com:9000/")
	refused.AddCookie(sessionCookieFor(sa, "secret", time.Now().Add(time.Hour)))

	tests := map[string]struct {
		req  *http.Request
		want string
	}{
		"browser fetch without a session":     {plainHTTPRequest(http.MethodGet, "/api/version", "*/*", "", "http://example.com/ui/"), "required"},
		"browser page load without a session": {plainHTTPRequest(http.MethodGet, "/ui/", "text/html", "", ""), "required"},
		"browser with a wrong Bearer key": {func() *http.Request {
			r := plainHTTPRequest(http.MethodGet, "/ui/", "text/html", "", "")
			r.Header.Set("Authorization", "Bearer wrong")
			return r
		}(), ""},
		"API client without a key": {httptest.NewRequest(http.MethodGet, "/v1/models", nil), ""},
		"valid session refused":    {refused, ""},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			w := httptest.NewRecorder()
			mw.ServeHTTP(w, tt.req)
			if got := w.Header().Get(swaputil.LoginRequiredHeader); got != tt.want {
				t.Errorf("%s = %q, want %q (status %d)", swaputil.LoginRequiredHeader, got, tt.want, w.Code)
			}
		})
	}
}

// TestForm_SessionEndsRequests pins that a request
// authenticated only by the session cookie ends when the session does, so
// the UI's event stream cannot keep a logged-out UI looking alive.
func TestForm_SessionEndsRequests(t *testing.T) {
	cfg := formLoginConfig("secret")
	sa := sessionsFor(cfg)
	expiry := time.Now().Add(time.Hour).Truncate(time.Second)

	var deadline time.Time
	var hasDeadline bool
	final := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		deadline, hasDeadline = r.Context().Deadline()
	})
	mw := testMiddleware(cfg)(final)

	r := browserRequest(http.MethodGet, "/api/events", "same-origin", "cors", "empty")
	r.AddCookie(sessionCookieFor(sa, "secret", expiry))
	mw.ServeHTTP(httptest.NewRecorder(), r)
	if !hasDeadline || !deadline.Equal(expiry) {
		t.Errorf("cookie request deadline = %v (set %v), want %v", deadline, hasDeadline, expiry)
	}

	r = httptest.NewRequest(http.MethodGet, "/api/events", nil)
	r.Header.Set("Authorization", "Bearer secret")
	mw.ServeHTTP(httptest.NewRecorder(), r)
	if hasDeadline {
		t.Errorf("API key request got a deadline of %v", deadline)
	}
}

// TestForm_RenewsSession pins renewal on activity: a page
// load or a request that changes something extends the session to a full ttl
// from now, however recently it was last renewed, never past the lifetime cap
// measured from login, and a script's GET, such as a page polling for status,
// never extends it.
func TestForm_RenewsSession(t *testing.T) {
	const ttl = 3600
	now := time.Unix(1_800_000_000, 0)
	at := func(offset int) time.Time { return now.Add(time.Duration(offset) * time.Second) }
	withCap := func(seconds int) config.Config {
		cfg := formLoginConfig("secret")
		cfg.Auth.Settings.Form.SessionMaxLifetime = &seconds
		return cfg
	}

	chat := func() *http.Request {
		return browserRequest(http.MethodPost, "/v1/chat/completions", "same-origin", "cors", "empty")
	}
	typedHTTPS := func() *http.Request {
		return browserRequest(http.MethodGet, "/ui/", "none", "navigate", "document")
	}
	inAppLink := func() *http.Request {
		return plainHTTPRequest(http.MethodGet, "/upstream/m1/", "text/html", "", "http://example.com/ui/")
	}
	// Over plain HTTP, all three look like page loads and are accepted, but
	// only the one with this instance as its Referer is provably the user's.
	typedHTTP := func() *http.Request { return plainHTTPRequest(http.MethodGet, "/ui/", "text/html", "", "") }
	otherPort := func() *http.Request {
		return plainHTTPRequest(http.MethodGet, "/ui/", "text/html", "", "http://example.com:9000/")
	}
	linkFromElsewhere := func() *http.Request {
		return browserRequest(http.MethodGet, "/ui/", "same-site", "navigate", "document")
	}
	poll := func() *http.Request {
		return plainHTTPRequest(http.MethodGet, "/upstream/m1/props", "*/*", "", "http://example.com/upstream/m1/")
	}
	stream := func() *http.Request {
		return browserRequest(http.MethodGet, "/api/events", "same-origin", "cors", "empty")
	}
	const month = 30 * 24 * 3600

	tests := []struct {
		name       string
		cfg        config.Config
		req        func() *http.Request
		login      time.Time
		expiry     time.Time
		wantExpiry time.Time // zero means no new cookie
	}{
		{"chat past halfway", withCap(month), chat, at(-1000), at(1000), at(ttl)},
		{"typed address over HTTPS", withCap(month), typedHTTPS, at(-1000), at(1000), at(ttl)},
		{"link within llama-swap over plain HTTP", withCap(month), inAppLink, at(-1000), at(1000), at(ttl)},
		{"page load with no Referer over plain HTTP", withCap(month), typedHTTP, at(-1000), at(1000), time.Time{}},
		{"page load from another port over plain HTTP", withCap(0), otherPort, at(-1000), at(1000), time.Time{}},
		{"link from another site", withCap(month), linkFromElsewhere, at(-1000), at(1000), time.Time{}},
		{"chat soon after the last renewal", withCap(month), chat, at(-600), at(3000), at(ttl)},
		{"chat in the same second as a renewal", withCap(month), chat, at(-600), at(ttl), time.Time{}},
		{"renewal trimmed to the cap", withCap(7200), chat, at(-7000), at(100), at(200)},
		{"already at the cap", withCap(7200), chat, at(-7150), at(50), time.Time{}},
		{"no cap", withCap(0), chat, at(-100 * 24 * 3600), at(10), at(ttl)},
		{"page polling for status", withCap(0), poll, at(-1000), at(1000), time.Time{}},
		{"event stream", withCap(0), stream, at(-1000), at(1000), time.Time{}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			sa := sessionsFor(tt.cfg)
			sa.now = func() time.Time { return now }

			var deadline time.Time
			final := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				deadline, _ = r.Context().Deadline()
			})
			r := tt.req()
			r.AddCookie(sessionCookieSince(sa, "secret", tt.login, tt.expiry))
			w := httptest.NewRecorder()
			auth.NewChain(&Handler{sessions: sa}).Middleware(final).ServeHTTP(w, r)

			if w.Code != http.StatusOK {
				t.Fatalf("status = %d, want 200", w.Code)
			}
			cookies := w.Result().Cookies()
			if tt.wantExpiry.IsZero() {
				if len(cookies) != 0 {
					t.Errorf("session renewed: %v", cookies)
				}
				if !deadline.Equal(tt.expiry) {
					t.Errorf("deadline = %v, want the unchanged expiry %v", deadline, tt.expiry)
				}
				return
			}
			if len(cookies) != 1 {
				t.Fatalf("cookies = %v, want one renewed session", cookies)
			}
			renewed, ok := sa.parse(cookies[0])
			if !ok {
				t.Fatalf("renewed cookie %v does not parse", cookies[0])
			}
			if !renewed.expiry.Equal(tt.wantExpiry) || !renewed.login.Equal(tt.login) {
				t.Errorf("renewed to login %v expiry %v, want login %v expiry %v", renewed.login, renewed.expiry, tt.login, tt.wantExpiry)
			}
			if !deadline.Equal(tt.wantExpiry) {
				t.Errorf("deadline = %v, want the renewed expiry %v", deadline, tt.wantExpiry)
			}
		})
	}
}

// TestForm_MarksBrowsersForChallengeStripping pins that only
// browser requests under form login are marked to lose an upstream's or
// peer's WWW-Authenticate, so API clients and basic mode still see it.
func TestForm_MarksBrowsersForChallengeStripping(t *testing.T) {
	tests := []struct {
		name    string
		cfg     config.Config
		browser bool
		want    bool
	}{
		{"form mode, browser", formLoginConfig("secret"), true, true},
		{"form mode, API client", formLoginConfig("secret"), false, false},
		{"basic mode, browser", config.Config{RequiredAPIKeys: []string{"secret"}}, true, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var stripped bool
			final := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				resp := &http.Response{Header: http.Header{"Www-Authenticate": {"Basic"}}, Request: r}
				swaputil.FilterFormLoginResponse(resp)
				stripped = resp.Header.Get("WWW-Authenticate") == ""
			})
			r := httptest.NewRequest(http.MethodGet, "/upstream/m1/", nil)
			if tt.browser {
				r.Header.Set("Referer", "http://example.com/ui/")
			}
			r.Header.Set("Authorization", "Bearer secret")
			testMiddleware(tt.cfg)(final).ServeHTTP(httptest.NewRecorder(), r)
			if stripped != tt.want {
				t.Errorf("challenge stripped = %v, want %v", stripped, tt.want)
			}
		})
	}
}

// TestForm_SessionCapAppliesToExistingCookies pins that the lifetime cap is
// applied as configured now, so lowering sessionMaxLifetime ends sessions it
// no longer allows instead of waiting for their next renewal.
func TestForm_SessionCapAppliesToExistingCookies(t *testing.T) {
	now := time.Now()
	issuedUnder := sessionsFor(formLoginConfig("secret"))
	cookie := sessionCookieSince(issuedUnder, "secret", now.Add(-2*time.Hour), now.Add(time.Hour))

	for _, tc := range []struct {
		capSeconds int
		valid      bool
	}{{0, true}, {3 * 3600, true}, {3600, false}} {
		cfg := formLoginConfig("secret")
		cfg.Auth.Settings.Form.SessionMaxLifetime = &tc.capSeconds
		s, ok := sessionsFor(cfg).parse(cookie)
		if ok != tc.valid {
			t.Errorf("cap %ds: valid = %v, want %v", tc.capSeconds, ok, tc.valid)
		}
		if ok && tc.capSeconds > 0 && s.expiry.After(s.login.Add(time.Duration(tc.capSeconds)*time.Second)) {
			t.Errorf("cap %ds: expiry %v is past the cap", tc.capSeconds, s.expiry)
		}
	}
}

// TestForm_SessionTTLZeroIsMaximum pins that the server honors
// sessionTTL: 0 as the longest session, in the cookie it hands the browser.
func TestForm_SessionTTLZeroIsMaximum(t *testing.T) {
	cfg := formLoginConfig("secret")
	zero, noCap := 0, 0
	cfg.Auth.Settings.Form.SessionTTL = &zero
	cfg.Auth.Settings.Form.SessionMaxLifetime = &noCap
	sa := sessionsFor(cfg)

	c := sa.cookie(httptest.NewRequest(http.MethodPost, "/ui/login", nil), sa.start(config.Key{Value: "secret"}))
	if c.MaxAge != config.MaxSessionTTL {
		t.Errorf("cookie Max-Age = %d, want %d", c.MaxAge, config.MaxSessionTTL)
	}
}

// TestForm_FrameHeaders pins that under form login no other
// site may frame llama-swap's pages: over plain HTTP a framed page load looks
// like a top-level one, so a page on another port could otherwise load the UI
// hidden and let its own requests renew the session. API clients and basic
// mode get no frame headers.
func TestForm_FrameHeaders(t *testing.T) {
	sa := sessionsFor(formLoginConfig("secret"))
	session := sessionCookieFor(sa, "secret", time.Now().Add(time.Hour))
	tests := []struct {
		name  string
		cfg   config.Config
		req   func() *http.Request
		frame bool
	}{
		{"form mode, logged-in page load", formLoginConfig("secret"), func() *http.Request {
			r := plainHTTPRequest(http.MethodGet, "/ui/", "text/html", "", "")
			r.AddCookie(session)
			return r
		}, true},
		{"form mode, redirect to login", formLoginConfig("secret"), func() *http.Request {
			return plainHTTPRequest(http.MethodGet, "/ui/", "text/html", "", "")
		}, true},
		{"form mode, API client", formLoginConfig("secret"), func() *http.Request {
			r := httptest.NewRequest(http.MethodGet, "/v1/models", nil)
			r.Header.Set("Authorization", "Bearer secret")
			return r
		}, false},
		{"basic mode, browser", config.Config{RequiredAPIKeys: []string{"secret"}}, func() *http.Request {
			r := plainHTTPRequest(http.MethodGet, "/ui/", "text/html", "", "")
			r.SetBasicAuth("anyone", "secret")
			return r
		}, false},
	}
	final := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusOK) })
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			w := httptest.NewRecorder()
			testMiddleware(tt.cfg)(final).ServeHTTP(w, tt.req())
			xfo, csp := w.Header().Get("X-Frame-Options"), w.Header().Get("Content-Security-Policy")
			if got := xfo == "SAMEORIGIN" && csp == "frame-ancestors 'self'"; got != tt.frame {
				t.Errorf("X-Frame-Options = %q, Content-Security-Policy = %q; frame headers set = %v, want %v (status %d)", xfo, csp, got, tt.frame, w.Code)
			}
		})
	}
}

// TestForm_LoweredTTLEndsLongerSessions pins that lowering sessionTTL ends
// sessions issued under the longer one, which would otherwise last as long
// as they were issued for. A session with no more left than the new
// sessionTTL keeps it.
func TestForm_LoweredTTLEndsLongerSessions(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	withTTL := func(seconds int) *sessionAuth {
		cfg := formLoginConfig("secret")
		noCap := 0
		cfg.Auth.Settings.Form.SessionTTL = &seconds
		cfg.Auth.Settings.Form.SessionMaxLifetime = &noCap
		sa := sessionsFor(cfg)
		sa.now = func() time.Time { return now }
		return sa
	}

	long := withTTL(200 * 24 * 60 * 60)
	issued := long.cookie(httptest.NewRequest(http.MethodPost, "/ui/login", nil), long.start(config.Key{Value: "secret"}))
	if _, ok := withTTL(60).parse(issued); ok {
		t.Error("a 200-day session still counts after sessionTTL was lowered to 60s")
	}

	// Due to end within the new sessionTTL: unaffected.
	short := withTTL(60)
	recent := short.cookie(httptest.NewRequest(http.MethodPost, "/ui/login", nil), short.start(config.Key{Value: "secret"}))
	if _, ok := withTTL(120).parse(recent); !ok {
		t.Error("a 60s session stopped counting under a longer sessionTTL")
	}
	if _, ok := withTTL(60).parse(recent); !ok {
		t.Error("a session issued under the current sessionTTL does not count")
	}
}

// TestForm_LoginReplacesOtherSessions pins that logging in expires this
// instance's other session cookies, so a browser holding two never has the
// cookies' order decide who it is.
func TestForm_LoginReplacesOtherSessions(t *testing.T) {
	cfg := config.Config{Auth: config.AuthConfig{
		Use: []string{config.AuthForm},
		Settings: config.AuthSettings{Form: config.FormAuthSettings{
			Keys: config.Keys{{Name: "admin", Value: "admin-key"}, {Name: "alice", Value: "alice-key"}},
		}},
	}}
	sa := sessionsFor(cfg)
	admin := sessionCookieFor(sa, "admin-key", time.Now().Add(time.Hour))
	foreign := &http.Cookie{Name: sessionCookiePrefix + "deadbeef", Value: "1.x"}

	r := httptest.NewRequest(http.MethodPost, "/ui/login", strings.NewReader(url.Values{"password": {"alice-key"}}.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.Header.Set("Sec-Fetch-Site", "same-origin")
	r.AddCookie(admin)
	r.AddCookie(foreign)
	w := httptest.NewRecorder()
	sa.handleLogin(w, r)

	expired, issued := map[string]bool{}, ""
	for _, c := range w.Result().Cookies() {
		if c.MaxAge < 0 {
			expired[c.Name] = true
		} else {
			issued = c.Name
		}
	}
	if issued != sa.cookieName("alice-key") || !expired[admin.Name] || expired[foreign.Name] {
		t.Errorf("issued %q, expired %v; want alice's issued, admin's expired, another instance's left alone", issued, expired)
	}
}

// TestForm_ClockDriftKeepsSessions pins that an instance sharing the secret
// whose clock runs a little behind the issuer's still accepts its cookies,
// which would otherwise look issued under a longer sessionTTL.
func TestForm_ClockDriftKeepsSessions(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	at := func(clock time.Time) *sessionAuth {
		sa := sessionsFor(withSecret(formLoginConfig("secret"), strings.Repeat("s", config.MinSessionSecretLength)))
		sa.now = func() time.Time { return clock }
		return sa
	}
	issuer := at(now)
	c := issuer.cookie(httptest.NewRequest(http.MethodPost, "/ui/login", nil), issuer.start(config.Key{Value: "secret"}))
	if _, ok := at(now.Add(-2 * time.Minute)).parse(c); !ok {
		t.Error("an instance two minutes behind refused the issuer's cookie")
	}
}

// TestForm_RenewEndpoint pins POST /ui/renew, which the UI sends when
// someone clicks or types: it renews a valid session to a full sessionTTL
// for a request from this instance's own pages, refuses one from another
// site, answers a request without a session with the login marker, and
// renews nothing past sessionMaxLifetime.
func TestForm_RenewEndpoint(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	cfg := formLoginConfig("secret")
	ttl, maxLifetime := 3600, 7200
	cfg.Auth.Settings.Form.SessionTTL = &ttl
	cfg.Auth.Settings.Form.SessionMaxLifetime = &maxLifetime
	sa := sessionsFor(cfg)
	sa.now = func() time.Time { return now }
	renew := func(site string, cookie *http.Cookie) *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodPost, "/ui/renew", nil)
		if site != "" {
			r.Header.Set("Sec-Fetch-Site", site)
		}
		if cookie != nil {
			r.AddCookie(cookie)
		}
		w := httptest.NewRecorder()
		sa.handleRenew(w, r)
		return w
	}

	// A session due to end in a minute is renewed to the full hour.
	expiring := sessionCookieSince(sa, "secret", now.Add(-time.Hour), now.Add(time.Minute))
	w := renew("same-origin", expiring)
	if w.Code != http.StatusNoContent {
		t.Fatalf("renewing a valid session: status = %d, want 204", w.Code)
	}
	cookies := w.Result().Cookies()
	if len(cookies) != 1 || cookies[0].MaxAge != ttl {
		t.Errorf("renewal set %v, want one cookie lasting the %ds sessionTTL", cookies, ttl)
	}

	if w := renew("cross-site", expiring); w.Code != http.StatusForbidden || len(w.Result().Cookies()) != 0 {
		t.Errorf("renewal from another site: status = %d, cookies %v; want 403 and none", w.Code, w.Result().Cookies())
	}
	if w := renew("same-origin", nil); w.Code != http.StatusUnauthorized || w.Header().Get(swaputil.LoginRequiredHeader) != "required" {
		t.Errorf("renewal without a session: status = %d, marker %q; want 401 sending the UI to log in", w.Code, w.Header().Get(swaputil.LoginRequiredHeader))
	}

	// At sessionMaxLifetime the session stays as it is, ending on time.
	capped := sessionCookieSince(sa, "secret", now.Add(-2*time.Hour+time.Minute), now.Add(time.Minute))
	if w := renew("same-origin", capped); w.Code != http.StatusNoContent || len(w.Result().Cookies()) != 0 {
		t.Errorf("renewal at sessionMaxLifetime: status = %d, cookies %v; want 204 and none", w.Code, w.Result().Cookies())
	}
}
