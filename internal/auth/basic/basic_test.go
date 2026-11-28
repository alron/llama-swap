package basic

import (
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/mostlygeek/llama-swap/internal/auth"
	"github.com/mostlygeek/llama-swap/internal/config"
)

func TestBasic_IsCrossSiteBasicAuth(t *testing.T) {
	basic := "Basic " + base64.StdEncoding.EncodeToString([]byte("user:secret"))
	lowerBasic := "basic " + base64.StdEncoding.EncodeToString([]byte("user:secret"))
	cases := []struct {
		name, method, path, auth, site, mode, origin string
		want                                         bool
	}{
		{"x-api-key only", "POST", "/api/models/unload", "", "cross-site", "no-cors", "https://evil.example", false},
		{"lowercase basic scheme cross-site", "GET", "/unload", lowerBasic, "cross-site", "no-cors", "", true},
		{"cross-site json as text/plain", "POST", "/v1/chat/completions", basic, "cross-site", "navigate", "https://evil.example", true},
		{"cross-site link to ui", "GET", "/ui/", basic, "cross-site", "navigate", "", false},
		{"cross-site fetch of ui", "GET", "/ui/", basic, "cross-site", "no-cors", "", true},
		{"cross-site navigate to unload", "GET", "/unload", basic, "cross-site", "navigate", "", true},
		{"old browser same origin", "POST", "/api/models/pause", basic, "", "", "http://localhost:8080", false},
		{"old browser null origin", "POST", "/api/models/pause", basic, "", "", "null", true},
		{"old browser cross-site get", "GET", "/running", basic, "", "", "https://evil.example", false},
	}
	for _, c := range cases {
		r := httptest.NewRequest(c.method, "http://localhost:8080"+c.path, nil)
		if c.auth != "" {
			r.Header.Set("Authorization", c.auth)
		}
		if c.site != "" {
			r.Header.Set("Sec-Fetch-Site", c.site)
		}
		if c.mode != "" {
			r.Header.Set("Sec-Fetch-Mode", c.mode)
		}
		if c.origin != "" {
			r.Header.Set("Origin", c.origin)
		}
		if got := IsCrossSiteBasicAuth(r); got != c.want {
			t.Errorf("%s: got %v, want %v", c.name, got, c.want)
		}
	}
}

func TestBasic_Handler(t *testing.T) {
	h := New(config.KeysOf("secret"), nil)
	basicAuth := func(password string) string {
		return "Basic " + base64.StdEncoding.EncodeToString([]byte("user:"+password))
	}

	for _, c := range []struct {
		name, header, value string
		want                bool
	}{
		{"bearer", "Authorization", "Bearer secret", true},
		{"x-api-key", "x-api-key", "secret", true},
		{"basic password", "Authorization", basicAuth("secret"), true},
		{"wrong key", "Authorization", "Bearer nope", false},
		{"no key", "", "", false},
	} {
		r := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", nil)
		if c.header != "" {
			r.Header.Set(c.header, c.value)
		}
		allowed, who, err := h.Allow(r)
		if allowed != c.want || err != nil {
			t.Errorf("%s: allowed = %v, err = %v; want %v", c.name, allowed, err, c.want)
		}
		if who != "" {
			t.Errorf("%s: who = %q for an unnamed key, want empty", c.name, who)
		}
	}

	// A named key reports its name, the identity auth.access limits.
	named := New(config.Keys{{Name: "admin", Value: "one"}, {Name: "alice", Value: "two"}}, nil)
	r := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", nil)
	r.Header.Set("Authorization", "Bearer two")
	if allowed, who, err := named.Allow(r); !allowed || who != "alice" || err != nil {
		t.Errorf("named key: allowed = %v, who = %q, err = %v; want alice", allowed, who, err)
	}

	// A valid Basic login on a request another site started is refused.
	r = httptest.NewRequest(http.MethodPost, "/api/models/unload", nil)
	r.Header.Set("Authorization", basicAuth("secret"))
	r.Header.Set("Sec-Fetch-Site", "cross-site")
	allowed, _, err := h.Allow(r)
	if d, ok := err.(*auth.Denial); allowed || !ok || d.Status != http.StatusForbidden {
		t.Errorf("cross-site Basic: allowed = %v, err = %v; want a 403 Denial", allowed, err)
	}
}

func TestBasic_Deny(t *testing.T) {
	h := New(config.KeysOf("secret"), nil)

	w := httptest.NewRecorder()
	h.Deny(w, httptest.NewRequest(http.MethodGet, "/", nil), nil)
	if w.Code != http.StatusUnauthorized || w.Header().Get("WWW-Authenticate") == "" {
		t.Errorf("no key: status = %d, WWW-Authenticate = %q; want a 401 Basic challenge", w.Code, w.Header().Get("WWW-Authenticate"))
	}

	// A refusal is not a request to log in, so it brings no challenge.
	w = httptest.NewRecorder()
	h.Deny(w, httptest.NewRequest(http.MethodGet, "/", nil), crossSite)
	if w.Code != http.StatusForbidden || w.Header().Get("WWW-Authenticate") != "" {
		t.Errorf("cross-site: status = %d, WWW-Authenticate = %q; want a 403 without a challenge", w.Code, w.Header().Get("WWW-Authenticate"))
	}
}
