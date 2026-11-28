package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/mostlygeek/llama-swap/internal/config"
)

// accessServer is a server with models m1 (alias m1-alias) and m2 and two
// named keys: admin, with full access, and alice, limited to aliceModels.
func accessServer(t *testing.T, aliceModels string) *Server {
	t.Helper()
	cfg, err := config.LoadConfigFromReader(strings.NewReader(`
models:
  m1:
    cmd: echo ${PORT}
    aliases: [m1-alias]
  m2:
    cmd: echo ${PORT}
auth:
  use: [basic]
  settings:
    basic:
      admin: admin-key
      alice: alice-key
  access:
    alice:
      models: ` + aliceModels + `
`))
	if err != nil {
		t.Fatalf("LoadConfigFromReader: %v", err)
	}
	return newTestServerWithConfig(cfg, newStubRouter([]string{"m1", "m2"}, "ok"), newStubRouter(nil, ""))
}

func serveAs(s *Server, key string, r *http.Request) *httptest.ResponseRecorder {
	r.Header.Set("Authorization", "Bearer "+key)
	w := httptest.NewRecorder()
	s.ServeHTTP(w, r)
	return w
}

func chat(model string) *http.Request {
	r := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", strings.NewReader(`{"model":"`+model+`"}`))
	r.Header.Set("Content-Type", "application/json")
	return r
}

// TestServer_Access pins auth.access: a limited key reaches only its models,
// by any name for them, and nothing that is not for using a model, while a
// key without an entry keeps full access.
func TestServer_Access(t *testing.T) {
	s := accessServer(t, "[m1]")

	for _, c := range []struct {
		name, key string
		req       *http.Request
		want      int
	}{
		{"alice uses her model", "alice-key", chat("m1"), http.StatusOK},
		{"alice uses its alias", "alice-key", chat("m1-alias"), http.StatusOK},
		{"alice uses another model", "alice-key", chat("m2"), http.StatusForbidden},
		{"alice opens her model's upstream page", "alice-key", httptest.NewRequest(http.MethodGet, "/upstream/m1/", nil), http.StatusOK},
		{"alice opens another upstream page", "alice-key", httptest.NewRequest(http.MethodGet, "/upstream/m2/", nil), http.StatusForbidden},
		{"alice calls the UI's API", "alice-key", httptest.NewRequest(http.MethodGet, "/api/version", nil), http.StatusForbidden},
		{"alice opens the UI", "alice-key", httptest.NewRequest(http.MethodGet, "/ui/", nil), http.StatusForbidden},
		{"alice unloads models", "alice-key", httptest.NewRequest(http.MethodGet, "/unload", nil), http.StatusForbidden},
		{"admin uses any model", "admin-key", chat("m2"), http.StatusOK},
		{"admin calls the UI's API", "admin-key", httptest.NewRequest(http.MethodGet, "/api/version", nil), http.StatusOK},
	} {
		t.Run(c.name, func(t *testing.T) {
			if w := serveAs(s, c.key, c.req); w.Code != c.want {
				t.Errorf("status = %d, want %d; body = %q", w.Code, c.want, w.Body.String())
			}
		})
	}
}

// TestServer_AccessListsOnlyItsModels pins that /v1/models shows a limited
// key only the models it may use.
func TestServer_AccessListsOnlyItsModels(t *testing.T) {
	ids := func(s *Server, key string) []string {
		w := serveAs(s, key, httptest.NewRequest(http.MethodGet, "/v1/models", nil))
		var list struct {
			Data []struct {
				ID string `json:"id"`
			} `json:"data"`
		}
		if err := json.Unmarshal(w.Body.Bytes(), &list); err != nil {
			t.Fatalf("decoding /v1/models: %v; body = %q", err, w.Body.String())
		}
		var out []string
		for _, m := range list.Data {
			out = append(out, m.ID)
		}
		return out
	}

	s := accessServer(t, "[m1]")
	if got := ids(s, "alice-key"); !slices.Equal(got, []string{"m1"}) {
		t.Errorf("alice sees %v, want [m1]", got)
	}
	if got := ids(s, "admin-key"); !slices.Contains(got, "m2") {
		t.Errorf("admin sees %v, want every model", got)
	}
}

// TestServer_AccessWildcard pins that "*" lets a key use every model but
// still keeps it away from the UI and /api/: an API-only key.
func TestServer_AccessWildcard(t *testing.T) {
	s := accessServer(t, `["*"]`)
	if w := serveAs(s, "alice-key", chat("m2")); w.Code != http.StatusOK {
		t.Errorf("any model: status = %d, want 200", w.Code)
	}
	if w := serveAs(s, "alice-key", httptest.NewRequest(http.MethodGet, "/api/version", nil)); w.Code != http.StatusForbidden {
		t.Errorf("/api/version: status = %d, want 403", w.Code)
	}
}

// TestServer_AccessForFormSessions pins that a session counts as the key it
// logged in with, so a limited key is limited through the login page too.
func TestServer_AccessForFormSessions(t *testing.T) {
	cfg, err := config.LoadConfigFromReader(strings.NewReader(`
models:
  m1:
    cmd: echo ${PORT}
  m2:
    cmd: echo ${PORT}
auth:
  use: [form]
  settings:
    form:
      keys:
        admin: admin-key
        alice: alice-key
  access:
    alice:
      models: [m1]
`))
	if err != nil {
		t.Fatalf("LoadConfigFromReader: %v", err)
	}
	s := newTestServerWithConfig(cfg, newStubRouter([]string{"m1", "m2"}, "ok"), newStubRouter(nil, ""))
	cookie := loginCookie(t, s, "alice-key")

	sessionRequest := func(r *http.Request) int {
		r.Header.Set("Sec-Fetch-Site", "same-origin")
		r.Header.Set("Sec-Fetch-Mode", "cors")
		r.AddCookie(cookie)
		w := httptest.NewRecorder()
		s.ServeHTTP(w, r)
		return w.Code
	}
	if got := sessionRequest(chat("m1")); got != http.StatusOK {
		t.Errorf("session, own model: status = %d, want 200", got)
	}
	if got := sessionRequest(chat("m2")); got != http.StatusForbidden {
		t.Errorf("session, other model: status = %d, want 403", got)
	}
	if got := sessionRequest(httptest.NewRequest(http.MethodGet, "/api/version", nil)); got != http.StatusForbidden {
		t.Errorf("session, /api/version: status = %d, want 403", got)
	}
}
