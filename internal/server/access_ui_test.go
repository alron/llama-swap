package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/mostlygeek/llama-swap/internal/config"
)

// uiServer is a server with models m1 and m2 and three named keys: admin,
// with full access; alice, limited to m1 with ui: true; and bob, limited to
// m1 for API clients only.
func uiServer(t *testing.T) *Server {
	t.Helper()
	cfg, err := config.LoadConfigFromReader(strings.NewReader(`
models:
  m1:
    cmd: echo ${PORT}
  m2:
    cmd: echo ${PORT}
auth:
  use: [basic]
  settings:
    basic: {admin: admin-key, alice: alice-key, bob: bob-key}
  access:
    alice:
      models: [m1]
      ui: true
    bob:
      models: [m1]
`))
	if err != nil {
		t.Fatalf("LoadConfigFromReader: %v", err)
	}
	return newTestServerWithConfig(cfg, newStubRouter([]string{"m1", "m2"}, "ok"), newStubRouter(nil, ""))
}

// TestServer_AccessUIRoutes pins what ui: true opens: the UI and the routes
// its Models, Playground and Activity pages read, and nothing else.
func TestServer_AccessUIRoutes(t *testing.T) {
	s := uiServer(t)
	for _, c := range []struct {
		key, method, path string
		want              int
	}{
		{"alice-key", http.MethodGet, "/api/version", http.StatusOK},
		{"alice-key", http.MethodGet, "/api/metrics/activity", http.StatusOK},
		{"alice-key", http.MethodGet, "/api/metrics/stats", http.StatusOK},
		{"alice-key", http.MethodGet, "/logs", http.StatusForbidden},
		{"alice-key", http.MethodGet, "/api/events/logs", http.StatusForbidden},
		{"alice-key", http.MethodPost, "/api/models/unload", http.StatusForbidden},
		{"alice-key", http.MethodPost, "/api/models/pause", http.StatusForbidden},
		{"alice-key", http.MethodPut, "/api/profiles/active", http.StatusForbidden},
		{"alice-key", http.MethodGet, "/api/profiles", http.StatusForbidden},
		{"alice-key", http.MethodGet, "/api/performance", http.StatusForbidden},
		{"alice-key", http.MethodPost, "/api/mcp", http.StatusForbidden},
		{"alice-key", http.MethodGet, "/running", http.StatusForbidden},
		{"alice-key", http.MethodGet, "/upstream/m1/", http.StatusForbidden},
		{"bob-key", http.MethodGet, "/api/version", http.StatusForbidden},
		{"bob-key", http.MethodGet, "/ui/", http.StatusForbidden},
	} {
		t.Run(c.key+" "+c.method+" "+c.path, func(t *testing.T) {
			if w := serveAs(s, c.key, httptest.NewRequest(c.method, c.path, nil)); w.Code != c.want {
				t.Errorf("status = %d, want %d", w.Code, c.want)
			}
		})
	}
	if w := serveAs(s, "alice-key", httptest.NewRequest(http.MethodGet, "/ui/", nil)); w.Code == http.StatusForbidden {
		t.Error("alice, with ui: true, was refused the UI")
	}
}

// TestServer_AccessUIOwnActivity pins that a UI key sees only the activity,
// stats and captures of its own requests, and an admin sees everyone's.
func TestServer_AccessUIOwnActivity(t *testing.T) {
	s := uiServer(t)
	s.metrics.enableCaptures = true
	s.metrics.maxCaptureBytes = 1024 * 1024
	captures := map[string]string{}
	for i, key := range []string{"alice", "admin", "alice"} {
		row, ok := s.metrics.queueMetrics(ActivityLogEntry{
			Timestamp: time.Unix(int64(i+1), 0),
			Model:     "m1",
			ReqPath:   "/v1/chat/completions",
			Tokens:    TokenMetrics{InputTokens: 1},
			CaptureID: s.metrics.newCaptureID(time.Unix(int64(i+1), 0)),
			Metadata:  map[string]string{"key": key},
		})
		if !ok || !s.metrics.addCapture(row.CaptureID, ReqRespCapture{ID: row.ID, ReqPath: "/v1/chat/completions"}) {
			t.Fatal("recording activity failed")
		}
		captures[key] = row.CaptureID
	}

	rows := func(key string) int {
		w := serveAs(s, key, httptest.NewRequest(http.MethodGet, "/api/metrics/activity", nil))
		var page struct{ Data []ActivityLogEntry }
		if err := json.Unmarshal(w.Body.Bytes(), &page); err != nil {
			t.Fatalf("activity: %v; body = %q", err, w.Body.String())
		}
		for _, row := range page.Data {
			if key == "alice-key" && row.Metadata["key"] != "alice" {
				t.Errorf("alice sees a row of %q", row.Metadata["key"])
			}
		}
		return len(page.Data)
	}
	if n := rows("alice-key"); n != 2 {
		t.Errorf("alice sees %d rows, want her 2", n)
	}
	if n := rows("admin-key"); n != 3 {
		t.Errorf("admin sees %d rows, want all 3", n)
	}

	w := serveAs(s, "alice-key", httptest.NewRequest(http.MethodGet, "/api/metrics/stats", nil))
	var stats struct {
		TotalRequests int `json:"total_requests"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &stats); err != nil || stats.TotalRequests != 2 {
		t.Errorf("alice's stats count %d requests (%v), want 2", stats.TotalRequests, err)
	}

	if w := serveAs(s, "alice-key", httptest.NewRequest(http.MethodGet, "/api/captures/"+captures["alice"], nil)); w.Code != http.StatusOK {
		t.Errorf("alice's own capture: status = %d, want 200", w.Code)
	}
	if w := serveAs(s, "alice-key", httptest.NewRequest(http.MethodGet, "/api/captures/"+captures["admin"], nil)); w.Code != http.StatusNotFound {
		t.Errorf("admin's capture as alice: status = %d, want 404", w.Code)
	}
	if w := serveAs(s, "admin-key", httptest.NewRequest(http.MethodGet, "/api/captures/"+captures["alice"], nil)); w.Code != http.StatusOK {
		t.Errorf("alice's capture as admin: status = %d, want 200", w.Code)
	}
}

// eventsAs returns the start of key's /api/events stream.
func eventsAs(t *testing.T, s *Server, key string) string {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	r := httptest.NewRequest(http.MethodGet, "/api/events", nil).WithContext(ctx)
	r.Header.Set("Authorization", "Bearer "+key)
	w := httptest.NewRecorder()
	done := make(chan struct{})
	go func() {
		s.ServeHTTP(w, r)
		close(done)
	}()
	time.Sleep(100 * time.Millisecond)
	cancel()
	<-done
	return w.Body.String()
}

// TestServer_AccessUIEvents pins that a UI key's event stream carries only
// its models and its own in-flight requests, tells the UI it is limited, and
// leaves out the Help agent and profiles.
func TestServer_AccessUIEvents(t *testing.T) {
	s := uiServer(t)

	// A request of each in flight, let in by the auth chain as the server
	// would, on paths that tell them apart.
	for key, path := range map[string]string{"admin-key": "/v1/chat/completions", "alice-key": "/v1/completions"} {
		CreateAuthMiddleware(s.cfg)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			s.inflight.Add(r, func() {})
		})).ServeHTTP(httptest.NewRecorder(), withKey(httptest.NewRequest(http.MethodPost, path, nil), key))
	}

	alice := eventsAs(t, s, "alice-key")
	for _, want := range []string{`\"id\":\"m1\"`, `\"limited\":true`, `\"key\":\"alice\"`, `\"helpagent\":{\"disable\":true}`, `/v1/completions`} {
		if !strings.Contains(alice, want) {
			t.Errorf("alice's stream is missing %s; body = %q", want, alice)
		}
	}
	for _, unwanted := range []string{`\"id\":\"m2\"`, `"type":"profileChanged"`, `/v1/chat/completions`} {
		if strings.Contains(alice, unwanted) {
			t.Errorf("alice's stream carries %s; body = %q", unwanted, alice)
		}
	}

	admin := eventsAs(t, s, "admin-key")
	for _, want := range []string{`\"id\":\"m2\"`, `"type":"profileChanged"`, `/v1/chat/completions`, `/v1/completions`} {
		if !strings.Contains(admin, want) {
			t.Errorf("admin's stream is missing %s", want)
		}
	}
}

// TestServer_AccessUIRouteMethods pins that the routes ui: true opens are
// opened for reading only.
func TestServer_AccessUIRouteMethods(t *testing.T) {
	for _, method := range []string{http.MethodPost, http.MethodPut, http.MethodDelete} {
		if uiRoute(httptest.NewRequest(method, "/api/version", nil)) {
			t.Errorf("%s /api/version counts as a UI route", method)
		}
	}
	if !uiRoute(httptest.NewRequest(http.MethodGet, "/api/version", nil)) {
		t.Error("GET /api/version does not count as a UI route")
	}
}
