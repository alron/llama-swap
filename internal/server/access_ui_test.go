package server

import (
	"bufio"
	"context"
	"encoding/json"
	"maps"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/mostlygeek/llama-swap/internal/config"
	"github.com/mostlygeek/llama-swap/internal/event"
	"github.com/mostlygeek/llama-swap/internal/process"
	"github.com/mostlygeek/llama-swap/internal/router"
	"github.com/mostlygeek/llama-swap/internal/swaputil"
)

// uiServer is a server with models m1 and m2 and three named keys: admin,
// with full access; alice, limited to m1 with ui: true; and bob, limited to
// m1 for API clients only.
func uiServer(t *testing.T) *Server {
	t.Helper()
	return uiServerWith(t, newStubRouter([]string{"m1", "m2"}, "ok"))
}

// uiServerWith is uiServer with local as its local router.
func uiServerWith(t *testing.T, local router.LocalRouter) *Server {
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
	return newTestServerWithConfig(cfg, local, newStubRouter(nil, ""))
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

// statusRouter is a stub router whose model states a test may change while
// an event stream reads them.
type statusRouter struct {
	*stubRouter
	mu     sync.Mutex
	states map[string]process.ProcessState
}

func (r *statusRouter) set(model string, state process.ProcessState) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.states[model] = state
}

func (r *statusRouter) RunningModels() map[string]process.ProcessState {
	r.mu.Lock()
	defer r.mu.Unlock()
	return maps.Clone(r.states)
}

func (r *statusRouter) RunningStatus() map[string]process.Status {
	out := map[string]process.Status{}
	for id, state := range r.RunningModels() {
		out[id] = process.Status{State: state, ReadySince: r.readySince[id]}
	}
	return out
}

// eventLog collects the messages of an event stream as "type: data".
type eventLog struct {
	mu       sync.Mutex
	messages []string
}

func (l *eventLog) since(n int) []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return append([]string(nil), l.messages[n:]...)
}

func (l *eventLog) count() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return len(l.messages)
}

// listenEvents follows key's /api/events stream on the server at base until
// the test ends.
func listenEvents(t *testing.T, base, key string) *eventLog {
	t.Helper()
	req, _ := http.NewRequest(http.MethodGet, base+"/api/events", nil)
	req.Header.Set("Authorization", "Bearer "+key)
	resp, err := http.DefaultTransport.RoundTrip(req)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { resp.Body.Close() })
	l := &eventLog{}
	go func() {
		lines := bufio.NewScanner(resp.Body)
		lines.Buffer(make([]byte, 1<<20), 1<<20)
		for lines.Scan() {
			data, ok := strings.CutPrefix(lines.Text(), "data:")
			if !ok {
				continue
			}
			var m messageEnvelope
			if json.Unmarshal([]byte(strings.TrimSpace(data)), &m) == nil {
				l.mu.Lock()
				l.messages = append(l.messages, string(m.Type)+": "+m.Data)
				l.mu.Unlock()
			}
		}
	}()
	time.Sleep(100 * time.Millisecond)
	return l
}

// TestServer_AccessUIEventsOfOthers pins that what changes only for others,
// such as the end of another key's request or the state of a model the key
// cannot use, sends a UI key's stream nothing, while its own changes still
// reach it.
func TestServer_AccessUIEventsOfOthers(t *testing.T) {
	// m1 is running, so every payload carries its growing uptime.
	local := &statusRouter{stubRouter: newStubRouter([]string{"m1", "m2"}, "ok"), states: map[string]process.ProcessState{"m1": process.StateReady}}
	local.readySince = map[string]time.Time{"m1": time.Now().Add(-time.Minute)}
	s := uiServerWith(t, local)
	front := httptest.NewServer(s)
	// Closes after the stream does: cleanups run last first.
	t.Cleanup(front.Close)
	alice := listenEvents(t, front.URL, "alice-key")
	inFlight := func(key string) (id string) {
		CreateAuthMiddleware(s.cfg)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			id = s.inflight.Add(r, func() {})
		})).ServeHTTP(httptest.NewRecorder(), withKey(httptest.NewRequest(http.MethodPost, "/v1/chat/completions", nil), key))
		return id
	}
	changeState := func(model string) {
		local.set(model, process.StateStarting)
		event.Emit(swaputil.ProcessStateChangeEvent{ProcessName: model, OldState: string(process.StateStopped), NewState: string(process.StateStarting)})
	}

	mark := alice.count()
	s.inflight.Remove(inFlight("admin-key"))
	changeState("m2")
	time.Sleep(150 * time.Millisecond)
	if got := alice.since(mark); len(got) != 0 {
		t.Errorf("alice's stream carried what changed only for others:\n%s", strings.Join(got, "\n"))
	}

	mark = alice.count()
	mine := inFlight("alice-key")
	s.inflight.Remove(mine)
	changeState("m1")
	time.Sleep(150 * time.Millisecond)
	got := strings.Join(alice.since(mark), "\n")
	for _, want := range []string{`inflight: {"operation":"remove","id":"` + mine + `"}`, `"id":"m1"`, `"state":"starting"`} {
		if !strings.Contains(got, want) {
			t.Errorf("alice's stream is missing %s of her own:\n%s", want, got)
		}
	}
}
