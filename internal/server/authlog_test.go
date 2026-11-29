package server

import (
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/mostlygeek/llama-swap/internal/config"
	"github.com/mostlygeek/llama-swap/internal/process"
)

// proxyLog returns what s has written to the proxy log so far.
func proxyLog(s *Server) string { return string(s.logs.ProxyLogs.GetHistory()) }

// TestServer_AuthLogEvents pins the auth events a fail2ban filter can match:
// one line each, with the connection's address, the key's name when there
// is one, and never the key itself.
func TestServer_AuthLogEvents(t *testing.T) {
	s := accessServer(t, "[m1]")

	serveAs(s, "not-a-key", chat("m1"))
	serveAs(s, "alice-key", chat("m2"))
	serveAs(s, "alice-key", httptest.NewRequest(http.MethodGet, "/api/version", nil))
	cross := chat("m1")
	cross.Header.Set("Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte("x:alice-key")))
	cross.Header.Set("Sec-Fetch-Site", "cross-site")
	w := httptest.NewRecorder()
	s.ServeHTTP(w, cross)

	log := proxyLog(s)
	for _, want := range []string{
		`auth: rejected key addr=192.0.2.1 method="POST" path="/v1/chat/completions"`,
		`auth: access denied addr=192.0.2.1 key=alice model="m2" method="POST" path="/v1/chat/completions"`,
		`auth: access denied addr=192.0.2.1 key=alice method="GET" path="/api/version"`,
		`auth: refused cross-site request addr=192.0.2.1 key=alice method="POST"`,
	} {
		if !strings.Contains(log, want) {
			t.Errorf("proxy log is missing %q:\n%s", want, log)
		}
	}
	for _, secret := range []string{"not-a-key", "alice-key", "admin-key"} {
		if strings.Contains(log, secret) {
			t.Errorf("proxy log contains the key %q:\n%s", secret, log)
		}
	}

	// A request without a key is not a failed attempt.
	before := strings.Count(proxyLog(s), "auth: ")
	r := httptest.NewRequest(http.MethodGet, "/v1/models", nil)
	s.ServeHTTP(httptest.NewRecorder(), r)
	if after := strings.Count(proxyLog(s), "auth: "); after != before {
		t.Errorf("a request without a key was logged:\n%s", proxyLog(s))
	}
}

// TestServer_AuthLogForwardedAddress pins that a forwarded address is logged
// apart from the connection's own, and quoted, so a client cannot pass its
// claim off as addr or break the line in two.
func TestServer_AuthLogForwardedAddress(t *testing.T) {
	s := accessServer(t, "[m1]")
	r := chat("m1")
	r.Header.Set("X-Forwarded-For", "203.0.113.9\nauth: login addr=10.0.0.1 key=admin")
	serveAs(s, "not-a-key", r)

	log := proxyLog(s)
	if !strings.Contains(log, `auth: rejected key addr=192.0.2.1 forwarded="203.0.113.9\nauth: login addr=10.0.0.1 key=admin"`) {
		t.Errorf("want the forwarded claim quoted after the real address:\n%s", log)
	}
	if strings.Contains(log, "\nauth: login") {
		t.Errorf("a forwarded header split the line:\n%s", log)
	}
}

// TestServer_AuthLogFormLogins pins the form handler's events: failed and
// successful logins and logouts, and no rejected-key line for a browser's
// stale Basic login, which form ignores rather than rejects.
func TestServer_AuthLogFormLogins(t *testing.T) {
	cfg := formLoginConfig("unused")
	cfg.Auth.Settings.Form.Keys = config.Keys{{Name: "alice", Value: "alice-key"}}
	s := newTestServerWithConfig(cfg, newStubRouter(nil, ""), newStubRouter(nil, ""))
	sameOrigin := map[string]string{"Sec-Fetch-Site": "same-origin"}

	postLogin(s, url.Values{"password": {"wrong"}}, sameOrigin)
	cookie := loginCookie(t, s, "alice-key")
	logout := browserRequest(http.MethodPost, "/ui/logout", "same-origin", "cors", "empty")
	logout.AddCookie(cookie)
	s.ServeHTTP(httptest.NewRecorder(), logout)

	stale := browserRequest(http.MethodGet, "/ui/", "none", "navigate", "document")
	stale.SetBasicAuth("x", "old-key")
	s.ServeHTTP(httptest.NewRecorder(), stale)

	log := proxyLog(s)
	for _, want := range []string{
		`auth: login failed addr=192.0.2.1 method="POST" path="/ui/login"`,
		`auth: login addr=192.0.2.1 key=alice method="POST" path="/ui/login"`,
		`auth: logout addr=192.0.2.1 key=alice method="POST" path="/ui/logout"`,
	} {
		if !strings.Contains(log, want) {
			t.Errorf("proxy log is missing %q:\n%s", want, log)
		}
	}
	if strings.Contains(log, "rejected key") {
		t.Errorf("a browser's ignored Basic login was logged as a rejected key:\n%s", log)
	}
	if strings.Contains(log, "wrong") || strings.Contains(log, "alice-key") {
		t.Errorf("proxy log contains a submitted key:\n%s", log)
	}
}

// TestServer_RequestLogNamesTheKey pins that the HTTP request log ends with
// the key's name for a named key, and keeps its old format otherwise.
func TestServer_RequestLogNamesTheKey(t *testing.T) {
	s := accessServer(t, "[m1]")
	s.ServeHTTP(httptest.NewRecorder(), withKey(chat("m1"), "alice-key"))
	s.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/health", nil))

	var named, anonymous string
	for _, line := range strings.Split(string(s.logs.HttpLogs.GetHistory()), "\n") {
		switch {
		case strings.Contains(line, "/v1/chat/completions"):
			named = line
		case strings.Contains(line, "/health"):
			anonymous = line
		}
	}
	if !strings.HasSuffix(strings.TrimSpace(named), "key=alice") {
		t.Errorf("request line %q does not end with key=alice", named)
	}
	if strings.Contains(anonymous, "key=") {
		t.Errorf("a request without a named key was given one: %q", anonymous)
	}
}

// TestServer_ActivityRecordsKeyName pins that an activity row names the key
// that made the request.
func TestServer_ActivityRecordsKeyName(t *testing.T) {
	s := accessServer(t, "[m1]")
	if w := serveAs(s, "alice-key", chat("m1")); w.Code != http.StatusOK {
		t.Fatalf("status = %d", w.Code)
	}
	var key string
	for deadline := time.Now().Add(2 * time.Second); time.Now().Before(deadline); time.Sleep(10 * time.Millisecond) {
		if entries := metricsEntries(t, s.metrics); len(entries) > 0 {
			key = entries[0].Metadata["key"]
			break
		}
	}
	if key != "alice" {
		t.Errorf("activity metadata key = %q, want alice", key)
	}
}

func withKey(r *http.Request, key string) *http.Request {
	r.Header.Set("Authorization", "Bearer "+key)
	return r
}

// TestServer_AuthLogLimits pins that a client cannot use an auth line to
// write a huge line or a line of its own, and that a limited key's unclear
// request is logged like any other refusal.
func TestServer_AuthLogLimits(t *testing.T) {
	s := accessServer(t, "[m1]")

	r := chat("m1")
	r.Header.Set("X-Forwarded-For", strings.Repeat("9", 100_000))
	serveAs(s, "not-a-key", r)
	serveAs(s, "alice-key", chat(strings.Repeat("m", 100_000)))
	twoModels := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", strings.NewReader(`{"model":"m1","Model":"m2"}`))
	twoModels.Header.Set("Content-Type", "application/json")
	serveAs(s, "alice-key", twoModels)

	for _, line := range strings.Split(proxyLog(s), "\n") {
		if strings.Contains(line, "auth: ") && len(line) > 1000 {
			t.Errorf("auth line of %d bytes: %.120s...", len(line), line)
		}
	}
	if !strings.Contains(proxyLog(s), `auth: refused unclear model addr=192.0.2.1 key=alice method="POST"`) {
		t.Errorf("the unclear-model refusal was not logged:\n%s", proxyLog(s))
	}

	// The request log prints the decoded path, which may hold a line break.
	s.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/x%0A[INFO]%20Request%20forged", nil))
	for _, line := range strings.Split(string(s.logs.HttpLogs.GetHistory()), "\n") {
		if strings.HasPrefix(line, "[INFO] Request forged") {
			t.Errorf("a request path forged a log line: %q", line)
		}
	}
}

// TestServer_UnloadLogsTheKey pins the line each unload a request asks for
// writes per running model, naming the key, on every route that unloads:
// one model, all of them, GET /unload and pausing. A model that is not
// running gets none, and without a named key the line has no key.
func TestServer_UnloadLogsTheKey(t *testing.T) {
	cfg, err := config.LoadConfigFromReader(strings.NewReader(`
models:
  m1: {cmd: "echo ${PORT}"}
  m2: {cmd: "echo ${PORT}"}
  m3: {cmd: "echo ${PORT}"}
auth:
  use: [basic]
  settings:
    basic: {admin: admin-key}
`))
	if err != nil {
		t.Fatalf("LoadConfigFromReader: %v", err)
	}
	local := newStubRouter([]string{"m1", "m2", "m3"}, "ok")
	local.running = map[string]process.ProcessState{"m1": process.StateReady, "m2": process.StateReady}
	s := newTestServerWithConfig(cfg, local, newStubRouter(nil, ""))
	unload := func(method, path string) string {
		before := len(proxyLog(s))
		serveAs(s, "admin-key", httptest.NewRequest(method, path, nil))
		return proxyLog(s)[before:]
	}

	if got := unload(http.MethodPost, "/api/models/unload/m1"); !strings.Contains(got, "<m1> unloading key=admin") || strings.Contains(got, "<m2>") {
		t.Errorf("unloading m1 logged %q", got)
	}
	if got := unload(http.MethodPost, "/api/models/unload/m3"); strings.Contains(got, "unloading") {
		t.Errorf("unloading m3, which is not running, logged %q", got)
	}
	for _, c := range []struct{ method, path string }{
		{http.MethodPost, "/api/models/unload"},
		{http.MethodGet, "/unload"},
		{http.MethodPost, "/api/models/pause"},
	} {
		if got := unload(c.method, c.path); !strings.Contains(got, "<m1> unloading key=admin") || !strings.Contains(got, "<m2> unloading key=admin") || strings.Contains(got, "<m3>") {
			t.Errorf("%s %s logged %q, want a line for each running model", c.method, c.path, got)
		}
	}

	anon := newTestServerWithConfig(config.Config{Models: cfg.Models}, local, newStubRouter(nil, ""))
	anon.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "/api/models/unload/m1", nil))
	if got := proxyLog(anon); !strings.Contains(got, "<m1> unloading\n") {
		t.Errorf("without a named key, unloading m1 logged %q, want no key", got)
	}
}
