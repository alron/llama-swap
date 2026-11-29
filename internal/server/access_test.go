package server

import (
	"bytes"
	"encoding/json"
	"io"
	"mime"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"net/textproto"
	"slices"
	"strings"
	"testing"

	"github.com/mostlygeek/llama-swap/internal/config"
	"github.com/mostlygeek/llama-swap/internal/process"
	"github.com/mostlygeek/llama-swap/internal/swaputil"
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
		// /upstream/ is the upstream's or peer's whole HTTP API, so it is
		// closed to limited keys even for their own models.
		{"alice opens her model's upstream page", "alice-key", httptest.NewRequest(http.MethodGet, "/upstream/m1/", nil), http.StatusForbidden},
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

// TestServer_AccessOneModelPerRequest pins that a limited key's request must
// name a single model. llama-swap routes on the first one it finds, but an
// upstream or peer may read another: the last of repeated JSON keys, or the
// form field rather than ?model=.
func TestServer_AccessOneModelPerRequest(t *testing.T) {
	s := accessServer(t, "[m1]")
	post := func(target, body string) *http.Request {
		r := httptest.NewRequest(http.MethodPost, target, strings.NewReader(body))
		r.Header.Set("Content-Type", "application/json")
		return r
	}

	var form bytes.Buffer
	mw := multipart.NewWriter(&form)
	_ = mw.WriteField("model", "m2")
	_ = mw.Close()
	multipartReq := httptest.NewRequest(http.MethodPost, "/v1/audio/transcriptions?model=m1", &form)
	multipartReq.Header.Set("Content-Type", mw.FormDataContentType())

	for _, c := range []struct {
		name string
		req  *http.Request
		want int
	}{
		{"repeated JSON model key", post("/v1/chat/completions", `{"model":"m1","model":"m2"}`), http.StatusBadRequest},
		{"query and body disagree", post("/v1/chat/completions?model=m2", `{"model":"m1"}`), http.StatusBadRequest},
		{"query and form field disagree", multipartReq, http.StatusBadRequest},
		{"repeated query model", httptest.NewRequest(http.MethodGet, "/props?model=m1&model=m2", nil), http.StatusBadRequest},
		{"the same model twice", post("/v1/chat/completions", `{"model":"m1","model":"m1"}`), http.StatusOK},
		// What a parser after llama-swap could read differently.
		{"key in another case", post("/v1/chat/completions", `{"model":"m1","Model":"m2"}`), http.StatusBadRequest},
		{"key in upper case", post("/v1/chat/completions", `{"model":"m1","MODEL":"m2"}`), http.StatusBadRequest},
		{"second model null", post("/v1/chat/completions", `{"model":"m1","model":null}`), http.StatusBadRequest},
		{"second model empty", post("/v1/chat/completions", `{"model":"m1","model":""}`), http.StatusBadRequest},
		{"model not a string", post("/v1/chat/completions", `{"model":["m1"]}`), http.StatusBadRequest},
		{"junk before the object", post("/v1/chat/completions", `xx{"model":"m1"} {"model":"m2"}`), http.StatusBadRequest},
		{"two objects", post("/v1/chat/completions", `{"model":"m1"} {"model":"m2"}`), http.StatusBadRequest},
		{"UTF-16 body", post("/v1/chat/completions", "\xff\xfe{\x00\"\x00m\x00\"\x00:\x00}\x00"), http.StatusBadRequest},
		{"encoded body", func() *http.Request {
			r := post("/v1/chat/completions", `{"model":"m1"}`)
			r.Header.Set("Content-Encoding", "gzip")
			return r
		}(), http.StatusBadRequest},
		{"two Content-Type headers", func() *http.Request {
			r := post("/v1/chat/completions", `{"model":"m1"}`)
			r.Header.Add("Content-Type", "multipart/form-data; boundary=b1")
			return r
		}(), http.StatusBadRequest},
		{"multipart boundary naming JSON", func() *http.Request {
			r := post("/v1/audio/transcriptions", "{\"model\":\"m1\"}\r\n--application/json\r\nContent-Disposition: form-data; name=\"model\"\r\n\r\nm2\r\n--application/json--\r\n")
			r.Header.Set("Content-Type", `multipart/form-data; boundary="application/json"`)
			return r
		}(), http.StatusBadRequest},
		{"model sent as a file", multipartBody(t, "/v1/audio/transcriptions?model=m1", func(mw *multipart.Writer) {
			fw, _ := mw.CreateFormFile("model", "m")
			_, _ = fw.Write([]byte("m2"))
		}), http.StatusBadRequest},
		{"query separator ;", httptest.NewRequest(http.MethodGet, "/props?model=m1&x=1;model=m2", nil), http.StatusBadRequest},
		{"query key in another case", httptest.NewRequest(http.MethodGet, "/props?model=m1&Model=m2", nil), http.StatusBadRequest},
		{"empty second query model", httptest.NewRequest(http.MethodGet, "/props?model=m1&model=", nil), http.StatusBadRequest},
		{"GET with a body", httptest.NewRequest(http.MethodGet, "/props?model=m1", strings.NewReader(`{"model":"m2"}`)), http.StatusBadRequest},
		{"query with a bad escape", httptest.NewRequest(http.MethodGet, "/props?model=m1&model=%zz", nil), http.StatusBadRequest},
		{"query with a trailing %", httptest.NewRequest(http.MethodGet, "/props?model=m1&model=m2%", nil), http.StatusBadRequest},
		{"second Content-Encoding line", func() *http.Request {
			r := post("/v1/chat/completions", `{"model":"m1"}`)
			r.Header.Add("Content-Encoding", "identity")
			r.Header.Add("Content-Encoding", "gzip")
			return r
		}(), http.StatusBadRequest},
		{"invalid UTF-8 in a filename", multipartBody(t, "/v1/audio/transcriptions?model=m1", func(mw *multipart.Writer) {
			h := make(textproto.MIMEHeader)
			h.Set("Content-Disposition", "form-data; name=\"file\"; filename*=UTF-8''a%85.wav")
			pw, _ := mw.CreatePart(h)
			_, _ = pw.Write([]byte("RIFF"))
		}), http.StatusBadRequest},
		{"form body on a JSON endpoint", func() *http.Request {
			r := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", strings.NewReader("model=m1&models=m2"))
			r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			return r
		}(), http.StatusBadRequest},
		{"line break in a filename", multipartBody(t, "/v1/audio/transcriptions?model=m1", func(mw *multipart.Writer) {
			h := make(textproto.MIMEHeader)
			h.Set("Content-Disposition", "form-data; name=\"file\"; filename*=UTF-8''a.wav%0D%0AContent-Disposition%3A%20form-data%3B%20name%3Dmodel")
			pw, _ := mw.CreatePart(h)
			_, _ = pw.Write([]byte("m2"))
		}), http.StatusBadRequest},
		{"plain JSON", post("/v1/chat/completions", `{"model":"m1","messages":[]}`), http.StatusOK},
	} {
		t.Run(c.name, func(t *testing.T) {
			if w := serveAs(s, "alice-key", c.req); w.Code != c.want {
				t.Errorf("status = %d, want %d; body = %q", w.Code, c.want, w.Body.String())
			}
		})
	}
}

// TestServer_AccessProfilePinOnAlias pins that a grant on a model does not
// cover a name a profile pin routes elsewhere, even when that name is one of
// the model's aliases.
func TestServer_AccessProfilePinOnAlias(t *testing.T) {
	cfg, err := config.LoadConfigFromReader(strings.NewReader(`
models:
  small:
    cmd: echo ${PORT}
    aliases: [s]
  big:
    cmd: echo ${PORT}
profiles:
  night:
    pins:
      s: big
auth:
  use: [basic]
  settings:
    basic: {admin: admin-key, alice: alice-key}
  access:
    alice:
      models: [small]
`))
	if err != nil {
		t.Fatalf("LoadConfigFromReader: %v", err)
	}
	s := newTestServerWithConfig(cfg, newStubRouter([]string{"small", "big"}, "ok"), newStubRouter(nil, ""))
	if _, err := s.setActiveProfile("night"); err != nil {
		t.Fatal(err)
	}
	if w := serveAs(s, "alice-key", chat("small")); w.Code != http.StatusOK {
		t.Errorf("small: status = %d, want 200", w.Code)
	}
	if w := serveAs(s, "alice-key", chat("s")); w.Code != http.StatusForbidden {
		t.Errorf("s, pinned to big: status = %d, want 403", w.Code)
	}
}

// TestServer_AuthDenyOnly pins that auth.use: [deny] denies every request
// rather than leaving the chain empty, which would allow everything.
func TestServer_AuthDenyOnly(t *testing.T) {
	cfg, err := config.LoadConfigFromReader(strings.NewReader("auth:\n  use: [deny]\n"))
	if err != nil {
		t.Fatalf("LoadConfigFromReader: %v", err)
	}
	s := newTestServerWithConfig(cfg, newStubRouter(nil, ""), newStubRouter(nil, ""))
	w := httptest.NewRecorder()
	s.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/api/version", nil))
	if w.Code != http.StatusUnauthorized {
		t.Errorf("status = %d, want 401", w.Code)
	}
}

func multipartBody(t *testing.T, target string, parts func(*multipart.Writer)) *http.Request {
	t.Helper()
	var body bytes.Buffer
	mw := multipart.NewWriter(&body)
	parts(mw)
	if err := mw.Close(); err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequest(http.MethodPost, target, &body)
	r.Header.Set("Content-Type", mw.FormDataContentType())
	return r
}

// TestServer_AccessRebuildsFormBodies pins that a limited key's form request
// reaches the upstream rebuilt from what llama-swap parsed, so a part Go
// skipped, such as one with an attachment disposition, never gets there.
func TestServer_AccessRebuildsFormBodies(t *testing.T) {
	s := accessServer(t, "[m1]")
	local := s.local.(*stubRouter)
	var forwarded string
	local.serveHTTP = func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		forwarded = string(b)
		_, _ = w.Write([]byte("ok"))
	}

	raw := "--b1\r\nContent-Disposition: form-data; name=\"model\"\r\n\r\nm1\r\n" +
		"--b1\r\nContent-Disposition: attachment; name=\"model\"\r\n\r\nm2\r\n--b1--\r\n"
	r := httptest.NewRequest(http.MethodPost, "/v1/audio/transcriptions", strings.NewReader("preamble\r\n"+raw))
	r.Header.Set("Content-Type", "multipart/form-data; boundary=b1")
	if w := serveAs(s, "alice-key", r); w.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %q", w.Code, w.Body.String())
	}
	if strings.Contains(forwarded, "m2") || strings.Contains(forwarded, "preamble") || !strings.Contains(forwarded, "m1") {
		t.Errorf("upstream got %q; want only the part llama-swap parsed", forwarded)
	}
}

// TestServer_AccessRefusesRealtime pins that a limited key cannot open
// /v1/realtime, whose session events name models llama-swap does not check.
func TestServer_AccessRefusesRealtime(t *testing.T) {
	s := accessServer(t, "[m1]")
	r := httptest.NewRequest(http.MethodGet, "/v1/realtime?model=m1", nil)
	if w := serveAs(s, "alice-key", r); w.Code != http.StatusForbidden {
		t.Errorf("status = %d, want 403", w.Code)
	}
}

// TestServer_AccessForwardsWhatWasChecked pins that a limited key's request
// reaches the upstream in the form it was checked in: no charset that could
// have the body decoded differently, and file parts keeping their type.
func TestServer_AccessForwardsWhatWasChecked(t *testing.T) {
	s := accessServer(t, "[m1]")
	local := s.local.(*stubRouter)
	var got *http.Request
	var body []byte
	local.serveHTTP = func(w http.ResponseWriter, r *http.Request) {
		got = r
		body, _ = io.ReadAll(r.Body)
		_, _ = w.Write([]byte("ok"))
	}

	r := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", strings.NewReader(`{"model":"m1","x":"+ACI-,+ACI-model+ACI-:+ACI-m2"}`))
	r.Header.Set("Content-Type", "application/json; charset=utf-7")
	if w := serveAs(s, "alice-key", r); w.Code != http.StatusOK {
		t.Fatalf("utf-7 JSON: status = %d", w.Code)
	}
	if ct := got.Header.Get("Content-Type"); ct != "application/json" {
		t.Errorf("upstream Content-Type = %q, want a bare application/json", ct)
	}

	r = multipartBody(t, "/v1/audio/transcriptions", func(mw *multipart.Writer) {
		_ = mw.WriteField("model", "m1")
		h := make(textproto.MIMEHeader)
		h.Set("Content-Disposition", `form-data; name="file"; filename="a.png"`)
		h.Set("Content-Type", "image/png")
		pw, _ := mw.CreatePart(h)
		_, _ = pw.Write([]byte("PNG"))
	})
	if w := serveAs(s, "alice-key", r); w.Code != http.StatusOK {
		t.Fatalf("multipart: status = %d", w.Code)
	}
	_, params, _ := mime.ParseMediaType(got.Header.Get("Content-Type"))
	mr := multipart.NewReader(bytes.NewReader(body), params["boundary"])
	for {
		part, err := mr.NextPart()
		if err != nil {
			break
		}
		if part.FormName() == "file" && part.Header.Get("Content-Type") != "image/png" {
			t.Errorf("file part Content-Type = %q, want image/png kept", part.Header.Get("Content-Type"))
		}
	}
}

// TestServer_AccessRefusesRealtimeHandshake pins that a limited key opening
// a realtime websocket that names its model later is refused before the
// handshake, not after.
func TestServer_AccessRefusesRealtimeHandshake(t *testing.T) {
	s := accessServer(t, "[m1]")
	r := httptest.NewRequest(http.MethodGet, "/v1/realtime?intent=transcription", nil)
	r.Header.Set("Connection", "Upgrade")
	r.Header.Set("Upgrade", "websocket")
	r.Header.Set("Sec-WebSocket-Version", "13")
	r.Header.Set("Sec-WebSocket-Key", "dGhlIHNhbXBsZSBub25jZQ==")
	if w := serveAs(s, "alice-key", r); w.Code != http.StatusForbidden {
		t.Errorf("status = %d, want 403 before any upgrade", w.Code)
	}
}

// TestServer_AccessDropsUpgradeOffers pins that a limited key's offer to
// upgrade the connection, which some clients make on every request, is
// dropped and the request served, so no upgraded connection can carry
// unchecked requests to the upstream.
func TestServer_AccessDropsUpgradeOffers(t *testing.T) {
	s := accessServer(t, "[m1]")
	local := s.local.(*stubRouter)
	var got http.Header
	local.serveHTTP = func(w http.ResponseWriter, r *http.Request) {
		got = r.Header.Clone()
		_, _ = w.Write([]byte("ok"))
	}
	r := chat("m1")
	r.Header.Set("Connection", "Upgrade, HTTP2-Settings, keep-alive")
	r.Header.Set("Upgrade", "h2c")
	r.Header.Set("HTTP2-Settings", "AAMAAABkAAQAAP__")
	if w := serveAs(s, "alice-key", r); w.Code != http.StatusOK {
		t.Fatalf("status = %d, want the request served", w.Code)
	}
	if got.Get("Upgrade") != "" || got.Get("HTTP2-Settings") != "" || strings.Contains(strings.ToLower(got.Get("Connection")), "upgrade") {
		t.Errorf("upstream got Upgrade=%q HTTP2-Settings=%q Connection=%q; want the offer gone", got.Get("Upgrade"), got.Get("HTTP2-Settings"), got.Get("Connection"))
	}
}

// TestServer_AccessLoadFalse pins load: false: the key may use a model only
// while it is running, and gets a 409 rather than starting one, while a key
// without the limit still starts it.
func TestServer_AccessLoadFalse(t *testing.T) {
	cfg, err := config.LoadConfigFromReader(strings.NewReader(`
models:
  m1:
    cmd: echo ${PORT}
  m2:
    cmd: echo ${PORT}
auth:
  use: [basic]
  settings:
    basic: {admin: admin-key, alice: alice-key}
  access:
    alice:
      models: ["*"]
      load: false
`))
	if err != nil {
		t.Fatalf("LoadConfigFromReader: %v", err)
	}
	local := newStubRouter([]string{"m1", "m2"}, "ok")
	local.running = map[string]process.ProcessState{"m1": process.StateReady}
	mayStart := true
	local.serveHTTP = func(w http.ResponseWriter, r *http.Request) {
		mayStart = swaputil.MayStartModel(r.Context())
		w.Write([]byte("ok"))
	}
	s := newTestServerWithConfig(cfg, local, newStubRouter(nil, ""))

	if w := serveAs(s, "alice-key", chat("m1")); w.Code != http.StatusOK {
		t.Errorf("running model: status = %d, want 200", w.Code)
	}
	if mayStart {
		t.Error("alice's request reached the router without the mark that it may not start a model")
	}
	if w := serveAs(s, "alice-key", chat("m2")); w.Code != http.StatusConflict {
		t.Errorf("stopped model: status = %d, want 409; body = %q", w.Code, w.Body.String())
	}
	if w := serveAs(s, "admin-key", chat("m2")); w.Code != http.StatusOK {
		t.Errorf("admin, stopped model: status = %d, want 200", w.Code)
	}
	if !mayStart {
		t.Error("admin's request was marked as one that may not start a model")
	}
}
