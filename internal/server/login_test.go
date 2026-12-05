package server

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/mostlygeek/llama-swap/internal/config"
	"github.com/mostlygeek/llama-swap/internal/swaputil"
)

// sessionCookiePrefix starts the name of every form login cookie.
const sessionCookiePrefix = "llama_swap_session_"

// formLoginConfig returns a config with form login enabled for keys, its
// sessions lasting an hour unused.
func formLoginConfig(keys ...string) config.Config {
	ttl := 3600
	return config.Config{Auth: config.AuthConfig{
		Use:      []string{config.AuthForm},
		Settings: config.AuthSettings{Form: config.FormAuthSettings{Keys: config.KeysOf(keys...), SessionTTL: &ttl}},
	}}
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

// loginCookie logs in to s with key through its login page and returns the
// session cookie, as a browser holds it.
func loginCookie(t *testing.T, s *Server, key string) *http.Cookie {
	t.Helper()
	w := postLogin(s, url.Values{"password": {key}}, map[string]string{"Sec-Fetch-Site": "same-origin"})
	cookies := w.Result().Cookies()
	if w.Code != http.StatusSeeOther || len(cookies) != 1 {
		t.Fatalf("login: status = %d, cookies = %v", w.Code, cookies)
	}
	return &http.Cookie{Name: cookies[0].Name, Value: cookies[0].Value}
}

// postLogin submits the login form to s. headers are set on the request.
func postLogin(s *Server, form url.Values, headers map[string]string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(http.MethodPost, "/ui/login", strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	for name, value := range headers {
		r.Header.Set(name, value)
	}
	w := httptest.NewRecorder()
	s.ServeHTTP(w, r)
	return w
}

// TestServer_Login_Flow walks the login page, a failed and a successful login,
// use of the session, and logout through the full router.
func TestServer_Login_Flow(t *testing.T) {
	s := newTestServerWithConfig(formLoginConfig("secret", "other"), newStubRouter(nil, ""), newStubRouter(nil, ""))
	sameOrigin := map[string]string{"Sec-Fetch-Site": "same-origin", "Sec-Fetch-Mode": "navigate", "Sec-Fetch-Dest": "document"}

	// The page is served without credentials, carries the hint password
	// managers look for, and may not be framed or post elsewhere.
	w := httptest.NewRecorder()
	s.ServeHTTP(w, browserRequest(http.MethodGet, "/ui/login?next=%2Fui%2F", "none", "navigate", "document"))
	if w.Code != http.StatusOK {
		t.Fatalf("GET /ui/login: status = %d, want 200", w.Code)
	}
	body := w.Body.String()
	for _, want := range []string{`autocomplete="current-password"`, `value="/ui/"`, `action="login"`} {
		if !strings.Contains(body, want) {
			t.Errorf("login page missing %s", want)
		}
	}
	if csp := w.Header().Get("Content-Security-Policy"); !strings.Contains(csp, "frame-ancestors 'none'") || !strings.Contains(csp, "form-action 'self'") {
		t.Errorf("Content-Security-Policy = %q", csp)
	}

	w = postLogin(s, url.Values{"password": {"wrong"}, "next": {"/ui/"}}, sameOrigin)
	if w.Code != http.StatusUnauthorized {
		t.Errorf("wrong key: status = %d, want 401", w.Code)
	}
	if len(w.Result().Cookies()) != 0 {
		t.Error("wrong key: a cookie was set")
	}
	if !strings.Contains(w.Body.String(), "not valid") {
		t.Error("wrong key: page does not say the key was rejected")
	}

	w = postLogin(s, url.Values{"password": {"secret"}, "next": {"/ui/"}}, map[string]string{"Sec-Fetch-Site": "cross-site"})
	if w.Code != http.StatusForbidden {
		t.Errorf("cross-site login: status = %d, want 403", w.Code)
	}

	w = postLogin(s, url.Values{"password": {"other"}, "next": {"/ui/#/models"}}, sameOrigin)
	if w.Code != http.StatusSeeOther {
		t.Fatalf("login: status = %d, want 303", w.Code)
	}
	if loc := w.Header().Get("Location"); loc != "../ui/#/models" {
		t.Errorf("login: Location = %q, want ../ui/#/models", loc)
	}
	cookies := w.Result().Cookies()
	if len(cookies) != 1 {
		t.Fatalf("login: %d cookies set, want 1", len(cookies))
	}
	session := cookies[0]
	if !strings.HasPrefix(session.Name, sessionCookiePrefix) || !session.HttpOnly || session.SameSite != http.SameSiteLaxMode || session.Secure || session.Path != "/" || session.MaxAge != 3600 {
		t.Errorf("login: unexpected cookie %+v", session)
	}

	// The session authenticates the UI's own requests.
	r := browserRequest(http.MethodGet, "/api/version", "same-origin", "cors", "empty")
	r.AddCookie(session)
	w = httptest.NewRecorder()
	s.ServeHTTP(w, r)
	if w.Code != http.StatusOK {
		t.Errorf("GET /api/version with session: status = %d, want 200", w.Code)
	}

	// Revisiting the login page while logged in goes straight on.
	r = browserRequest(http.MethodGet, "/ui/login?next=%2Fui%2F", "none", "navigate", "document")
	r.AddCookie(session)
	w = httptest.NewRecorder()
	s.ServeHTTP(w, r)
	if w.Code != http.StatusSeeOther || w.Header().Get("Location") != "../ui/" {
		t.Errorf("GET /ui/login with session: status = %d, Location = %q, want 303 ../ui/", w.Code, w.Header().Get("Location"))
	}

	// Logout expires this instance's cookie and returns to the login page,
	// leaving another instance's cookie on the same host alone.
	foreign := &http.Cookie{Name: sessionCookiePrefix + "deadbeef", Value: "1.x"}
	r = browserRequest(http.MethodPost, "/ui/logout", "same-origin", "cors", "empty")
	r.AddCookie(session)
	r.AddCookie(foreign)
	w = httptest.NewRecorder()
	s.ServeHTTP(w, r)
	if w.Code != http.StatusSeeOther || w.Header().Get("Location") != "login" {
		t.Errorf("logout: status = %d, Location = %q, want 303 login", w.Code, w.Header().Get("Location"))
	}
	cleared := w.Result().Cookies()
	if len(cleared) != 1 || cleared[0].Name != session.Name || cleared[0].MaxAge >= 0 {
		t.Errorf("logout: cookies = %+v, want only %s expired", cleared, session.Name)
	}
}

// TestServer_Login_PlainHTTP pins the login form's origin check for browsers
// that send no Sec-Fetch-* headers, which is every browser on plain HTTP to a
// LAN address.
func TestServer_Login_PlainHTTP(t *testing.T) {
	s := newTestServerWithConfig(formLoginConfig("secret"), newStubRouter(nil, ""), newStubRouter(nil, ""))
	form := url.Values{"password": {"secret"}, "next": {"/ui/"}}

	tests := []struct {
		name    string
		headers map[string]string
		host    string
		want    int
	}{
		{"posted from the login page", map[string]string{"Origin": "http://example.com", "Referer": "http://example.com/ui/login"}, "", http.StatusSeeOther},
		{"posted from another port", map[string]string{"Origin": "http://example.com:9000"}, "", http.StatusForbidden},
		{"no Origin or Referer", nil, "", http.StatusForbidden},
		{"behind a proxy that rewrites Host", map[string]string{"Origin": "http://example.com", "X-Forwarded-Host": "example.com"}, "127.0.0.1:8080", http.StatusSeeOther},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := httptest.NewRequest(http.MethodPost, "/ui/login", strings.NewReader(form.Encode()))
			r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			for name, value := range tt.headers {
				r.Header.Set(name, value)
			}
			if tt.host != "" {
				r.Host = tt.host
			}
			w := httptest.NewRecorder()
			s.ServeHTTP(w, r)
			if w.Code != tt.want {
				t.Errorf("status = %d, want %d", w.Code, tt.want)
			}
		})
	}
}

// TestServer_Login_SecureBehindTLSProxy pins that the cookie is marked Secure
// when a reverse proxy terminated TLS, and only then.
func TestServer_Login_SecureBehindTLSProxy(t *testing.T) {
	s := newTestServerWithConfig(formLoginConfig("secret"), newStubRouter(nil, ""), newStubRouter(nil, ""))

	w := postLogin(s, url.Values{"password": {"secret"}}, map[string]string{"Sec-Fetch-Site": "same-origin", "X-Forwarded-Proto": "https"})
	cookies := w.Result().Cookies()
	if len(cookies) != 1 || !cookies[0].Secure {
		t.Errorf("cookies = %+v, want one Secure cookie", cookies)
	}
}

// TestServer_Login_OnlyInFormMode pins that basic mode registers no login
// routes, so a deployment that never opts in serves what it always did.
func TestServer_Login_OnlyInFormMode(t *testing.T) {
	cfg := config.Config{RequiredAPIKeys: []string{"secret"}}
	s := newTestServerWithConfig(cfg, newStubRouter(nil, ""), newStubRouter(nil, ""))

	w := httptest.NewRecorder()
	s.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/ui/login", nil))
	if w.Code != http.StatusUnauthorized {
		t.Errorf("GET /ui/login: status = %d, want 401 from the protected /ui/ route", w.Code)
	}

	w = postLogin(s, url.Values{"password": {"secret"}}, nil)
	if len(w.Result().Cookies()) != 0 {
		t.Error("POST /ui/login set a cookie in basic mode")
	}
}

// TestServer_Unload_IgnoresSessionCookie pins that GET /unload, which acts on
// a plain GET any page can make a browser send, takes API keys in a header
// only, and that in form mode a browser is neither shown the Basic dialog nor
// sent to the login page, which would only send it back here in a loop.
func TestServer_Unload_IgnoresSessionCookie(t *testing.T) {
	cfg := formLoginConfig("secret")
	s := newTestServerWithConfig(cfg, newStubRouter(nil, ""), newStubRouter(nil, ""))
	session := loginCookie(t, s, "secret")

	tests := []struct {
		name      string
		req       func() *http.Request
		wantCode  int
		challenge bool
	}{
		{
			name: "browser page load with a session",
			req: func() *http.Request {
				r := browserRequest(http.MethodGet, "/unload", "same-origin", "navigate", "document")
				r.AddCookie(session)
				return r
			},
			wantCode: http.StatusUnauthorized,
		},
		{
			// HEAD is served by the GET route, and over plain HTTP a page on
			// another port can send one shaped like a page load.
			name: "HEAD over plain HTTP with a session",
			req: func() *http.Request {
				r := plainHTTPRequest(http.MethodHead, "/unload", "text/html", "", "")
				r.AddCookie(session)
				return r
			},
			wantCode: http.StatusUnauthorized,
		},
		{
			name: "browser with Basic auth",
			req: func() *http.Request {
				r := plainHTTPRequest(http.MethodGet, "/unload", "text/html", "", "")
				r.SetBasicAuth("anyone", "secret")
				return r
			},
			wantCode: http.StatusUnauthorized,
		},
		{
			name: "API client with Bearer",
			req: func() *http.Request {
				r := httptest.NewRequest(http.MethodGet, "/unload", nil)
				r.Header.Set("Authorization", "Bearer secret")
				return r
			},
			wantCode: http.StatusOK,
		},
		{
			name: "API client with Basic auth",
			req: func() *http.Request {
				r := httptest.NewRequest(http.MethodGet, "/unload", nil)
				r.SetBasicAuth("anyone", "secret")
				return r
			},
			wantCode: http.StatusOK,
		},
		{
			name:      "API client without a key",
			req:       func() *http.Request { return httptest.NewRequest(http.MethodGet, "/unload", nil) },
			wantCode:  http.StatusUnauthorized,
			challenge: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			w := httptest.NewRecorder()
			s.ServeHTTP(w, tt.req())
			if w.Code != tt.wantCode {
				t.Errorf("status = %d, want %d", w.Code, tt.wantCode)
			}
			if got := w.Header().Get("WWW-Authenticate") != ""; got != tt.challenge {
				t.Errorf("WWW-Authenticate present = %v, want %v", got, tt.challenge)
			}
		})
	}
}

// TestServer_APIEvents_EndsWithSession runs the real event stream with a
// session about to expire and checks the stream closes on its own.
func TestServer_APIEvents_EndsWithSession(t *testing.T) {
	cfg := formLoginConfig("secret")
	ttl := 2
	cfg.Auth.Settings.Form.SessionTTL = &ttl
	s := newTestServerWithConfig(cfg, newStubRouter(nil, ""), newStubRouter(nil, ""))

	r := browserRequest(http.MethodGet, "/api/events", "same-origin", "cors", "empty")
	r.AddCookie(loginCookie(t, s, "secret"))
	w := httptest.NewRecorder()

	done := make(chan struct{})
	go func() {
		s.ServeHTTP(w, r)
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("event stream still open after the session expired")
	}
	if !strings.Contains(w.Body.String(), `"type":"modelStatus"`) {
		t.Errorf("stream never started; body=%q", w.Body.String())
	}
}

// TestServer_SessionRenewal_Routes runs the real router: an action in the UI
// renews a session past halfway, while a background GET and the event stream
// do not, so an idle open tab still expires.
func TestServer_SessionRenewal_Routes(t *testing.T) {
	cfg := formLoginConfig("secret")
	s := newTestServerWithConfig(cfg, newStubRouter(nil, ""), newStubRouter(nil, ""))
	cookie := loginCookie(t, s, "secret")
	// The cookie stores whole seconds, so a renewal within the second it was
	// issued would not move its expiry.
	time.Sleep(1100 * time.Millisecond)

	renewed := func(r *http.Request) []string {
		r.AddCookie(cookie)
		w := httptest.NewRecorder()
		s.ServeHTTP(w, r)
		return w.Header().Values("Set-Cookie")
	}

	if got := renewed(browserRequest(http.MethodPost, "/api/models/unload", "same-origin", "cors", "empty")); len(got) != 1 {
		t.Errorf("POST /api/models/unload: Set-Cookie = %v, want the session renewed", got)
	}
	if got := renewed(browserRequest(http.MethodGet, "/api/version", "same-origin", "cors", "empty")); len(got) != 0 {
		t.Errorf("GET /api/version renewed the session: %v", got)
	}

	ctx, cancel := context.WithCancel(context.Background())
	r := browserRequest(http.MethodGet, "/api/events", "same-origin", "cors", "empty").WithContext(ctx)
	r.AddCookie(cookie)
	w := httptest.NewRecorder()
	done := make(chan struct{})
	go func() {
		s.ServeHTTP(w, r)
		close(done)
	}()
	time.Sleep(100 * time.Millisecond)
	cancel()
	<-done
	if got := w.Header().Values("Set-Cookie"); len(got) != 0 {
		t.Errorf("GET /api/events renewed the session: %v", got)
	}
}

// TestServer_StripsSessionCookieInBasicMode pins that a form login cookie a
// browser still holds after switching to basic never reaches an upstream: it
// is a credential, and upstreams and peers never need it.
func TestServer_StripsSessionCookieInBasicMode(t *testing.T) {
	cookie := loginCookie(t, newTestServerWithConfig(formLoginConfig("secret"), newStubRouter(nil, ""), newStubRouter(nil, "")), "secret")

	var forwarded string
	final := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		forwarded = r.Header.Get("Cookie")
	})
	r := httptest.NewRequest(http.MethodGet, "/upstream/m1/", nil)
	r.Header.Set("Authorization", "Bearer secret")
	r.AddCookie(&http.Cookie{Name: "comfy", Value: "1"})
	r.AddCookie(cookie)
	w := httptest.NewRecorder()
	CreateAuthMiddleware(config.Config{RequiredAPIKeys: []string{"secret"}})(final).ServeHTTP(w, r)
	if w.Code != http.StatusOK || forwarded != "comfy=1" {
		t.Errorf("status = %d, forwarded Cookie = %q; want 200 with only comfy=1", w.Code, forwarded)
	}
}

// TestServer_DeferredRealtimeWithSession pins that a websocket that names its
// model only after connecting works with a form login too. The first auth
// pass strips the session cookie, and the request is authenticated again once
// the model is known.
func TestServer_DeferredRealtimeWithSession(t *testing.T) {
	update := `{"type":"session.update","session":{"type":"transcription","audio":{"input":{"transcription":{"model":"rt-model"}}}}}`
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, brw, err := http.NewResponseController(w).Hijack()
		if err != nil {
			return
		}
		defer conn.Close()
		_, _ = io.WriteString(brw, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n")
		_, _ = brw.Write(textFrame(false, `{"type":"hello-from-upstream"}`))
		_ = brw.Flush()
		_, _ = io.Copy(io.Discard, brw)
	}))
	defer upstream.Close()
	target, _ := url.Parse(upstream.URL)

	local := newStubRouter([]string{"rt-model"}, "")
	local.serveHTTP = httputil.NewSingleHostReverseProxy(target).ServeHTTP
	s := newTestServerWithConfig(formLoginConfig("k"), local, newStubRouter(nil, ""))
	cookie := loginCookie(t, s, "k")

	front := httptest.NewServer(s)
	defer front.Close()
	conn, br := dialRealtime(t, front, "/v1/realtime?intent=transcription", "Origin: http://test\r\nCookie: "+cookie.Name+"="+cookie.Value+"\r\n")
	defer conn.Close()
	_, _ = conn.Write(textFrame(true, update))
	if _, payload := readServerFrame(t, br); !strings.Contains(string(payload), "hello-from-upstream") {
		t.Errorf("first frame = %s, want the upstream's", payload)
	}
}

// TestServer_FormSessionDecides pins that under form a valid session decides
// its request and a key beside it is not judged: right and wrong keys alike
// are let in as the session, unlogged and uncounted, and pass through to the
// upstream, for a web UI there that sends its own server's key. The
// throttle agrees and does not hold them. Where the session does not count,
// with no cookie, from another site or on /unload, the key is judged alone.
func TestServer_FormSessionDecides(t *testing.T) {
	cfg, err := config.LoadConfigFromReader(strings.NewReader(`
models:
  m1: {cmd: "echo ${PORT}"}
  m2: {cmd: "echo ${PORT}"}
auth:
  use: [form]
  settings:
    form:
      keys: {admin: admin-key, alice: alice-key}
  access:
    alice: {models: [m1]}
  throttle:
    failures: 3
`))
	if err != nil {
		t.Fatalf("LoadConfigFromReader: %v", err)
	}
	local := newStubRouter([]string{"m1", "m2"}, "ok")
	upstreamSaw := ""
	local.serveHTTP = func(w http.ResponseWriter, r *http.Request) {
		upstreamSaw = r.Header.Get("Authorization")
		w.Write([]byte("ok"))
	}
	s := newTestServerWithConfig(cfg, local, newStubRouter(nil, ""))
	alice := loginCookie(t, s, "alice-key")
	admin := loginCookie(t, s, "admin-key")
	call := func(method, target string, session *http.Cookie, key string) (int, string, time.Duration) {
		r := browserRequest(method, target, "same-origin", "cors", "empty")
		if session != nil {
			r.AddCookie(session)
		}
		if key != "" {
			r.Header.Set("Authorization", "Bearer "+key)
		}
		w := httptest.NewRecorder()
		start := time.Now()
		s.ServeHTTP(w, r)
		return w.Code, w.Body.String(), time.Since(start)
	}

	_, alone, _ := call(http.MethodGet, "/v1/models", alice, "")
	for _, key := range []string{"wrong", "admin-key"} {
		code, body, _ := call(http.MethodGet, "/v1/models", alice, key)
		if code != http.StatusOK || body != alone {
			t.Errorf("alice's session with key %q: status = %d, body = %q; want what her session alone gets, %q", key, code, body, alone)
		}
	}
	if code, _, _ := call(http.MethodPost, "/upstream/m1/v1/chat/completions", admin, "upstream-key"); code != http.StatusOK || upstreamSaw != "Bearer upstream-key" {
		t.Errorf("a key beside a session under /upstream/: status = %d, upstream saw %q; want it passed through", code, upstreamSaw)
	}
	if n := strings.Count(proxyLog(s), "auth: rejected key"); n != 0 {
		t.Errorf("keys beside a session were logged as rejected:\n%s", proxyLog(s))
	}

	// Where the session does not count, the key is judged alone.
	cross := browserRequest(http.MethodGet, "/v1/models", "cross-site", "cors", "empty")
	cross.AddCookie(alice)
	cross.Header.Set("Authorization", "Bearer wrong")
	w := httptest.NewRecorder()
	s.ServeHTTP(w, cross)
	if w.Code != http.StatusUnauthorized {
		t.Errorf("a wrong key beside a session, from another site: status = %d, want 401", w.Code)
	}
	if code, _, _ := call(http.MethodGet, "/unload", admin, "wrong"); code != http.StatusUnauthorized {
		t.Errorf("/unload with a session and a wrong key: status = %d, want 401", code)
	}
	if code, _, _ := call(http.MethodGet, "/unload", admin, "admin-key"); code != http.StatusOK {
		t.Errorf("/unload with a session and the right key: status = %d, want 200", code)
	}
	if code, _, _ := call(http.MethodGet, "/v1/models", nil, "wrong"); code != http.StatusUnauthorized {
		t.Errorf("a wrong key with no session: status = %d, want 401", code)
	}
	log := proxyLog(s)
	if n := strings.Count(log, "auth: rejected key"); n != 3 || !strings.Contains(log, "auth: throttled address") {
		t.Errorf("want the 3 keys judged alone rejected, throttling the address:\n%s", log)
	}

	// The throttled address's session requests are not held: no key of
	// theirs is checked.
	if code, _, took := call(http.MethodGet, "/v1/models", alice, "wrong"); code != http.StatusOK || took > 500*time.Millisecond {
		t.Errorf("a session request with a key from a throttled address: status = %d after %v, want 200 at once", code, took)
	}
}

// TestServer_LoginRenewRoute pins that form mode serves POST /ui/renew,
// which the UI sends on a click or key press, to a browser logged in from
// this instance's own pages, and sends one without a session to log in.
func TestServer_LoginRenewRoute(t *testing.T) {
	s := newTestServerWithConfig(formLoginConfig("secret"), newStubRouter(nil, ""), newStubRouter(nil, ""))
	cookie := loginCookie(t, s, "secret")
	renew := func(cookie *http.Cookie) *httptest.ResponseRecorder {
		r := browserRequest(http.MethodPost, "/ui/renew", "same-origin", "cors", "empty")
		if cookie != nil {
			r.AddCookie(cookie)
		}
		w := httptest.NewRecorder()
		s.ServeHTTP(w, r)
		return w
	}
	if w := renew(cookie); w.Code != http.StatusNoContent {
		t.Errorf("renewal with a session: status = %d, want 204", w.Code)
	}
	if w := renew(nil); w.Code != http.StatusUnauthorized || w.Header().Get(swaputil.LoginRequiredHeader) != "required" {
		t.Errorf("renewal without a session: status = %d, want 401 with the login marker", w.Code)
	}
}
