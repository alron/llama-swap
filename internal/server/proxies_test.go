package server

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/mostlygeek/llama-swap/internal/config"
)

// TestProxyTrust_Resolve pins how the client is found, and what is left of
// the forwarded headers: read only from the header named, X-Forwarded-For
// walked from the right past every trusted hop with the rest dropped, any
// other header taken as one address; and from a connection that is not
// trusted, nothing kept.
func TestProxyTrust_Resolve(t *testing.T) {
	trusted := []string{"127.0.0.1", "10.0.0.0/24"}
	for _, c := range []struct {
		name      string
		trusted   []string
		header    string // security.clientIPHeader
		remote    string
		xff       []string
		realIP    []string
		cfIP      string // CF-Connecting-IP
		addr      string
		proxy     string
		claim     string
		xffAfter  string
		realAfter string
	}{
		{name: "one proxy", remote: "127.0.0.1:1", xff: []string{"203.0.113.5"}, addr: "203.0.113.5", proxy: "127.0.0.1", xffAfter: "203.0.113.5"},
		{name: "a client's own claim on the left", remote: "127.0.0.1:1", xff: []string{"1.1.1.1, 203.0.113.5"}, addr: "203.0.113.5", proxy: "127.0.0.1", xffAfter: "203.0.113.5"},
		{name: "a chain of proxies", remote: "127.0.0.1:1", xff: []string{"1.1.1.1, 203.0.113.5, 10.0.0.7"}, addr: "203.0.113.5", proxy: "127.0.0.1", xffAfter: "203.0.113.5, 10.0.0.7"},
		{name: "a chain over two header lines", remote: "127.0.0.1:1", xff: []string{"1.1.1.1, 203.0.113.5", "10.0.0.7"}, addr: "203.0.113.5", proxy: "127.0.0.1", xffAfter: "203.0.113.5, 10.0.0.7"},
		{name: "every hop trusted", remote: "127.0.0.1:1", xff: []string{"10.0.0.8, 10.0.0.7"}, addr: "10.0.0.8", proxy: "127.0.0.1", xffAfter: "10.0.0.8, 10.0.0.7"},
		{name: "an entry that is not an address", remote: "127.0.0.1:1", xff: []string{"203.0.113.5, unknown, 10.0.0.7"}, addr: "10.0.0.7", proxy: "127.0.0.1", xffAfter: "10.0.0.7"},
		{name: "ports and IPv6", remote: "127.0.0.1:1", xff: []string{"[2001:db8::5]:443, 10.0.0.7:8080"}, addr: "2001:db8::5", proxy: "127.0.0.1", xffAfter: "2001:db8::5, 10.0.0.7"},
		{name: "nested brackets", remote: "127.0.0.1:1", xff: []string{strings.Repeat("[", 1000) + "203.0.113.5" + strings.Repeat("]", 1000)}, addr: "127.0.0.1"},
		{name: "X-Real-IP is not read by default", remote: "127.0.0.1:1", realIP: []string{"203.0.113.9"}, addr: "127.0.0.1", realAfter: "127.0.0.1"},
		{name: "X-Real-IP beside X-Forwarded-For", remote: "127.0.0.1:1", xff: []string{"203.0.113.5"}, realIP: []string{"1.1.1.1"}, addr: "203.0.113.5", proxy: "127.0.0.1", xffAfter: "203.0.113.5", realAfter: "203.0.113.5"},
		{name: "X-Real-IP named", header: "x-real-ip", remote: "127.0.0.1:1", realIP: []string{"203.0.113.9"}, addr: "203.0.113.9", proxy: "127.0.0.1", realAfter: "203.0.113.9"},
		{name: "X-Real-IP named, the client sends X-Forwarded-For", header: "X-Real-IP", remote: "127.0.0.1:1", xff: []string{"1.2.3.4"}, realIP: []string{"203.0.113.9"}, addr: "203.0.113.9", proxy: "127.0.0.1", realAfter: "203.0.113.9"},
		{name: "X-Real-IP named, the client sends its own first", header: "X-Real-IP", remote: "127.0.0.1:1", realIP: []string{"1.2.3.4", "203.0.113.9"}, addr: "203.0.113.9", proxy: "127.0.0.1", realAfter: "203.0.113.9"},
		{name: "X-Real-IP named, not an address", header: "X-Real-IP", remote: "127.0.0.1:1", realIP: []string{"nonsense"}, addr: "127.0.0.1", realAfter: "127.0.0.1"},
		{name: "a header of the proxy's own", header: "CF-Connecting-IP", remote: "127.0.0.1:1", xff: []string{"1.2.3.4"}, cfIP: "203.0.113.9", addr: "203.0.113.9", proxy: "127.0.0.1"},
		{name: "a trusted proxy that forwards nothing", remote: "127.0.0.1:1", addr: "127.0.0.1"},
		{name: "a mapped IPv4 connection", remote: "[::ffff:127.0.0.1]:1", xff: []string{"203.0.113.5"}, addr: "203.0.113.5", proxy: "127.0.0.1", xffAfter: "203.0.113.5"},
		{name: "a connection that is not trusted", remote: "198.51.100.4:1", xff: []string{"203.0.113.5"}, realIP: []string{"203.0.113.6"}, addr: "198.51.100.4", claim: "203.0.113.5"},
		{name: "a connection that is not trusted, named header", header: "CF-Connecting-IP", remote: "198.51.100.4:1", cfIP: "203.0.113.9", addr: "198.51.100.4", claim: "203.0.113.9"},
		{name: "trusting no proxy", trusted: []string{}, remote: "127.0.0.1:1", xff: []string{"203.0.113.5"}, addr: "127.0.0.1", claim: "203.0.113.5"},
	} {
		t.Run(c.name, func(t *testing.T) {
			list := trusted
			if c.trusted != nil {
				list = c.trusted
			}
			p := newProxyTrust(config.SecurityConfig{TrustedProxies: list, ClientIPHeader: c.header})
			r := httptest.NewRequest(http.MethodGet, "/", nil)
			r.RemoteAddr = c.remote
			for _, line := range c.xff {
				r.Header.Add("X-Forwarded-For", line)
			}
			for _, line := range c.realIP {
				r.Header.Add("X-Real-IP", line)
			}
			if c.cfIP != "" {
				r.Header.Set("CF-Connecting-IP", c.cfIP)
			}
			r.Header.Set("X-Forwarded-Host", "llama.example")
			r.Header.Set("X-Forwarded-Proto", "https")
			r.Header.Set("Forwarded", "for=1.2.3.4")
			var got requestClient
			var seen http.Header
			p.middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				got = r.Context().Value(requestClientKey{}).(requestClient)
				seen = r.Header
			})).ServeHTTP(httptest.NewRecorder(), r)

			if got.addr != c.addr || got.proxy != c.proxy || got.claim != c.claim {
				t.Errorf("client = %+v, want addr %q proxy %q claim %q", got, c.addr, c.proxy, c.claim)
			}
			if xff := strings.Join(seen.Values("X-Forwarded-For"), ", "); xff != c.xffAfter {
				t.Errorf("X-Forwarded-For passed on = %q, want %q", xff, c.xffAfter)
			}
			if real := strings.Join(seen.Values("X-Real-IP"), ", "); real != c.realAfter {
				t.Errorf("X-Real-IP passed on = %q, want %q", real, c.realAfter)
			}
			if cf := seen.Get("CF-Connecting-IP"); c.cfIP != "" && cf != "" && cf != c.addr {
				t.Errorf("CF-Connecting-IP passed on = %q, want the client decided or none", cf)
			}
			if f := seen.Get("Forwarded"); f != "" {
				t.Errorf("Forwarded passed on = %q; it is never parsed, so never believed", f)
			}
			fromProxy := c.claim == "" && c.trusted == nil
			if host := seen.Get("X-Forwarded-Host"); (host != "") != fromProxy {
				t.Errorf("X-Forwarded-Host passed on = %q; want it kept only from a trusted proxy", host)
			}
		})
	}
}

// TestProxyTrust_LongEntries pins that an entry longer than any address is
// refused without parsing, however it nests brackets.
func TestProxyTrust_LongEntries(t *testing.T) {
	entry := strings.Repeat("[", 100_000) + "203.0.113.5" + strings.Repeat("]", 100_000)
	start := time.Now()
	if _, ok := parseForwardedAddr(entry); ok {
		t.Error("an entry of 100,000 nested brackets parsed as an address")
	}
	if took := time.Since(start); took > 50*time.Millisecond {
		t.Errorf("refusing it took %v", took)
	}
	if _, ok := parseForwardedAddr("fe80::1%" + strings.Repeat("x", 200)); ok {
		t.Error("an address with a 200-byte zone parsed; no address needs that much")
	}
	if a, ok := parseForwardedAddr("[2001:db8::5]"); !ok || a.String() != "2001:db8::5" {
		t.Errorf("a bracketed address = %v, %v", a, ok)
	}
}

// proxiedServer is a server behind a proxy at 192.0.2.1, the address
// httptest gives requests, with one key and the throttle on. It records the
// X-Forwarded-For its upstream receives.
func proxiedServer(t *testing.T, trusted string) (*Server, *string) {
	t.Helper()
	cfg, err := config.LoadConfigFromReader(strings.NewReader(`
models:
  m1: {cmd: "echo ${PORT}"}
auth:
  use: [basic]
  settings:
    basic: {admin: admin-key}
  throttle:
    failures: 3
security:
  trustedProxies: ` + trusted + "\n"))
	if err != nil {
		t.Fatalf("LoadConfigFromReader: %v", err)
	}
	local := newStubRouter([]string{"m1"}, "ok")
	upstreamSaw := new(string)
	local.serveHTTP = func(w http.ResponseWriter, r *http.Request) {
		*upstreamSaw = strings.Join(r.Header.Values("X-Forwarded-For"), ", ")
		w.Write([]byte("ok"))
	}
	return newTestServerWithConfig(cfg, local, newStubRouter(nil, "")), upstreamSaw
}

// fromProxy is a request with key relayed by the proxy for the clients in
// xff, as a proxy appending to X-Forwarded-For sends it.
func fromProxy(r *http.Request, xff, key string) *http.Request {
	if xff != "" {
		r.Header.Set("X-Forwarded-For", xff)
	}
	if key != "" {
		r.Header.Set("Authorization", "Bearer "+key)
	}
	return r
}

// TestServer_TrustedProxiesLogs pins that the request log, the auth log,
// activity and the upstream see the client a trusted proxy relayed for, and
// that a connection that is not trusted is logged as itself, with what its
// headers claimed marked apart.
func TestServer_TrustedProxiesLogs(t *testing.T) {
	s, upstreamSaw := proxiedServer(t, "[192.0.2.1]")
	if w := httptest.NewRecorder(); true {
		s.ServeHTTP(w, fromProxy(chat("m1"), "1.1.1.1, 203.0.113.5", "admin-key"))
		if w.Code != http.StatusOK {
			t.Fatalf("status = %d", w.Code)
		}
	}
	if *upstreamSaw != "203.0.113.5" {
		t.Errorf("the upstream saw X-Forwarded-For %q, want only what was believed", *upstreamSaw)
	}
	s.ServeHTTP(httptest.NewRecorder(), fromProxy(chat("m1"), "1.1.1.1, 203.0.113.5", "wrong"))

	untrusted := fromProxy(chat("m1"), "203.0.113.9", "wrong")
	untrusted.RemoteAddr = "198.51.100.4:1"
	s.ServeHTTP(httptest.NewRecorder(), untrusted)

	requests := string(s.logs.HttpLogs.GetHistory())
	if !strings.Contains(requests, "203.0.113.5") || strings.Contains(requests, "1.1.1.1") {
		t.Errorf("request log does not name the relayed client alone:\n%s", requests)
	}
	log := proxyLog(s)
	for _, want := range []string{
		`auth: rejected key addr=203.0.113.5 proxy=192.0.2.1 method="POST"`,
		`auth: rejected key addr=198.51.100.4 forwarded="203.0.113.9" method="POST"`,
	} {
		if !strings.Contains(log, want) {
			t.Errorf("proxy log is missing %q:\n%s", want, log)
		}
	}

	var source string
	for deadline := time.Now().Add(2 * time.Second); time.Now().Before(deadline); time.Sleep(10 * time.Millisecond) {
		if entries := metricsEntries(t, s.metrics); len(entries) > 0 {
			source = entries[0].Src
			break
		}
	}
	if source != "ip:203.0.113.5" {
		t.Errorf("activity source = %q, want ip:203.0.113.5", source)
	}
}

// TestServer_TrustedProxiesThrottle pins that behind a trusted proxy each
// client is throttled on its own, that a client cannot dodge it by claiming
// other addresses, and that a connection that is not trusted cannot either.
func TestServer_TrustedProxiesThrottle(t *testing.T) {
	s, _ := proxiedServer(t, "[192.0.2.1]")
	call := func(remote, xff, key string) (int, time.Duration) {
		r := fromProxy(httptest.NewRequest(http.MethodGet, "/v1/models", nil), xff, key)
		if remote != "" {
			r.RemoteAddr = remote
		}
		w := httptest.NewRecorder()
		start := time.Now()
		s.ServeHTTP(w, r)
		return w.Code, time.Since(start)
	}

	// Client A guesses, claiming a new address each time; the proxy
	// appends A's own.
	for _, claim := range []string{"1.1.1.1", "2.2.2.2", "3.3.3.3"} {
		call("", claim+", 203.0.113.5", "wrong")
	}
	if !strings.Contains(proxyLog(s), "auth: throttled address addr=203.0.113.5 proxy=192.0.2.1") {
		t.Errorf("client A was not throttled under its own address:\n%s", proxyLog(s))
	}
	if code, took := call("", "203.0.113.6", "admin-key"); code != http.StatusOK || took > 500*time.Millisecond {
		t.Errorf("client B behind the same proxy: status = %d after %v, want 200 at once", code, took)
	}
	if code, took := call("", "203.0.113.5", "admin-key"); code != http.StatusOK || took < 900*time.Millisecond {
		t.Errorf("client A's right key: status = %d after %v, want 200 after its turn", code, took)
	}

	// A connection that is not trusted is counted as itself, whatever it
	// claims.
	for _, claim := range []string{"4.4.4.4", "5.5.5.5", "6.6.6.6"} {
		call("198.51.100.4:1", claim, "wrong")
	}
	if !strings.Contains(proxyLog(s), "auth: throttled address addr=198.51.100.4") {
		t.Errorf("a connection claiming new addresses was not throttled as itself:\n%s", proxyLog(s))
	}
}

// TestServer_TrustedProxiesFormHeaders pins that under form only a trusted
// proxy's X-Forwarded-Proto marks the session cookie Secure.
func TestServer_TrustedProxiesFormHeaders(t *testing.T) {
	cfg := formLoginConfig("secret")
	cfg.Security.TrustedProxies = []string{"192.0.2.1"}
	s := newTestServerWithConfig(cfg, newStubRouter(nil, ""), newStubRouter(nil, ""))
	login := func(remote string) *http.Cookie {
		r := httptest.NewRequest(http.MethodPost, "/ui/login", strings.NewReader(url.Values{"password": {"secret"}}.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r.Header.Set("Sec-Fetch-Site", "same-origin")
		r.Header.Set("X-Forwarded-Proto", "https")
		r.RemoteAddr = remote
		w := httptest.NewRecorder()
		s.ServeHTTP(w, r)
		if cookies := w.Result().Cookies(); len(cookies) == 1 {
			return cookies[0]
		}
		t.Fatalf("login from %s: status = %d, no cookie", remote, w.Code)
		return nil
	}
	if c := login("192.0.2.1:1"); !c.Secure {
		t.Error("X-Forwarded-Proto: https from the trusted proxy did not mark the cookie Secure")
	}
	if c := login("198.51.100.4:1"); c.Secure {
		t.Error("X-Forwarded-Proto: https from a connection that is not trusted marked the cookie Secure")
	}
}

// TestServer_TrustedProxiesUnset pins that without the setting, forwarded
// headers are read as before it existed.
func TestServer_TrustedProxiesUnset(t *testing.T) {
	cfg := config.Config{RequiredAPIKeys: []string{"secret"}}
	s := newTestServerWithConfig(cfg, newStubRouter(nil, ""), newStubRouter(nil, ""))
	s.ServeHTTP(httptest.NewRecorder(), fromProxy(httptest.NewRequest(http.MethodGet, "/v1/models", nil), "1.1.1.1, 203.0.113.5", "wrong"))
	if requests := string(s.logs.HttpLogs.GetHistory()); !strings.Contains(requests, "1.1.1.1") {
		t.Errorf("request log no longer names the first X-Forwarded-For entry:\n%s", requests)
	}
	if log := proxyLog(s); !strings.Contains(log, `addr=192.0.2.1 forwarded="1.1.1.1"`) {
		t.Errorf("auth log no longer names the connection with the claim apart:\n%s", log)
	}
}

// TestServer_TrustedProxiesNamedHeader pins that with the client's address
// read from X-Real-IP, a client cannot dodge the throttle by sending
// X-Forwarded-For or an X-Real-IP of its own ahead of the proxy's.
func TestServer_TrustedProxiesNamedHeader(t *testing.T) {
	s, _ := proxiedServer(t, "[192.0.2.1]\n  clientIPHeader: X-Real-IP")
	for i, claim := range []string{"1.1.1.1", "2.2.2.2", "3.3.3.3"} {
		r := fromProxy(httptest.NewRequest(http.MethodGet, "/v1/models", nil), claim, "wrong")
		if i == 2 {
			r.Header.Add("X-Real-IP", claim)
		}
		r.Header.Add("X-Real-IP", "203.0.113.5")
		s.ServeHTTP(httptest.NewRecorder(), r)
	}
	if !strings.Contains(proxyLog(s), "auth: throttled address addr=203.0.113.5 proxy=192.0.2.1") {
		t.Errorf("the client the proxy named was not throttled under its address:\n%s", proxyLog(s))
	}
}
