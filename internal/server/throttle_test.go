package server

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/mostlygeek/llama-swap/internal/config"
)

// TestServer_AuthThrottle pins auth.throttle at the API: after too many wrong
// keys an address's key-carrying requests get a 429 with Retry-After, a right
// key included, while other addresses and requests without a key are left
// alone, and the moment it starts is logged once.
func TestServer_AuthThrottle(t *testing.T) {
	cfg := config.Config{RequiredAPIKeys: []string{"secret"}, Auth: config.AuthConfig{
		Throttle: config.ThrottleConfig{Failures: 3, Window: 60},
	}}
	s := newTestServerWithConfig(cfg, newStubRouter(nil, ""), newStubRouter(nil, ""))
	call := func(addr, key string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodGet, "/v1/models", nil)
		r.RemoteAddr = addr + ":1234"
		if key != "" {
			r.Header.Set("Authorization", "Bearer "+key)
		}
		w := httptest.NewRecorder()
		s.ServeHTTP(w, r)
		return w
	}

	for i := 0; i < 3; i++ {
		if w := call("192.0.2.1", "wrong"); w.Code != http.StatusUnauthorized {
			t.Fatalf("wrong key %d: status = %d, want 401", i+1, w.Code)
		}
	}
	w := call("192.0.2.1", "secret")
	if w.Code != http.StatusTooManyRequests {
		t.Fatalf("right key from a throttled address: status = %d, want 429", w.Code)
	}
	if after, _ := strconv.Atoi(w.Header().Get("Retry-After")); after < 1 || after > 60 {
		t.Errorf("Retry-After = %q, want 1..60 seconds", w.Header().Get("Retry-After"))
	}
	if w := call("198.51.100.2", "secret"); w.Code != http.StatusOK {
		t.Errorf("another address: status = %d, want 200", w.Code)
	}
	if w := call("192.0.2.1", ""); w.Code != http.StatusUnauthorized {
		t.Errorf("no key from the throttled address: status = %d, want the usual 401", w.Code)
	}
	if n := strings.Count(proxyLog(s), "auth: throttled address addr=192.0.2.1"); n != 1 {
		t.Errorf("throttled line logged %d times, want 1:\n%s", n, proxyLog(s))
	}
}

// TestServer_AuthThrottleLogins pins that failed logins count too, and that a
// browser already logged in from the same address keeps working.
func TestServer_AuthThrottleLogins(t *testing.T) {
	cfg := formLoginConfig("secret")
	cfg.Auth.Throttle = config.ThrottleConfig{Failures: 2}
	s := newTestServerWithConfig(cfg, newStubRouter(nil, ""), newStubRouter(nil, ""))
	cookie := loginCookie(t, s, "secret")
	sameOrigin := map[string]string{"Sec-Fetch-Site": "same-origin"}

	postLogin(s, url.Values{"password": {"wrong"}}, sameOrigin)
	postLogin(s, url.Values{"password": {"wrong"}}, sameOrigin)
	if w := postLogin(s, url.Values{"password": {"secret"}}, sameOrigin); w.Code != http.StatusTooManyRequests {
		t.Errorf("login after two failures: status = %d, want 429", w.Code)
	}

	r := browserRequest(http.MethodGet, "/api/version", "same-origin", "cors", "empty")
	r.AddCookie(cookie)
	w := httptest.NewRecorder()
	s.ServeHTTP(w, r)
	if w.Code != http.StatusOK {
		t.Errorf("logged-in browser on the throttled address: status = %d, want 200", w.Code)
	}
}

// TestAuthThrottle_WindowAndBound pins that a throttled address clears when
// its window ends, and that the table never grows past its bound.
func TestAuthThrottle_WindowAndBound(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	th := newAuthThrottle(config.ThrottleConfig{Failures: 2, Window: 60})
	th.now = func() time.Time { return now }

	th.fail("a")
	if !th.fail("a") {
		t.Error("the second failure did not report the address throttled")
	}
	if _, ok := th.throttled("a"); !ok {
		t.Fatal("a is not throttled")
	}
	now = now.Add(61 * time.Second)
	if _, ok := th.throttled("a"); ok {
		t.Error("a is still throttled after its window ended")
	}

	for i := 0; i < maxThrottleEntries+100; i++ {
		th.fail(strconv.Itoa(i))
	}
	if n := len(th.seen); n > maxThrottleEntries {
		t.Errorf("table holds %d addresses, bound is %d", n, maxThrottleEntries)
	}
}
