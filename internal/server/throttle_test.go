package server

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/mostlygeek/llama-swap/internal/auth"
	"github.com/mostlygeek/llama-swap/internal/config"
)

// TestServer_AuthThrottle pins auth.throttle at the API: after too many wrong
// keys, a right key from the address still gets through, once its turn
// comes, while other addresses and requests without a key are not held, and
// the moment it starts is logged once.
func TestServer_AuthThrottle(t *testing.T) {
	cfg := config.Config{RequiredAPIKeys: []string{"secret"}, Auth: config.AuthConfig{
		Throttle: config.ThrottleConfig{Failures: 3, Window: 60},
	}}
	s := newTestServerWithConfig(cfg, newStubRouter(nil, ""), newStubRouter(nil, ""))
	call := func(addr, key string) (*httptest.ResponseRecorder, time.Duration) {
		r := httptest.NewRequest(http.MethodGet, "/v1/models", nil)
		r.RemoteAddr = addr + ":1234"
		if key != "" {
			r.Header.Set("Authorization", "Bearer "+key)
		}
		w := httptest.NewRecorder()
		start := time.Now()
		s.ServeHTTP(w, r)
		return w, time.Since(start)
	}

	for i := 0; i < 3; i++ {
		if w, _ := call("192.0.2.1", "wrong"); w.Code != http.StatusUnauthorized {
			t.Fatalf("wrong key %d: status = %d, want 401", i+1, w.Code)
		}
	}
	w, took := call("192.0.2.1", "secret")
	if w.Code != http.StatusOK {
		t.Fatalf("right key from a throttled address: status = %d, want 200 once its turn came", w.Code)
	}
	if took < 900*time.Millisecond {
		t.Errorf("right key from a throttled address took %v, want about the 1s delay", took)
	}
	if w, took := call("198.51.100.2", "secret"); w.Code != http.StatusOK || took > 500*time.Millisecond {
		t.Errorf("another address: status = %d after %v, want 200 at once", w.Code, took)
	}
	if w, took := call("192.0.2.1", ""); w.Code != http.StatusUnauthorized || took > 500*time.Millisecond {
		t.Errorf("no key from the throttled address: status = %d after %v, want the usual 401 at once", w.Code, took)
	}
	if n := strings.Count(proxyLog(s), "auth: throttled address addr=192.0.2.1"); n != 1 {
		t.Errorf("throttled line logged %d times, want 1:\n%s", n, proxyLog(s))
	}
}

// TestServer_AuthThrottleLogins pins that failed logins count too, that a
// right login from the address still works once its turn comes, and that a
// browser logged in there is not held, even with a stale Basic login that
// form ignores.
func TestServer_AuthThrottleLogins(t *testing.T) {
	cfg := formLoginConfig("secret")
	cfg.Auth.Throttle = config.ThrottleConfig{Failures: 2}
	s := newTestServerWithConfig(cfg, newStubRouter(nil, ""), newStubRouter(nil, ""))
	cookie := loginCookie(t, s, "secret")
	sameOrigin := map[string]string{"Sec-Fetch-Site": "same-origin"}

	postLogin(s, url.Values{"password": {"wrong"}}, sameOrigin)
	postLogin(s, url.Values{"password": {"wrong"}}, sameOrigin)
	start := time.Now()
	if w := postLogin(s, url.Values{"password": {"secret"}}, sameOrigin); w.Code != http.StatusSeeOther {
		t.Errorf("login after two failures: status = %d, want 303 once its turn came", w.Code)
	}
	if took := time.Since(start); took < 900*time.Millisecond {
		t.Errorf("login after two failures took %v, want about the 1s delay", took)
	}

	r := browserRequest(http.MethodGet, "/api/version", "same-origin", "cors", "empty")
	r.AddCookie(cookie)
	r.SetBasicAuth("x", "stale-key")
	w := httptest.NewRecorder()
	start = time.Now()
	s.ServeHTTP(w, r)
	if took := time.Since(start); w.Code != http.StatusOK || took > 500*time.Millisecond {
		t.Errorf("logged-in browser on the throttled address: status = %d after %v, want 200 at once", w.Code, took)
	}
}

// testThrottle returns a throttle allowing limit free tries with delay
// between the checks of a throttled address.
func testThrottle(limit int, delay time.Duration) *authThrottle {
	th := newAuthThrottle(config.AuthConfig{Throttle: config.ThrottleConfig{Failures: limit, Window: 60}})
	th.delay = delay
	return th
}

// guess has th check one wrong key from addr, returning when the check
// started, or false if it was refused.
func guess(th *authThrottle, addr string) (time.Time, bool) {
	done, _, ok := th.admit(context.Background(), addr)
	if !ok {
		return time.Time{}, false
	}
	at := time.Now()
	th.fail(addr)
	done()
	return at, true
}

// TestAuthThrottle_ConcurrentGuesses pins that guesses sent at once get no
// more checks than the free tries, then one per delay, and that past the
// queue's bound they are refused rather than held.
func TestAuthThrottle_ConcurrentGuesses(t *testing.T) {
	const delay = 20 * time.Millisecond
	th := testThrottle(3, delay)
	const n = 50
	var mu sync.Mutex
	var checked []time.Time
	refused := 0
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			at, ok := guess(th, "192.0.2.1")
			mu.Lock()
			defer mu.Unlock()
			if !ok {
				refused++
				return
			}
			checked = append(checked, at)
		}()
	}
	close(start)
	wg.Wait()

	if want := n - 3 - maxQueuedChecks; refused < want {
		t.Errorf("%d of %d guesses refused, want at least the %d past the queue", refused, n, want)
	}
	slices.SortFunc(checked, func(a, b time.Time) int { return a.Compare(b) })
	if gap := checked[3].Sub(checked[2]); gap < delay-2*time.Millisecond {
		t.Errorf("the check after the 3 free tries came %v after them, want at least the %v delay", gap, delay)
	}
	// Turns are a delay apart; a timer firing late only shortens the span.
	turns := len(checked) - 4
	if span := checked[len(checked)-1].Sub(checked[3]); span < time.Duration(turns)*delay-delay/2 {
		t.Errorf("%d held checks took %v, want about %v, one per delay", turns+1, span, time.Duration(turns)*delay)
	}
}

// TestAuthThrottle_LoginBodyFirst pins that a login is held only once its
// form has arrived, so attempts sent ahead with their bodies held back
// cannot all be checked at once when the bodies come.
func TestAuthThrottle_LoginBodyFirst(t *testing.T) {
	const delay = 30 * time.Millisecond
	th := testThrottle(1, delay)
	th.fail("192.0.2.1")
	var mu sync.Mutex
	var checked []time.Time
	h := th.login(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.ReadAll(r.Body)
		mu.Lock()
		checked = append(checked, time.Now())
		mu.Unlock()
		th.fail(throttleAddr(r))
	}))

	const n = 4
	writers := make([]*io.PipeWriter, n)
	var wg sync.WaitGroup
	for i := range writers {
		body, write := io.Pipe()
		writers[i] = write
		r := httptest.NewRequest(http.MethodPost, "/ui/login", body)
		wg.Add(1)
		go func() {
			defer wg.Done()
			h.ServeHTTP(httptest.NewRecorder(), r)
		}()
	}
	// Turns taken while the bodies are held back would come due now.
	time.Sleep(n * delay)
	for _, w := range writers {
		io.WriteString(w, "password=guess")
		w.Close()
	}
	wg.Wait()

	slices.SortFunc(checked, func(a, b time.Time) int { return a.Compare(b) })
	if span := checked[n-1].Sub(checked[0]); span < (n-1)*delay-delay/2 {
		t.Errorf("%d held logins were checked within %v, want about %v, one per delay", n, span, (n-1)*delay)
	}
}

// TestAuthThrottle_WaitsAndEnds pins that a throttled address's request
// waits for its turn rather than being refused, that a request whose client
// leaves stops waiting, that a check done early frees the address's next
// try, and that the window's end clears the address.
func TestAuthThrottle_WaitsAndEnds(t *testing.T) {
	const delay = 50 * time.Millisecond
	th := testThrottle(2, delay)
	guess(th, "a")
	guess(th, "a")

	start := time.Now()
	done, _, ok := th.admit(context.Background(), "a")
	if !ok {
		t.Fatal("a throttled address's request was refused, want it held")
	}
	done()
	if took := time.Since(start); took < delay-2*time.Millisecond {
		t.Errorf("held for %v, want the %v delay", took, delay)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Millisecond)
	defer cancel()
	th.admit(ctx, "a") // takes the next turn
	start = time.Now()
	if _, _, ok := th.admit(ctx, "a"); ok || time.Since(start) > delay {
		t.Errorf("a request whose client left: admitted %v after %v, want refused at once", ok, time.Since(start))
	}

	// A right key's check ends before its request does.
	th = testThrottle(1, delay)
	held, _, _ := th.admit(context.Background(), "b")
	r := httptest.NewRequest(http.MethodGet, "/", nil).WithContext(context.WithValue(context.Background(), checkDoneKey{}, held))
	checkDone(r)
	quick, cancelQuick := context.WithTimeout(context.Background(), delay)
	defer cancelQuick()
	if done, _, ok := th.admit(quick, "b"); !ok {
		t.Error("an address's free try stayed taken after its check was done")
	} else {
		done()
	}

	now := time.Now()
	th = testThrottle(1, delay)
	th.now = func() time.Time { return now }
	guess(th, "c")
	now = now.Add(61 * time.Second)
	if e := th.seen["c"]; e != nil && th.entry("c").failures != 0 {
		t.Error("c still counts its failures after its window ended")
	}
}

// TestAuthThrottle_QueueBound pins the 429 for a request beyond an address's
// queue, with Retry-After.
func TestAuthThrottle_QueueBound(t *testing.T) {
	th := testThrottle(1, time.Second)
	guess(th, "192.0.2.1")
	ctx, cancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	for i := 0; i < maxQueuedChecks; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			th.admit(ctx, "192.0.2.1")
		}()
	}
	defer func() {
		cancel()
		wg.Wait()
	}()
	for deadline := time.Now().Add(2 * time.Second); ; time.Sleep(time.Millisecond) {
		th.mu.Lock()
		queued := th.seen["192.0.2.1"].waiting.Len()
		th.mu.Unlock()
		if queued == maxQueuedChecks {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("%d requests queued, want %d", queued, maxQueuedChecks)
		}
	}

	h := th.gate(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	r := httptest.NewRequest(http.MethodGet, "/v1/models", nil)
	r.Header.Set("Authorization", "Bearer secret")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != http.StatusTooManyRequests {
		t.Fatalf("request beyond the queue: status = %d, want 429", w.Code)
	}
	if after, _ := strconv.Atoi(w.Header().Get("Retry-After")); after < 1 {
		t.Errorf("Retry-After = %q, want at least 1 second", w.Header().Get("Retry-After"))
	}
}

// TestAuthThrottle_Bound pins that the table never grows past its bound, and
// that filling it with addresses that failed once does not push out one that
// is throttled.
func TestAuthThrottle_Bound(t *testing.T) {
	th := testThrottle(2, time.Millisecond)
	th.fail("throttled")
	th.fail("throttled")
	for i := 0; i < maxThrottleEntries+100; i++ {
		th.fail(strconv.Itoa(i))
	}
	if n := len(th.seen); n > maxThrottleEntries {
		t.Errorf("table holds %d addresses, bound is %d", n, maxThrottleEntries)
	}
	if e := th.seen["throttled"]; e == nil || e.failures != 2 {
		t.Error("the throttled address was pushed out by addresses that failed once")
	}

	// Addresses with nothing to remember are not kept.
	th = testThrottle(2, time.Millisecond)
	done, _, _ := th.admit(context.Background(), "right")
	done()
	if _, ok := th.seen["right"]; ok {
		t.Error("an address whose only check passed is still remembered")
	}
}

// TestAuthThrottle_Addresses pins that IPv6 counts by /64 and an IPv4
// address mapped into IPv6 as itself.
func TestAuthThrottle_Addresses(t *testing.T) {
	addr := func(remote string) string {
		r := httptest.NewRequest(http.MethodGet, "/", nil)
		r.RemoteAddr = remote
		return throttleAddr(r)
	}
	if a, b := addr("[2001:db8:1:2::1]:5000"), addr("[2001:db8:1:2:ffff::9]:6000"); a != b || a != "2001:db8:1:2::/64" {
		t.Errorf("one /64 counts as %q and %q, want both 2001:db8:1:2::/64", a, b)
	}
	if a, b := addr("[2001:db8:1:2::1]:5000"), addr("[2001:db8:1:3::1]:5000"); a == b {
		t.Errorf("two /64s both count as %q", a)
	}
	if a := addr("[::ffff:192.0.2.7]:5000"); a != "192.0.2.7" {
		t.Errorf("a mapped IPv4 address counts as %q, want 192.0.2.7", a)
	}
	if a := addr("[fe80::1%en0]:5000"); a != "fe80::/64" {
		t.Errorf("a zoned address counts as %q, want fe80::/64", a)
	}
}

// TestServer_AuthThrottleLongRequests pins that a long request, such as the
// event stream, gives up its address's try once its key is accepted, so the
// address's next request is not held behind it.
func TestServer_AuthThrottleLongRequests(t *testing.T) {
	cfg := config.Config{RequiredAPIKeys: []string{"secret"}, Auth: config.AuthConfig{
		Throttle: config.ThrottleConfig{Failures: 1, Window: 60},
	}}
	s := newTestServerWithConfig(cfg, newStubRouter(nil, ""), newStubRouter(nil, ""))
	ctx, cancel := context.WithCancel(context.Background())
	stream := withKey(httptest.NewRequest(http.MethodGet, "/api/events", nil).WithContext(ctx), "secret")
	done := make(chan struct{})
	go func() {
		s.ServeHTTP(httptest.NewRecorder(), stream)
		close(done)
	}()
	defer func() {
		cancel()
		<-done
	}()
	time.Sleep(50 * time.Millisecond)

	quick, cancelQuick := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancelQuick()
	w := httptest.NewRecorder()
	s.ServeHTTP(w, withKey(httptest.NewRequest(http.MethodGet, "/v1/models", nil).WithContext(quick), "secret"))
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"data"`) {
		t.Errorf("a request beside a running stream: status = %d, body = %q; want the model list without waiting for the stream", w.Code, w.Body.String())
	}
}

// TestAuthThrottle_ChecksInProgress pins that checks still in progress count
// against an address's free tries, so a burst arriving together cannot have
// more keys checked than the tries left before any of them fails.
func TestAuthThrottle_ChecksInProgress(t *testing.T) {
	th := testThrottle(3, 200*time.Millisecond)
	var dones []func()
	for i := 0; i < 3; i++ {
		done, _, ok := th.admit(context.Background(), "192.0.2.1")
		if !ok {
			t.Fatalf("free try %d refused", i+1)
		}
		dones = append(dones, done)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer cancel()
	if _, _, ok := th.admit(ctx, "192.0.2.1"); ok {
		t.Error("a fourth check started while the three free tries were still being checked")
	}
	for _, done := range dones {
		done()
	}
	if done, _, ok := th.admit(context.Background(), "192.0.2.1"); !ok {
		t.Error("no free try once the checks in progress passed")
	} else {
		done()
	}
}

// TestAuthThrottle_ChecksThatTakeTooLong pins that a request waiting for a
// free try while the others are all being checked waits no longer than the
// delay, and then takes a turn.
func TestAuthThrottle_ChecksThatTakeTooLong(t *testing.T) {
	const delay = 30 * time.Millisecond
	th := testThrottle(1, delay)
	stuck, _, _ := th.admit(context.Background(), "192.0.2.1")
	defer stuck()
	ctx, cancel := context.WithTimeout(context.Background(), 10*delay)
	defer cancel()
	start := time.Now()
	done, _, ok := th.admit(ctx, "192.0.2.1")
	if !ok {
		t.Fatal("a request behind a check that never ends was never let through")
	}
	done()
	if took := time.Since(start); took < delay-2*time.Millisecond || took > 5*delay {
		t.Errorf("let through after %v, want about the %v delay", took, delay)
	}
}

// TestAuthThrottle_LeavingKeepsNoTurn pins that requests which wait for a
// turn and then leave keep none, so many of them cannot push the address's
// next turn out of reach of the request that stays.
func TestAuthThrottle_LeavingKeepsNoTurn(t *testing.T) {
	const delay = 20 * time.Millisecond
	th := testThrottle(3, delay)
	for i := 0; i < 3; i++ {
		th.fail("192.0.2.1")
	}
	for round := 0; round < 10; round++ {
		ctx, cancel := context.WithCancel(context.Background())
		var wg sync.WaitGroup
		for i := 0; i < maxQueuedChecks; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				if done, _, ok := th.admit(ctx, "192.0.2.1"); ok {
					done()
				}
			}()
		}
		time.Sleep(5 * time.Millisecond)
		cancel()
		wg.Wait()
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	start := time.Now()
	done, _, ok := th.admit(ctx, "192.0.2.1")
	if !ok {
		t.Fatalf("the request that stayed was not let through within %v", time.Since(start))
	}
	done()
	if took := time.Since(start); took > 3*delay {
		t.Errorf("the request that stayed waited %v, want at most about one %v turn", took, delay)
	}
}

// TestAuthThrottle_BurstOfRightKeys pins that right keys arriving together
// at an address that never sent a wrong one are all let through: waiting for
// a free try is never refused.
func TestAuthThrottle_BurstOfRightKeys(t *testing.T) {
	th := testThrottle(1, time.Second)
	h := th.gate(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { checkDone(r) }))
	const n = 2000
	var wg sync.WaitGroup
	var mu sync.Mutex
	refused := 0
	start := make(chan struct{})
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			r := withKey(httptest.NewRequest(http.MethodGet, "/v1/models", nil), "right")
			w := httptest.NewRecorder()
			<-start
			h.ServeHTTP(w, r)
			if w.Code != http.StatusOK {
				mu.Lock()
				refused++
				mu.Unlock()
			}
		}()
	}
	close(start)
	wg.Wait()
	if refused != 0 {
		t.Errorf("%d of %d right keys sent together were refused", refused, n)
	}
}

// TestAuthThrottle_UnreadAnswers pins that a failed check ends once its
// failure is counted, before its answer is written, so a client that never
// reads the answer does not hold its address's free tries.
func TestAuthThrottle_UnreadAnswers(t *testing.T) {
	th := testThrottle(2, time.Second)
	report := th.counting(func(*http.Request, auth.Event) {})
	unread := make(chan struct{})
	defer close(unread)
	h := th.gate(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") == "Bearer right" {
			checkDone(r)
			return
		}
		report.Report(r, auth.Event{Kind: auth.KeyRejected})
		<-unread // writing an answer the client never reads
	}))
	go h.ServeHTTP(httptest.NewRecorder(), withKey(httptest.NewRequest(http.MethodGet, "/v1/models", nil), "wrong"))
	time.Sleep(20 * time.Millisecond)

	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	w := httptest.NewRecorder()
	h.ServeHTTP(w, withKey(httptest.NewRequest(http.MethodGet, "/v1/models", nil), "right").WithContext(ctx))
	if ctx.Err() != nil {
		t.Error("a right key waited behind a failed check whose answer was never read")
	}
}
