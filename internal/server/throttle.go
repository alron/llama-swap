package server

import (
	"math"
	"net/http"
	"strconv"
	"sync"
	"time"

	"github.com/mostlygeek/llama-swap/internal/auth"
	"github.com/mostlygeek/llama-swap/internal/config"
	"github.com/mostlygeek/llama-swap/internal/swaputil"
	"github.com/mostlygeek/llama-swap/internal/tailcat"
)

// maxThrottleEntries bounds the addresses the throttle remembers, so many
// addresses sending wrong keys cannot grow it without limit.
const maxThrottleEntries = 10_000

// authThrottle is auth.throttle: it counts the wrong keys each address sends,
// at the API and the login page, and once an address reaches the limit within
// the window, refuses its key-carrying requests until the window ends.
//
// Refusing comes before the key is checked, so a right key from a throttled
// address is refused too. Otherwise each guess would still be answered and
// the throttle would not slow guessing at all. It is kept to requests that
// carry a key: a browser already logged in, or a request with no key, is
// never refused.
//
// Addresses are those of the connection. Behind a reverse proxy every client
// has the proxy's address, so one client guessing throttles them all.
type authThrottle struct {
	limit  int
	window time.Duration
	now    func() time.Time

	mu   sync.Mutex
	seen map[string]*throttleEntry
}

type throttleEntry struct {
	start    time.Time
	failures int
}

// newAuthThrottle returns the throttle for cfg, or nil when it is off.
func newAuthThrottle(cfg config.ThrottleConfig) *authThrottle {
	if cfg.Failures == 0 {
		return nil
	}
	return &authThrottle{
		limit:  cfg.Failures,
		window: time.Duration(cfg.EffectiveWindow()) * time.Second,
		now:    time.Now,
		seen:   make(map[string]*throttleEntry),
	}
}

// fail counts a wrong key from addr and reports whether it was the one that
// throttled the address.
func (t *authThrottle) fail(addr string) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	now := t.now()
	e, ok := t.seen[addr]
	if !ok || !now.Before(e.start.Add(t.window)) {
		if !ok && len(t.seen) >= maxThrottleEntries {
			t.makeRoom(now)
		}
		e = &throttleEntry{start: now}
		t.seen[addr] = e
	}
	e.failures++
	return e.failures == t.limit
}

// makeRoom drops the entries whose window has ended, and if none has, the
// one that started first. Only called when the table is full.
func (t *authThrottle) makeRoom(now time.Time) {
	var oldest string
	for addr, e := range t.seen {
		if !now.Before(e.start.Add(t.window)) {
			delete(t.seen, addr)
		} else if oldest == "" || e.start.Before(t.seen[oldest].start) {
			oldest = addr
		}
	}
	if len(t.seen) >= maxThrottleEntries {
		delete(t.seen, oldest)
	}
}

// throttled reports how long addr stays throttled, if it is.
func (t *authThrottle) throttled(addr string) (time.Duration, bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	e, ok := t.seen[addr]
	if !ok || e.failures < t.limit {
		return 0, false
	}
	left := e.start.Add(t.window).Sub(t.now())
	return left, left > 0
}

// middleware refuses a throttled address's requests that carry a key, with
// a 429 and Retry-After.
func (t *authThrottle) middleware(next http.Handler) http.Handler {
	if t == nil {
		return next
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if carriesKey(r) {
			if left, ok := t.throttled(throttleAddr(r)); ok {
				w.Header().Set("Retry-After", strconv.Itoa(int(math.Ceil(left.Seconds()))))
				swaputil.SendResponse(w, r, http.StatusTooManyRequests, "too many requests: too many wrong keys from this address; try again later")
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

// counting returns report extended to count wrong keys and failed logins,
// reporting the moment an address becomes throttled.
func (t *authThrottle) counting(report auth.Reporter) auth.Reporter {
	if t == nil {
		return report
	}
	return func(r *http.Request, e auth.Event) {
		report.Report(r, e)
		if e.Kind != auth.KeyRejected && e.Kind != auth.LoginFailed {
			return
		}
		if t.fail(throttleAddr(r)) {
			report.Report(r, auth.Event{Kind: auth.Throttled})
		}
	}
}

// carriesKey reports whether r presents a key: in a header, or to the login
// page.
func carriesKey(r *http.Request) bool {
	return swaputil.ExtractAPIKey(r) != "" || (r.Method == http.MethodPost && r.URL.Path == "/ui/login")
}

// throttleAddr is the address the throttle counts r under: the Tailcat node
// for a Tailcat request, otherwise the connection's.
func throttleAddr(r *http.Request) string {
	if node, ok := tailcat.NodeKeyFromContext(r.Context()); ok {
		return "tailcat:" + node
	}
	return connectionHost(r)
}
