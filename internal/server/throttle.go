package server

import (
	"bytes"
	"context"
	"io"
	"math"
	"net/http"
	"net/netip"
	"strconv"
	"sync"
	"time"

	"github.com/mostlygeek/llama-swap/internal/auth"
	"github.com/mostlygeek/llama-swap/internal/auth/form"
	"github.com/mostlygeek/llama-swap/internal/config"
	"github.com/mostlygeek/llama-swap/internal/swaputil"
	"github.com/mostlygeek/llama-swap/internal/tailcat"
)

const (
	// maxThrottleEntries bounds the addresses the throttle remembers, so many
	// addresses sending wrong keys cannot grow it without limit.
	maxThrottleEntries = 10_000
	// maxQueuedChecks bounds the requests one address may have waiting for
	// their turn. More get a 429: holding them would only cost memory.
	maxQueuedChecks = 32
	// maxHeldChecks bounds the requests waiting across all addresses.
	maxHeldChecks = 1024
)

// authThrottle is auth.throttle. Each address has a number of free tries:
// once it has sent that many wrong keys within the window, at the API or the
// login page, its key checks wait their turn, one every delay, until the
// window ends.
//
// The wait comes before the key is checked, a right key included, since a
// wrong key answered at once would not slow guessing at all. But nothing is
// refused for long: a right key gets through after its turn, so a client
// sending wrong keys, or a web page making a visitor's browser send them,
// slows the address down rather than locking it out. Only a request beyond
// the queue's bound gets a 429.
//
// A check in progress counts against the free tries, so many guesses sent at
// once get no more checks than the tries left. Requests without a key, such
// as a browser logged in with a session, are never held.
//
// Addresses are those of the connection, with IPv6 counted by /64, the
// smallest block a host is usually given. Behind a reverse proxy every
// client has the proxy's address, so one client guessing slows them all.
type authThrottle struct {
	limit  int
	window time.Duration
	delay  time.Duration
	now    func() time.Time
	// keyOf returns the key a request presents to the auth handler in use.
	keyOf func(*http.Request) string

	mu   sync.Mutex
	seen map[string]*throttleEntry
	held int
}

type throttleEntry struct {
	start    time.Time // when the window of failures began
	failures int       // wrong keys within the window
	checking int       // checks let through and not yet done
	next     time.Time // when a throttled address's next check may start
	queued   int       // requests waiting for their turn
	// finished is closed, and replaced, each time a check is done.
	finished chan struct{}
}

// newAuthThrottle returns the throttle for a, or nil when it is off.
func newAuthThrottle(a config.AuthConfig) *authThrottle {
	cfg := a.Throttle
	if cfg.Failures == 0 {
		return nil
	}
	keyOf := swaputil.ExtractAPIKey
	if a.Uses(config.AuthForm) {
		keyOf = form.PresentedKey
	}
	return &authThrottle{
		limit:  cfg.Failures,
		window: time.Duration(cfg.EffectiveWindow()) * time.Second,
		delay:  time.Duration(cfg.EffectiveDelay()) * time.Second,
		now:    time.Now,
		keyOf:  keyOf,
		seen:   make(map[string]*throttleEntry),
	}
}

// entry returns addr's entry, creating it. Called with t.mu held.
func (t *authThrottle) entry(addr string) *throttleEntry {
	e, ok := t.seen[addr]
	if !ok {
		if len(t.seen) >= maxThrottleEntries {
			t.makeRoom()
		}
		e = &throttleEntry{finished: make(chan struct{})}
		t.seen[addr] = e
	}
	if e.failures > 0 && !t.now().Before(e.start.Add(t.window)) {
		e.failures = 0
	}
	return e
}

// makeRoom drops the entries whose window has ended, and if none has, the
// oldest that is not throttled, or failing that the oldest of all. Entries
// with requests in progress stay. Only called when the table is full.
func (t *authThrottle) makeRoom() {
	now := t.now()
	var oldest, oldestThrottled string
	for addr, e := range t.seen {
		switch {
		case e.checking > 0 || e.queued > 0:
		case e.failures == 0 || !now.Before(e.start.Add(t.window)):
			delete(t.seen, addr)
		case e.failures < t.limit:
			if oldest == "" || e.start.Before(t.seen[oldest].start) {
				oldest = addr
			}
		default:
			if oldestThrottled == "" || e.start.Before(t.seen[oldestThrottled].start) {
				oldestThrottled = addr
			}
		}
	}
	if len(t.seen) < maxThrottleEntries {
		return
	}
	if oldest == "" {
		oldest = oldestThrottled
	}
	delete(t.seen, oldest)
}

// fail counts a wrong key from addr and reports whether it was the one that
// throttled the address.
func (t *authThrottle) fail(addr string) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	e := t.entry(addr)
	if e.failures == 0 {
		e.start = t.now()
	}
	e.failures++
	if e.failures != t.limit {
		return false
	}
	e.next = t.now().Add(t.delay)
	return true
}

// admit waits until addr may have a key checked and returns the func to call
// once it is done. When addr has as many requests waiting as it may, it
// returns false with how long until a turn is free, and it returns false at
// once if ctx ends while waiting.
func (t *authThrottle) admit(ctx context.Context, addr string) (done func(), retry time.Duration, ok bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	for {
		e := t.entry(addr)
		now := t.now()
		switch {
		case e.failures+e.checking < t.limit:
			// A free try.
		case t.held >= maxHeldChecks || e.queued >= maxQueuedChecks:
			return nil, max(e.next.Sub(now), t.delay), false
		case e.failures < t.limit:
			// The tries left are all being checked; whether they fail decides
			// whether this one is free.
			if !t.hold(ctx, e, 0, e.finished) {
				return nil, 0, false
			}
			continue
		default:
			// Throttled: take the next turn.
			turn := e.next
			if turn.Before(now) {
				turn = now
			}
			e.next = turn.Add(t.delay)
			if !t.hold(ctx, e, turn.Sub(now), nil) {
				return nil, 0, false
			}
		}
		e.checking++
		return t.finisher(addr, e), 0, true
	}
}

// hold waits, with t.mu released, for wait to pass or finished to close,
// counting the request as queued. It reports false if ctx ended first.
func (t *authThrottle) hold(ctx context.Context, e *throttleEntry, wait time.Duration, finished <-chan struct{}) bool {
	e.queued++
	t.held++
	t.mu.Unlock()
	var timer <-chan time.Time
	if wait > 0 {
		tm := time.NewTimer(wait)
		defer tm.Stop()
		timer = tm.C
	} else if finished == nil {
		timer = closedTimer
	}
	select {
	case <-timer:
	case <-finished:
	case <-ctx.Done():
	}
	t.mu.Lock()
	e.queued--
	t.held--
	return ctx.Err() == nil
}

var closedTimer = func() <-chan time.Time {
	c := make(chan time.Time)
	close(c)
	return c
}()

// finisher returns the func that marks addr's check done, once however often
// it is called, and forgets addr when nothing is left to remember.
func (t *authThrottle) finisher(addr string, e *throttleEntry) func() {
	var once sync.Once
	return func() {
		once.Do(func() {
			t.mu.Lock()
			defer t.mu.Unlock()
			e.checking--
			close(e.finished)
			e.finished = make(chan struct{})
			if e.failures == 0 && e.checking == 0 && e.queued == 0 && t.seen[addr] == e {
				delete(t.seen, addr)
			}
		})
	}
}

type checkDoneKey struct{}

// gate wraps an auth check: a request presenting a key waits for its address's
// turn, and is let go once the check is done, which next marks with
// checkDone when it allows the request, or else by returning.
func (t *authThrottle) gate(next http.Handler) http.Handler {
	if t == nil {
		return next
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if t.keyOf(r) == "" {
			next.ServeHTTP(w, r)
			return
		}
		t.serve(w, r, next)
	})
}

// login holds a login attempt like a key in a header, but only once its form
// has been read: the key is in the body, and holding a request before it
// arrived would let a client queue up attempts and send them all at once.
func (t *authThrottle) login(next http.Handler) http.Handler {
	if t == nil {
		return next
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/ui/login" {
			next.ServeHTTP(w, r)
			return
		}
		read, err := io.ReadAll(io.LimitReader(r.Body, form.MaxLoginFormBytes+1))
		r.Body = struct {
			io.Reader
			io.Closer
		}{io.MultiReader(bytes.NewReader(read), r.Body), r.Body}
		if err != nil {
			// The login handler fails to read it too, without checking a key.
			next.ServeHTTP(w, r)
			return
		}
		t.serve(w, r, next)
	})
}

// serve runs next once r's address may have a key checked, or answers 429.
func (t *authThrottle) serve(w http.ResponseWriter, r *http.Request, next http.Handler) {
	done, retry, ok := t.admit(r.Context(), throttleAddr(r))
	if !ok {
		if r.Context().Err() == nil {
			w.Header().Set("Retry-After", strconv.Itoa(int(math.Ceil(retry.Seconds()))))
			swaputil.SendResponse(w, r, http.StatusTooManyRequests, "too many requests: too many wrong keys from this address; try again later")
		}
		return
	}
	defer done()
	next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), checkDoneKey{}, done)))
}

// checkDone marks the throttled check of r done, so a long request such as a
// stream does not keep its address's next check waiting.
func checkDone(r *http.Request) {
	if done, ok := r.Context().Value(checkDoneKey{}).(func()); ok {
		done()
	}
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

// throttleAddr is the address the throttle counts r under: the Tailcat node
// for a Tailcat request, otherwise the connection's, with IPv6 by /64.
func throttleAddr(r *http.Request) string {
	if node, ok := tailcat.NodeKeyFromContext(r.Context()); ok {
		return "tailcat:" + node
	}
	host := connectionHost(r)
	ip, err := netip.ParseAddr(host)
	if err != nil {
		return host
	}
	ip = ip.WithZone("").Unmap()
	if ip.Is4() {
		return ip.String()
	}
	prefix, _ := ip.Prefix(64)
	return prefix.String()
}
