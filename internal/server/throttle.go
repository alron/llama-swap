package server

import (
	"bytes"
	"container/list"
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
	// maxQueuedChecks bounds the requests a throttled address may have
	// waiting for a turn. More get a 429: holding them would only cost
	// memory.
	maxQueuedChecks = 32
	// maxHeldChecks bounds the requests waiting for a turn across all
	// addresses.
	maxHeldChecks = 1024
)

// authThrottle is auth.throttle. Each address has a number of free tries:
// once it has sent that many wrong keys within the window, at the API or the
// login page, its key checks wait their turn, one every delay, until the
// window ends.
//
// The wait comes before the key is checked, a right key included, since a
// wrong key answered at once would not slow guessing at all. But nothing is
// refused for long: a right key gets through once its turn comes, so a
// client sending wrong keys, or a web page making a visitor's browser send
// them, slows the address down rather than locking it out. Only a request
// beyond the bound on waiting turns gets a 429.
//
// An address's requests wait in one line, first come first served, and
// nothing is kept for a request that leaves it: a turn goes to whichever
// request is first in line when it comes due. A check in progress counts
// against the free tries, so many guesses sent at once get no more checks
// than the tries left, but it ends as soon as its outcome is known, before
// the answer is written, so a client that does not read its answer holds
// nothing. Waiting for a free try is not bounded, only waiting for a turn:
// right keys arriving together are never refused. Requests without a key,
// such as a browser logged in with a session, never wait.
//
// Addresses are those of the connection, with IPv6 counted by /64, the
// smallest block a host is usually given. Behind a reverse proxy every
// client has the proxy's address, so one client guessing slows them all,
// unless the proxy is in security.trustedProxies, which gives each client
// its own address.
type authThrottle struct {
	limit  int
	window time.Duration
	delay  time.Duration
	now    func() time.Time
	// keyOf returns the key the auth chain judges a request by; see
	// judgeKeysLike.
	keyOf func(*http.Request) string

	mu   sync.Mutex
	seen map[string]*throttleEntry
	// held counts the requests waiting for a turn, across all addresses.
	held int
}

type throttleEntry struct {
	start    time.Time // when the window of failures began
	failures int       // wrong keys within the window
	checking int       // checks let through and not yet done
	next     time.Time // when a throttled address's next turn comes due
	// waiting is the line of *throttleWaiter, first come first served.
	waiting list.List
	// timer dispatches again when a turn, or a waiter's bound, comes due.
	timer    *time.Timer
	timerAt  time.Time
	timerGen int
}

type throttleWaiter struct {
	since time.Time
	// turn is set while the waiter counts against the bounds on waiting
	// for a turn, once its address is throttled.
	turn bool
	el   *list.Element
	// ready is closed once the waiter is let through, granted, or refused,
	// with how long to wait before trying again.
	ready   chan struct{}
	granted bool
	retry   time.Duration
}

// newAuthThrottle returns the throttle for a, or nil when it is off.
func newAuthThrottle(a config.AuthConfig) *authThrottle {
	cfg := a.Throttle
	if cfg.Failures == 0 {
		return nil
	}
	return &authThrottle{
		limit:  cfg.Failures,
		window: time.Duration(cfg.EffectiveWindow()) * time.Second,
		delay:  time.Duration(cfg.EffectiveDelay()) * time.Second,
		now:    time.Now,
		keyOf:  swaputil.ExtractAPIKey,
		seen:   make(map[string]*throttleEntry),
	}
}

// judgeKeysLike has t hold the requests c judges by a key, and no others:
// not a browser's ignored Basic login under form, nor a key beside a
// session that decides the request, since neither is ever checked.
func (t *authThrottle) judgeKeysLike(c *auth.Chain) {
	if t != nil {
		t.keyOf = c.PresentedKey
	}
}

// entry returns addr's entry, creating it. Called with t.mu held.
func (t *authThrottle) entry(addr string) *throttleEntry {
	e, ok := t.seen[addr]
	if !ok {
		if len(t.seen) >= maxThrottleEntries {
			t.makeRoom()
		}
		e = &throttleEntry{}
		t.seen[addr] = e
	}
	t.expire(e)
	return e
}

// expire forgets e's failures once its window has ended.
func (t *authThrottle) expire(e *throttleEntry) {
	if e.failures > 0 && !t.now().Before(e.start.Add(t.window)) {
		e.failures = 0
	}
}

// busy reports whether e has requests checking or waiting.
func (e *throttleEntry) busy() bool {
	return e.checking > 0 || e.waiting.Len() > 0
}

// makeRoom drops the entries whose window has ended, and if none has, the
// oldest that is not throttled, or failing that the oldest of all. Entries
// with requests in progress stay. Only called when the table is full.
func (t *authThrottle) makeRoom() {
	now := t.now()
	var oldest, oldestThrottled string
	for addr, e := range t.seen {
		switch {
		case e.busy():
		case e.failures == 0 || !now.Before(e.start.Add(t.window)):
			t.drop(addr, e)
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
	if e, ok := t.seen[oldest]; ok {
		t.drop(oldest, e)
	}
}

// forget drops addr's entry when it has nothing left to remember.
func (t *authThrottle) forget(addr string, e *throttleEntry) {
	if e.failures == 0 && !e.busy() && t.seen[addr] == e {
		t.drop(addr, e)
	}
}

func (t *authThrottle) drop(addr string, e *throttleEntry) {
	if e.timer != nil {
		e.timer.Stop()
		e.timer = nil
	}
	delete(t.seen, addr)
}

// fail counts a wrong key from addr and reports whether it was the one that
// throttled the address.
func (t *authThrottle) fail(addr string) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	e := t.entry(addr)
	now := t.now()
	if e.failures == 0 {
		e.start = now
	}
	e.failures++
	throttled := e.failures == t.limit
	if throttled {
		e.next = now.Add(t.delay)
	}
	t.dispatch(e)
	return throttled
}

// admit waits until addr may have a key checked and returns the func to call
// once it is done. It returns false, with how long to wait before trying
// again, when the address is throttled and has as many requests waiting for
// a turn as it may, and false at once if ctx ends while waiting.
func (t *authThrottle) admit(ctx context.Context, addr string) (done func(), retry time.Duration, ok bool) {
	t.mu.Lock()
	e := t.entry(addr)
	if e.waiting.Len() == 0 && e.failures+e.checking < t.limit {
		e.checking++
		t.mu.Unlock()
		return t.finisher(addr, e), 0, true
	}
	w := &throttleWaiter{since: t.now(), ready: make(chan struct{})}
	w.el = e.waiting.PushBack(w)
	t.dispatch(e)
	t.mu.Unlock()

	select {
	case <-w.ready:
	case <-ctx.Done():
	}

	t.mu.Lock()
	defer t.mu.Unlock()
	switch {
	case w.el != nil:
		// It left before its turn, which goes to the next in line.
		t.leave(e, w)
		t.dispatch(e)
		t.forget(addr, e)
		return nil, 0, false
	case !w.granted:
		return nil, w.retry, false
	case ctx.Err() != nil:
		e.checking--
		t.dispatch(e)
		t.forget(addr, e)
		return nil, 0, false
	}
	return t.finisher(addr, e), 0, true
}

// dispatch lets through the requests waiting at e that may go now, in order,
// and arranges to look again when the next may. Called with t.mu held, after
// anything that changes what may go.
func (t *authThrottle) dispatch(e *throttleEntry) {
	t.expire(e)
	now := t.now()
	for e.waiting.Len() > 0 {
		w := e.waiting.Front().Value.(*throttleWaiter)
		switch {
		case e.failures+e.checking < t.limit:
			// A free try.
		case e.failures >= t.limit || !now.Before(w.since.Add(t.delay)):
			// A turn, which a throttled address waits for, and so does a
			// request that has waited a delay for a free try: checks that
			// take that long would otherwise hold it without end.
			if now.Before(e.next) {
				t.wakeAt(e, e.next)
				t.bound(e, now)
				return
			}
			e.next = now.Add(t.delay)
		default:
			// The tries left are being checked; one ending dispatches again.
			t.wakeAt(e, w.since.Add(t.delay))
			t.bound(e, now)
			return
		}
		t.leave(e, w)
		e.checking++
		w.granted = true
		close(w.ready)
	}
}

// bound refuses the requests of a throttled address beyond those that may
// wait for a turn.
func (t *authThrottle) bound(e *throttleEntry, now time.Time) {
	if e.failures < t.limit {
		return
	}
	i := 0
	for el := e.waiting.Front(); el != nil; {
		w := el.Value.(*throttleWaiter)
		el = el.Next()
		if i < maxQueuedChecks && (w.turn || t.held < maxHeldChecks) {
			if !w.turn {
				w.turn = true
				t.held++
			}
			i++
			continue
		}
		t.leave(e, w)
		w.retry = max(e.next.Sub(now)+time.Duration(i)*t.delay, t.delay)
		close(w.ready)
	}
}

// leave takes w out of e's line.
func (t *authThrottle) leave(e *throttleEntry, w *throttleWaiter) {
	e.waiting.Remove(w.el)
	w.el = nil
	if w.turn {
		w.turn = false
		t.held--
	}
}

// wakeAt has e dispatched again at at.
func (t *authThrottle) wakeAt(e *throttleEntry, at time.Time) {
	if e.timer != nil {
		if e.timerAt.Equal(at) {
			return
		}
		e.timer.Stop()
	}
	e.timerGen++
	gen := e.timerGen
	e.timerAt = at
	e.timer = time.AfterFunc(at.Sub(t.now()), func() {
		t.mu.Lock()
		defer t.mu.Unlock()
		if e.timerGen == gen {
			e.timer = nil
		}
		t.dispatch(e)
	})
}

// finisher returns the func that marks addr's check done, once however often
// it is called.
func (t *authThrottle) finisher(addr string, e *throttleEntry) func() {
	var once sync.Once
	return func() {
		once.Do(func() {
			t.mu.Lock()
			defer t.mu.Unlock()
			e.checking--
			t.dispatch(e)
			t.forget(addr, e)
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

// checkDone marks the throttled check of r done, so neither a long request
// such as a stream nor a client slow to read its answer keeps its address's
// next check waiting.
func checkDone(r *http.Request) {
	if done, ok := r.Context().Value(checkDoneKey{}).(func()); ok {
		done()
	}
}

// counting returns report extended to count wrong keys and failed logins,
// reporting the moment an address becomes throttled, and to end the check
// of the request an event is about.
func (t *authThrottle) counting(report auth.Reporter) auth.Reporter {
	if t == nil {
		return report
	}
	return func(r *http.Request, e auth.Event) {
		// Any event during a check is its outcome, so the check ends here,
		// once a failure is counted and before the answer is written.
		defer checkDone(r)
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
// for a Tailcat request, otherwise the client's as requestAddr finds it, the
// connection's unless security.trustedProxies says otherwise, with IPv6 by
// /64.
func throttleAddr(r *http.Request) string {
	if node, ok := tailcat.NodeKeyFromContext(r.Context()); ok {
		return "tailcat:" + node
	}
	host, _ := requestAddr(r)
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
