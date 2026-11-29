package auth

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/mostlygeek/llama-swap/internal/config"
)

// fakeHandler answers Allow from its fields and records whether it was asked.
type fakeHandler struct {
	allow bool
	who   string
	err   error
	asked *bool
}

func (f fakeHandler) Allow(*http.Request) (bool, string, error) {
	if f.asked != nil {
		*f.asked = true
	}
	return f.allow, f.who, f.err
}

// denier is a fakeHandler that also writes its own denial.
type denier struct {
	fakeHandler
	status int
}

func (d denier) Deny(w http.ResponseWriter, _ *http.Request, _ error) {
	w.WriteHeader(d.status)
}

// admitter is a fakeHandler that marks the requests it admits.
type admitter struct{ fakeHandler }

func (admitter) Admit(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Admitted", "yes")
		next.ServeHTTP(w, r)
	})
}

// routes is a fakeHandler with a route of its own.
type routes struct{ fakeHandler }

func (routes) Routes(mux *http.ServeMux) {
	mux.HandleFunc("GET /login", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusTeapot) })
}

// serve runs one request through c and reports the status and what reached
// the protected handler.
func serve(c *Chain) (status int, reached bool, who string, header http.Header) {
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reached = true
		who = Who(r.Context())
	})
	w := httptest.NewRecorder()
	c.Middleware(next).ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/", nil))
	return w.Code, reached, who, w.Header()
}

func TestAuth_EmptyChainAllowsEverything(t *testing.T) {
	if status, reached, _, _ := serve(NewChain()); !reached || status != http.StatusOK {
		t.Errorf("status = %d, reached = %v; an empty auth.use must allow every request", status, reached)
	}
}

func TestAuth_FirstAllowWins(t *testing.T) {
	var laterAsked bool
	c := NewChain(
		fakeHandler{},
		fakeHandler{allow: true, who: "second"},
		fakeHandler{allow: true, who: "third", asked: &laterAsked},
	)
	_, reached, who, _ := serve(c)
	if !reached || who != "second" {
		t.Errorf("reached = %v, who = %q; want the second handler to let it in", reached, who)
	}
	if laterAsked {
		t.Error("a handler after the one that allowed the request was asked")
	}
}

func TestAuth_NothingAllowsDenies(t *testing.T) {
	status, reached, _, _ := serve(NewChain(fakeHandler{}, fakeHandler{}))
	if reached || status != http.StatusUnauthorized {
		t.Errorf("status = %d, reached = %v; want a 401 when no handler allows", status, reached)
	}
}

func TestAuth_ErrorStopsTheChain(t *testing.T) {
	var laterAsked bool
	c := NewChain(
		fakeHandler{err: &Denial{Status: http.StatusForbidden, Message: "no"}},
		fakeHandler{allow: true, asked: &laterAsked},
	)
	status, reached, _, _ := serve(c)
	if reached || laterAsked || status != http.StatusForbidden {
		t.Errorf("status = %d, reached = %v, laterAsked = %v; want the Denial's 403 at once", status, reached, laterAsked)
	}

	// An error that is not a Denial still denies, as a plain 401.
	status, reached, _, _ = serve(NewChain(fakeHandler{err: errors.New("broken")}))
	if reached || status != http.StatusUnauthorized {
		t.Errorf("plain error: status = %d, reached = %v; want 401", status, reached)
	}
}

func TestAuth_FirstDenierAnswers(t *testing.T) {
	c := NewChain(fakeHandler{}, denier{status: http.StatusSeeOther}, denier{status: http.StatusTeapot})
	if status, _, _, _ := serve(c); status != http.StatusSeeOther {
		t.Errorf("status = %d, want the first Denier's 303", status)
	}
}

func TestAuth_AdmitterWrapsOnlyItsOwnRequests(t *testing.T) {
	_, reached, _, h := serve(NewChain(admitter{fakeHandler{allow: true}}))
	if !reached || h.Get("X-Admitted") != "yes" {
		t.Errorf("reached = %v, X-Admitted = %q; want the admitting handler's wrapper", reached, h.Get("X-Admitted"))
	}
	_, reached, _, h = serve(NewChain(admitter{fakeHandler{}}, fakeHandler{allow: true}))
	if !reached || h.Get("X-Admitted") != "" {
		t.Errorf("reached = %v, X-Admitted = %q; a request another handler allowed must skip the wrapper", reached, h.Get("X-Admitted"))
	}
}

func TestAuth_RoutesRegistered(t *testing.T) {
	mux := http.NewServeMux()
	NewChain(fakeHandler{}, routes{}).Routes(mux)
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/login", nil))
	if w.Code != http.StatusTeapot {
		t.Errorf("status = %d; want the handler's own /login route", w.Code)
	}
}

func TestAuth_MatchKey(t *testing.T) {
	keys := config.Keys{{Name: "a", Value: "alpha"}, {Name: "b", Value: "beta"}}
	if key, ok := MatchKey(keys, "beta"); !ok || key != (config.Key{Name: "b", Value: "beta"}) {
		t.Errorf("MatchKey(beta) = %+v, %v; want the key named b", key, ok)
	}
	for _, provided := range []string{"", "gamma", "bet", "betaa"} {
		if _, ok := MatchKey(keys, provided); ok {
			t.Errorf("MatchKey(%q) matched", provided)
		}
	}
}

// keyReader judges requests by the key in header.
type keyReader struct {
	fakeHandler
	header string
}

func (k keyReader) PresentedKey(r *http.Request) string { return r.Header.Get(k.header) }

// TestAuth_PresentedKey pins that the chain names the key its first
// KeyReader judging one reads, and none when no handler reads keys.
func TestAuth_PresentedKey(t *testing.T) {
	r := httptest.NewRequest(http.MethodGet, "/", nil)
	r.Header.Set("B", "key-b")
	if got := NewChain(fakeHandler{}, Deny{}).PresentedKey(r); got != "" {
		t.Errorf("a chain with no KeyReader names key %q, want none", got)
	}
	if got := NewChain(keyReader{header: "A"}, keyReader{header: "B"}).PresentedKey(r); got != "key-b" {
		t.Errorf("PresentedKey = %q, want key-b from the first handler that judges one", got)
	}
}
