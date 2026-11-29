package server

import (
	"context"
	"net/http"
	"net/netip"
	"strings"

	"github.com/mostlygeek/llama-swap/internal/config"
)

// forwardedHeaders are the headers a reverse proxy sets to say where a
// request came from and how the browser reached it.
var forwardedHeaders = []string{"X-Forwarded-For", "X-Real-IP", "X-Forwarded-Host", "X-Forwarded-Proto", "Forwarded"}

// proxyTrust is security.trustedProxies, the reverse proxies whose forwarded
// headers llama-swap believes. It follows nginx's realip module and
// Apache's mod_remoteip: a request from a trusted proxy has its client found
// by walking X-Forwarded-For from the right, past every trusted hop, to the
// first address that is not one; a request from anywhere else has its
// forwarded headers ignored. Nothing is refused for carrying them.
//
// A nil proxyTrust, when the setting is absent, leaves the legacy reading in
// place; see config.SecurityConfig.TrustedProxies.
type proxyTrust struct {
	trusted []netip.Prefix
}

// newProxyTrust returns the trust security.trustedProxies sets up, or nil
// when it is absent.
func newProxyTrust(cfg config.SecurityConfig) *proxyTrust {
	prefixes, set := cfg.ProxyTrust()
	if !set {
		return nil
	}
	return &proxyTrust{trusted: prefixes}
}

// String lists the trusted ranges for the startup log.
func (p *proxyTrust) String() string {
	if len(p.trusted) == 0 {
		return "no address"
	}
	names := make([]string, len(p.trusted))
	for i, prefix := range p.trusted {
		names[i] = prefix.String()
	}
	return strings.Join(names, ", ")
}

func (p *proxyTrust) trusts(a netip.Addr) bool {
	for _, prefix := range p.trusted {
		if prefix.Contains(a) {
			return true
		}
	}
	return false
}

type requestClientKey struct{}

// requestClient is where a request came from, once proxyTrust has decided.
type requestClient struct {
	addr string // the client's address
	// proxy is the connection's address when a trusted proxy relayed the
	// request for another client.
	proxy string
	// claim is what the forwarded headers of a connection that is not
	// trusted said the client was. It is only logged, as unverified.
	claim string
}

// middleware decides where each request came from and records it for the
// request log, activity, in-flight list, auth log and auth.throttle. It
// also leaves in the request only the forwarded headers it believed, so
// whatever reads them after it, the form login's same-origin check and
// cookie flags, and the upstream a request is proxied to, sees no claim
// from a client: a trusted proxy's X-Forwarded-For keeps only the part
// walked, and every other connection's forwarded headers are removed.
func (p *proxyTrust) middleware(next http.Handler) http.Handler {
	if p == nil {
		return next
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c := requestClient{addr: connectionHost(r)}
		if conn, ok := parseForwardedAddr(c.addr); ok && p.trusts(conn) {
			c = p.resolve(r, conn)
		} else {
			if claim, ok := forwardedIP(r); ok {
				c.claim = claim
			}
			for _, h := range forwardedHeaders {
				r.Header.Del(h)
			}
		}
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), requestClientKey{}, c)))
	})
}

// resolve finds the client of a request from the trusted proxy conn: the
// right-most X-Forwarded-For entry that is not a trusted proxy, or, when
// every entry is one, the left-most. An entry that is not an address ends
// the walk at the hop that wrote it. Without X-Forwarded-For, X-Real-IP
// names the client. The headers are rewritten to what was believed.
func (p *proxyTrust) resolve(r *http.Request, conn netip.Addr) requestClient {
	var entries []string
	for _, line := range r.Header.Values("X-Forwarded-For") {
		for _, entry := range strings.Split(line, ",") {
			entries = append(entries, strings.TrimSpace(entry))
		}
	}
	client := conn
	believed := []string{}
	for i := len(entries) - 1; i >= 0; i-- {
		a, ok := parseForwardedAddr(entries[i])
		if !ok {
			break
		}
		client = a
		believed = append([]string{a.String()}, believed...)
		if !p.trusts(a) {
			break
		}
	}
	r.Header.Del("X-Forwarded-For")
	switch {
	case len(believed) > 0:
		r.Header.Set("X-Forwarded-For", strings.Join(believed, ", "))
		if r.Header.Get("X-Real-IP") != "" {
			r.Header.Set("X-Real-IP", client.String())
		}
	case r.Header.Get("X-Real-IP") != "":
		if a, ok := parseForwardedAddr(strings.TrimSpace(r.Header.Get("X-Real-IP"))); ok {
			client = a
			r.Header.Set("X-Real-IP", a.String())
		} else {
			r.Header.Del("X-Real-IP")
		}
	}
	c := requestClient{addr: client.String()}
	if client != conn {
		c.proxy = conn.String()
	}
	return c
}

// parseForwardedAddr reads an address as forwarded headers carry it: bare,
// or with a port, IPv6 in brackets. An IPv4 address mapped into IPv6 reads
// as IPv4, and a zone is dropped.
func parseForwardedAddr(s string) (netip.Addr, bool) {
	a, err := netip.ParseAddr(s)
	if err != nil {
		ap, err := netip.ParseAddrPort(s)
		if err != nil {
			if inner, ok := strings.CutPrefix(s, "["); ok {
				if inner, ok = strings.CutSuffix(inner, "]"); ok {
					return parseForwardedAddr(inner)
				}
			}
			return netip.Addr{}, false
		}
		a = ap.Addr()
	}
	return a.WithZone("").Unmap(), true
}

// requestAddr returns the address r came from, and the trusted proxy that
// relayed it, if one did. Without security.trustedProxies it is the
// connection's address, as before the setting existed.
func requestAddr(r *http.Request) (addr, proxy string) {
	if c, ok := r.Context().Value(requestClientKey{}).(requestClient); ok {
		return c.addr, c.proxy
	}
	return connectionHost(r), ""
}

// unverifiedClaim returns the client address r's forwarded headers claim
// when they were not believed, to log beside the real one.
func unverifiedClaim(r *http.Request) (string, bool) {
	if c, ok := r.Context().Value(requestClientKey{}).(requestClient); ok {
		return c.claim, c.claim != ""
	}
	return forwardedIP(r)
}
