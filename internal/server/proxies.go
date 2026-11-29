package server

import (
	"context"
	"net/http"
	"net/netip"
	"strings"

	"github.com/mostlygeek/llama-swap/internal/config"
)

// forwardedHeaders are the headers llama-swap knows as a reverse proxy's word
// on where a request came from and how the browser reached it. Of these it
// reads the client-address header security.clientIPHeader names,
// X-Forwarded-Host and X-Forwarded-Proto; Forwarded (RFC 7239) it does not
// parse, so never believes.
var forwardedHeaders = []string{"X-Forwarded-For", "X-Real-IP", "X-Forwarded-Host", "X-Forwarded-Proto", "Forwarded"}

// maxForwardedAddrLen bounds an entry parseForwardedAddr will look at: a
// bracketed IPv6 address with a zone and a port fits well within it.
const maxForwardedAddrLen = 128

// proxyTrust is security.trustedProxies, the reverse proxies whose forwarded
// headers llama-swap believes. It follows nginx's realip module and
// Apache's mod_remoteip: a request from a trusted proxy has its client read
// from the one header the config names. X-Forwarded-For, the default, is
// walked from the right, past every trusted hop, to the first address that
// is not one; any other header holds one address. A request from anywhere
// else has its forwarded headers ignored. Nothing is refused for carrying
// them.
//
// A nil proxyTrust, when the setting is absent, leaves the legacy reading in
// place; see config.SecurityConfig.TrustedProxies.
type proxyTrust struct {
	trusted []netip.Prefix
	// header is the canonical name of the header the client's address is
	// read from.
	header string
}

// newProxyTrust returns the trust security.trustedProxies sets up, or nil
// when it is absent.
func newProxyTrust(cfg config.SecurityConfig) *proxyTrust {
	prefixes, set := cfg.ProxyTrust()
	if !set {
		return nil
	}
	return &proxyTrust{trusted: prefixes, header: cfg.EffectiveClientIPHeader()}
}

// String describes the trust for the startup log.
func (p *proxyTrust) String() string {
	if len(p.trusted) == 0 {
		return "no address"
	}
	names := make([]string, len(p.trusted))
	for i, prefix := range p.trusted {
		names[i] = prefix.String()
	}
	return strings.Join(names, ", ") + ", the client's address read from " + p.header
}

// trustsEveryone reports a trusted range covering every address, which lets
// any client claim any address.
func (p *proxyTrust) trustsEveryone() bool {
	for _, prefix := range p.trusted {
		if prefix.Bits() == 0 {
			return true
		}
	}
	return false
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
// request log, activity, in-flight list, auth log and auth.throttle.
//
// It also rewrites the forwarded headers it knows (forwardedHeaders and
// the configured client-address header) to what it believed, for whatever
// reads them after it: the form login's same-origin check and cookie flags,
// and the upstream or peer a request is proxied to. From a trusted proxy,
// the headers naming the client name the address decided, X-Forwarded-For
// keeps only the part walked, and Forwarded is removed. From any other
// connection, all of them are removed. Headers it does not know, such as
// X-Forwarded-Prefix, pass as they arrived.
func (p *proxyTrust) middleware(next http.Handler) http.Handler {
	if p == nil {
		return next
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c := requestClient{addr: connectionHost(r)}
		if conn, ok := parseForwardedAddr(c.addr); ok && p.trusts(conn) {
			c = p.resolve(r, conn)
		} else {
			c.claim = p.claimed(r)
			for _, h := range forwardedHeaders {
				r.Header.Del(h)
			}
			r.Header.Del(p.header)
		}
		r.Header.Del("Forwarded")
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), requestClientKey{}, c)))
	})
}

// resolve finds the client of a request from the trusted proxy conn.
//
// From X-Forwarded-For it is the right-most entry that is not a trusted
// proxy, or, when every entry is one, the left-most; an entry that is not
// an address ends the walk at the hop that wrote it. From any other header
// it is the last value, the one the proxy added if the client sent one
// too. Only the named header is read: a proxy that sets X-Real-IP but
// passes the client's X-Forwarded-For through would otherwise be talked
// past.
func (p *proxyTrust) resolve(r *http.Request, conn netip.Addr) requestClient {
	client := conn
	if p.header == "X-Forwarded-For" {
		var entries []string
		for _, line := range r.Header.Values("X-Forwarded-For") {
			for _, entry := range strings.Split(line, ",") {
				entries = append(entries, strings.TrimSpace(entry))
			}
		}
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
		if len(believed) > 0 {
			r.Header.Set("X-Forwarded-For", strings.Join(believed, ", "))
		}
	} else {
		if values := r.Header.Values(p.header); len(values) > 0 {
			if a, ok := parseForwardedAddr(strings.TrimSpace(values[len(values)-1])); ok {
				client = a
			}
		}
		// Not the header the proxy vouches for, so it may be the client's.
		r.Header.Del("X-Forwarded-For")
	}
	for _, h := range []string{p.header, "X-Real-IP"} {
		if h != "X-Forwarded-For" && r.Header.Get(h) != "" {
			r.Header.Set(h, client.String())
		}
	}
	c := requestClient{addr: client.String()}
	if client != conn {
		c.proxy = conn.String()
	}
	return c
}

// claimed returns the client address the forwarded headers of a request
// that is not believed claim, for the log.
func (p *proxyTrust) claimed(r *http.Request) string {
	if p.header != "X-Forwarded-For" {
		if values := r.Header.Values(p.header); len(values) > 0 {
			return strings.TrimSpace(values[len(values)-1])
		}
	}
	claim, _ := forwardedIP(r)
	return claim
}

// parseForwardedAddr reads an address as forwarded headers carry it: bare,
// or with a port, IPv6 in brackets. An IPv4 address mapped into IPv6 reads
// as IPv4, and a zone is dropped. Anything longer than an address can be is
// refused without parsing.
func parseForwardedAddr(s string) (netip.Addr, bool) {
	if len(s) > maxForwardedAddrLen {
		return netip.Addr{}, false
	}
	if a, err := netip.ParseAddr(s); err == nil {
		return a.WithZone("").Unmap(), true
	}
	if ap, err := netip.ParseAddrPort(s); err == nil {
		return ap.Addr().WithZone("").Unmap(), true
	}
	if inner, ok := strings.CutPrefix(s, "["); ok {
		if inner, ok = strings.CutSuffix(inner, "]"); ok {
			if a, err := netip.ParseAddr(inner); err == nil {
				return a.WithZone("").Unmap(), true
			}
		}
	}
	return netip.Addr{}, false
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
