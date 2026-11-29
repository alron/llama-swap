package config

import (
	"fmt"
	"net/netip"
	"net/textproto"
	"strings"
)

// DefaultClientIPHeader is the header a trusted proxy's client address is
// read from when security.clientIPHeader is not set.
const DefaultClientIPHeader = "X-Forwarded-For"

// ProxyTrust returns security.trustedProxies as address ranges, and whether
// the key is set at all. Unset keeps the legacy reading of forwarded
// headers; see SecurityConfig.TrustedProxies.
func (s SecurityConfig) ProxyTrust() ([]netip.Prefix, bool) {
	if s.TrustedProxies == nil {
		return nil, false
	}
	prefixes := make([]netip.Prefix, 0, len(s.TrustedProxies))
	for _, entry := range s.TrustedProxies {
		if p, err := parseTrustedProxy(entry); err == nil {
			prefixes = append(prefixes, p)
		}
	}
	return prefixes, true
}

// notClientIPHeaders are headers llama-swap reads for something else, or that
// carry no client address. Naming one as clientIPHeader would only confuse:
// from a connection that is not trusted, the named header is removed, so
// Authorization would strip every key. Sec-* fetch metadata is refused too.
var notClientIPHeaders = map[string]bool{
	"Host": true, "Authorization": true, "X-Api-Key": true, "Cookie": true,
	"Content-Type": true, "Content-Length": true, "Content-Encoding": true, "Transfer-Encoding": true,
	"Connection": true, "Upgrade": true, "Origin": true, "Referer": true, "Accept": true, "User-Agent": true,
	"X-Forwarded-Host": true, "X-Forwarded-Proto": true, "Forwarded": true,
}

// EffectiveClientIPHeader returns the canonical name of the header a
// trusted proxy's client address is read from.
func (s SecurityConfig) EffectiveClientIPHeader() string {
	if s.ClientIPHeader == "" {
		return DefaultClientIPHeader
	}
	return textproto.CanonicalMIMEHeaderKey(strings.TrimSpace(s.ClientIPHeader))
}

func (s SecurityConfig) validateProxies() error {
	for _, entry := range s.TrustedProxies {
		if _, err := parseTrustedProxy(entry); err != nil {
			return fmt.Errorf("trustedProxies: %w", err)
		}
	}
	if s.ClientIPHeader != "" {
		if s.TrustedProxies == nil {
			return fmt.Errorf("clientIPHeader names the header trusted proxies set, so it needs trustedProxies")
		}
		if !IsHTTPToken(strings.TrimSpace(s.ClientIPHeader)) {
			return fmt.Errorf("clientIPHeader: %q is not a header name", s.ClientIPHeader)
		}
		header := s.EffectiveClientIPHeader()
		if notClientIPHeaders[header] || strings.HasPrefix(header, "Sec-") {
			return fmt.Errorf("clientIPHeader: %s is not a header for the client's address; name the one your proxy sets, such as X-Forwarded-For or X-Real-IP", header)
		}
	}
	return nil
}

// parseTrustedProxy reads an address, or a range in CIDR notation, as the
// range it covers.
func parseTrustedProxy(entry string) (netip.Prefix, error) {
	entry = strings.TrimSpace(entry)
	if strings.Contains(entry, "/") {
		p, err := netip.ParsePrefix(entry)
		if err != nil {
			return netip.Prefix{}, fmt.Errorf("%q is not an address or a CIDR range such as 10.0.0.0/8", entry)
		}
		if p.Addr().Is4In6() {
			return netip.Prefix{}, fmt.Errorf("%q is an IPv4 range written as IPv6; write it as IPv4", entry)
		}
		return p.Masked(), nil
	}
	a, err := netip.ParseAddr(entry)
	if err != nil || a.Zone() != "" {
		return netip.Prefix{}, fmt.Errorf("%q is not an address or a CIDR range such as 10.0.0.0/8", entry)
	}
	a = a.Unmap()
	return netip.PrefixFrom(a, a.BitLen()), nil
}
