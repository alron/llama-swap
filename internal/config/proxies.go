package config

import (
	"fmt"
	"net/netip"
	"strings"
)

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

func validateTrustedProxies(entries []string) error {
	for _, entry := range entries {
		if _, err := parseTrustedProxy(entry); err != nil {
			return err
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
