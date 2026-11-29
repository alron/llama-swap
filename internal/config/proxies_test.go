package config

import (
	"strings"
	"testing"
)

// TestConfig_TrustedProxies pins how security.trustedProxies reads: absent,
// an empty list that trusts no proxy, and addresses and ranges, normalized.
func TestConfig_TrustedProxies(t *testing.T) {
	load := func(t *testing.T, security string) Config {
		t.Helper()
		cfg, err := LoadConfigFromReader(strings.NewReader("models:\n  m1:\n    cmd: echo ${PORT}\n" + security))
		if err != nil {
			t.Fatalf("LoadConfigFromReader: %v", err)
		}
		return cfg
	}
	if _, set := load(t, "").Security.ProxyTrust(); set {
		t.Error("an absent trustedProxies reads as set")
	}
	if prefixes, set := load(t, "security:\n  trustedProxies: []\n").Security.ProxyTrust(); !set || len(prefixes) != 0 {
		t.Errorf("trustedProxies: [] = %v (set %v), want set and trusting nothing", prefixes, set)
	}
	prefixes, _ := load(t, "security:\n  trustedProxies: [127.0.0.1, '::1', 10.1.2.3/24, '::ffff:192.0.2.9']\n").Security.ProxyTrust()
	var got []string
	for _, p := range prefixes {
		got = append(got, p.String())
	}
	if want := "127.0.0.1/32 ::1/128 10.1.2.0/24 192.0.2.9/32"; strings.Join(got, " ") != want {
		t.Errorf("trusted ranges = %v, want %s", got, want)
	}

	for name, entry := range map[string]string{
		"a name":               "proxy.local",
		"a bad range":          "10.0.0.0/33",
		"a zone":               "fe80::1%en0",
		"IPv4 written as IPv6": "::ffff:10.0.0.0/104",
	} {
		t.Run(name, func(t *testing.T) {
			_, err := LoadConfigFromReader(strings.NewReader("security:\n  trustedProxies: ['" + entry + "']\n"))
			if err == nil || !strings.Contains(err.Error(), "security.trustedProxies") {
				t.Errorf("trustedProxies: [%s] loaded (err %v), want it refused", entry, err)
			}
		})
	}
}

// TestConfig_ClientIPHeader pins security.clientIPHeader: X-Forwarded-For
// by default, any header name otherwise, canonical, and only beside
// trustedProxies.
func TestConfig_ClientIPHeader(t *testing.T) {
	load := func(security string) (Config, error) {
		return LoadConfigFromReader(strings.NewReader("security:\n" + security))
	}
	if cfg, err := load("  trustedProxies: [127.0.0.1]\n"); err != nil || cfg.Security.EffectiveClientIPHeader() != "X-Forwarded-For" {
		t.Errorf("default header = %q (%v), want X-Forwarded-For", cfg.Security.EffectiveClientIPHeader(), err)
	}
	if cfg, err := load("  trustedProxies: [127.0.0.1]\n  clientIPHeader: x-real-ip\n"); err != nil || cfg.Security.EffectiveClientIPHeader() != "X-Real-Ip" {
		t.Errorf("header = %q (%v), want the canonical X-Real-Ip", cfg.Security.EffectiveClientIPHeader(), err)
	}
	for name, c := range map[string]struct{ security, want string }{
		"without trustedProxies": {"  clientIPHeader: X-Real-IP\n", "needs trustedProxies"},
		"not a header name":      {"  trustedProxies: [127.0.0.1]\n  clientIPHeader: 'X Real IP'\n", "not a header name"},
		"not an address header":  {"  trustedProxies: [127.0.0.1]\n  clientIPHeader: X-Forwarded-Host\n", "not a header for the client's address"},
		"a header in other use":  {"  trustedProxies: [127.0.0.1]\n  clientIPHeader: authorization\n", "not a header for the client's address"},
		"fetch metadata":         {"  trustedProxies: [127.0.0.1]\n  clientIPHeader: Sec-Fetch-Site\n", "not a header for the client's address"},
		"not a map":              {"  [1]\n", "must be a map of settings"},
		"a misspelled setting":   {"  trustedProxys: [127.0.0.1]\n", `unknown setting "trustedProxys"`},
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := load(c.security); err == nil || !strings.Contains(err.Error(), c.want) {
				t.Errorf("err = %v, want one saying %q", err, c.want)
			}
		})
	}
}
