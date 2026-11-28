package config

import (
	"fmt"
	"slices"
	"strings"
)

// Auth handler names for auth.use.
const (
	AuthBasic = "basic"
	// AuthDeny may end auth.use to show that a request no handler allows is
	// denied. That is always the case, so it changes nothing.
	AuthDeny = "deny"
)

// AuthConfig selects how requests are authenticated. Like routing.router, it
// names the handlers in effect and holds each one's settings; settings for a
// handler not in Use are ignored.
type AuthConfig struct {
	// Use lists the handlers asked about each request, in order. The first
	// to allow a request lets it through; a request none of them allows is
	// denied. Empty allows every request.
	Use      []string     `yaml:"use"`
	Settings AuthSettings `yaml:"settings"`
}

type AuthSettings struct {
	// Basic is the list of API keys the basic handler accepts.
	Basic []string `yaml:"basic"`
}

// EffectiveAuth returns the auth config in effect: Auth, or for a config
// that only sets apiKeys, the basic handler with those keys.
func (c Config) EffectiveAuth() AuthConfig {
	if len(c.Auth.Use) == 0 && len(c.RequiredAPIKeys) > 0 {
		return AuthConfig{
			Use:      []string{AuthBasic},
			Settings: AuthSettings{Basic: c.RequiredAPIKeys},
		}
	}
	return c.Auth
}

// Uses reports whether handler is in effect.
func (a AuthConfig) Uses(handler string) bool {
	return slices.Contains(a.Use, handler)
}

func (c Config) validateAuth() error {
	a := c.Auth
	if len(c.RequiredAPIKeys) > 0 && (len(a.Use) > 0 || len(a.Settings.Basic) > 0) {
		return fmt.Errorf("apiKeys and auth cannot both be set; move apiKeys to auth.settings.basic and add basic to auth.use")
	}
	seen := map[string]bool{}
	for i, name := range a.Use {
		switch name {
		case AuthBasic:
			if len(a.Settings.Basic) == 0 {
				return fmt.Errorf("auth.use: basic needs at least one key in auth.settings.basic")
			}
		case AuthDeny:
			if i != len(a.Use)-1 {
				return fmt.Errorf("auth.use: deny must be last; a request no handler allows is always denied")
			}
		default:
			return fmt.Errorf("auth.use: unknown handler %q (valid: basic, deny)", name)
		}
		if seen[name] {
			return fmt.Errorf("auth.use: %s is listed twice", name)
		}
		seen[name] = true
	}
	return validateKeys("auth.settings.basic", a.Settings.Basic)
}

// validateKeys checks a list of API keys. Env macros are already substituted.
func validateKeys(field string, keys []string) error {
	for i, key := range keys {
		if key == "" {
			return fmt.Errorf("%s[%d]: empty api key", field, i)
		}
		if strings.ContainsAny(key, " \t\r\n") {
			return fmt.Errorf("%s[%d]: api key cannot contain whitespace", field, i)
		}
	}
	return nil
}
