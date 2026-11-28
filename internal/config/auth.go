package config

import (
	"fmt"
	"slices"
	"strings"
)

// Auth handler names for auth.use.
const (
	AuthBasic = "basic"
	// AuthForm gives browsers a login page instead of Basic auth; API
	// clients send keys as with basic. It replaces basic rather than joining
	// it: in form mode a browser's Basic login must not count.
	AuthForm = "form"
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
	Basic []string         `yaml:"basic"`
	Form  FormAuthSettings `yaml:"form"`
}

// FormAuthSettings configures the form handler.
type FormAuthSettings struct {
	// Keys are the API keys accepted, from API clients as with basic and
	// as the login page's password from browsers.
	Keys []string `yaml:"keys"`

	// SessionTTL is how long in seconds a login lasts without being used.
	// Using it renews the session, up to SessionMaxLifetime. Not set means
	// DefaultSessionTTL and 0 means MaxSessionTTL, so it is a pointer to
	// tell the two apart; read it with EffectiveSessionTTL.
	SessionTTL *int `yaml:"sessionTTL"`

	// SessionMaxLifetime caps in seconds how long one login can be kept alive
	// by renewal, counted from when the browser logged in. Not set means
	// DefaultSessionMaxLifetime and 0 means no cap; read it with
	// EffectiveSessionMaxLifetime.
	SessionMaxLifetime *int `yaml:"sessionMaxLifetime"`

	// SessionSecret signs sessions. Empty means a random secret generated
	// when llama-swap starts, so a restart logs every browser out. Setting it
	// keeps sessions across restarts, and instances that share it and a key
	// share a login. Changing it logs every browser out without touching the
	// keys API clients use.
	SessionSecret string `yaml:"sessionSecret"`
}

// DefaultSessionTTL is the sessionTTL used when it is not set: seven days, in
// seconds.
const DefaultSessionTTL = 7 * 24 * 60 * 60

// DefaultSessionMaxLifetime is the sessionMaxLifetime used when it is not
// set: thirty days, in seconds.
const DefaultSessionMaxLifetime = 30 * 24 * 60 * 60

// MaxSessionTTL is the longest sessionTTL, and what 0 means: 200 days, in
// seconds. Browsers keep a cookie at most 400 days, so a longer sessionTTL
// would not be honored as written, and after 200 days without opening the
// UI, logging in again is reasonable.
const MaxSessionTTL = 200 * 24 * 60 * 60

// MaxSessionMaxLifetime bounds sessionMaxLifetime. Ten years is far beyond
// any useful session and far below the roughly 292 years at which it would
// overflow time.Duration. Renewals carry a session past the browser's
// 400-day cookie limit, so this one is not tied to it.
const MaxSessionMaxLifetime = 10 * 365 * 24 * 60 * 60

// MinSessionSecretLength is the shortest sessionSecret accepted. The secret
// is all that stops a leaked session cookie from being used to test API key
// guesses offline, so it must not be guessable itself.
const MinSessionSecretLength = 32

// EffectiveSessionTTL returns sessionTTL in seconds as it applies:
// DefaultSessionTTL when not set, and MaxSessionTTL for 0.
func (f FormAuthSettings) EffectiveSessionTTL() int {
	switch {
	case f.SessionTTL == nil:
		return DefaultSessionTTL
	case *f.SessionTTL == 0:
		return MaxSessionTTL
	default:
		return *f.SessionTTL
	}
}

// EffectiveSessionMaxLifetime returns sessionMaxLifetime in seconds as it
// applies: DefaultSessionMaxLifetime when not set, and 0 for no cap.
func (f FormAuthSettings) EffectiveSessionMaxLifetime() int {
	if f.SessionMaxLifetime == nil {
		return DefaultSessionMaxLifetime
	}
	return *f.SessionMaxLifetime
}

// validate reports missing or malformed keys, a negative or inconsistent
// session lifetime, or a short session secret.
func (f FormAuthSettings) validate() error {
	if len(f.Keys) == 0 {
		return fmt.Errorf("auth.use: form needs at least one key in auth.settings.form.keys; without any key there is nothing to log in with")
	}
	if err := validateKeys("auth.settings.form.keys", f.Keys); err != nil {
		return err
	}
	if ttl := f.SessionTTL; ttl != nil {
		if *ttl < 0 {
			return fmt.Errorf("auth.settings.form.sessionTTL must be >= 0")
		}
		if *ttl > MaxSessionTTL {
			return fmt.Errorf("auth.settings.form.sessionTTL must be at most %d (200 days); 0 means that maximum", MaxSessionTTL)
		}
	}
	maxLifetime, maxText := f.EffectiveSessionMaxLifetime(), fmt.Sprintf("%d, the default", DefaultSessionMaxLifetime)
	if f.SessionMaxLifetime != nil {
		maxText = fmt.Sprint(maxLifetime)
	}
	if maxLifetime < 0 {
		return fmt.Errorf("auth.settings.form.sessionMaxLifetime must be >= 0")
	}
	if maxLifetime > MaxSessionMaxLifetime {
		return fmt.Errorf("auth.settings.form.sessionMaxLifetime must be at most %d (10 years); use 0 for no cap", MaxSessionMaxLifetime)
	}
	// A cap below the session length would silently shorten every login,
	// which is more likely a mistake than the intent.
	if ttl := f.EffectiveSessionTTL(); maxLifetime > 0 && maxLifetime < ttl {
		ttlText := fmt.Sprint(ttl)
		if f.SessionTTL != nil && *f.SessionTTL == 0 {
			ttlText = fmt.Sprintf("0, the maximum of %d", ttl)
		}
		return fmt.Errorf("auth.settings.form.sessionMaxLifetime (%s) is shorter than sessionTTL (%s); raise sessionMaxLifetime, or set it to 0 for no cap", maxText, ttlText)
	}
	if f.SessionSecret != "" && len(f.SessionSecret) < MinSessionSecretLength {
		return fmt.Errorf("auth.settings.form.sessionSecret must be at least %d characters; generate one with: head -c 32 /dev/urandom | base64", MinSessionSecretLength)
	}
	return nil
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
		case AuthForm:
			if a.Uses(AuthBasic) {
				return fmt.Errorf("auth.use: form and basic cannot both be listed; form already accepts the keys API clients send, so list only form")
			}
			if err := a.Settings.Form.validate(); err != nil {
				return err
			}
		case AuthDeny:
			if i != len(a.Use)-1 {
				return fmt.Errorf("auth.use: deny must be last; a request no handler allows is always denied")
			}
		default:
			return fmt.Errorf("auth.use: unknown handler %q (valid: basic, form, deny)", name)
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
