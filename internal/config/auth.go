package config

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"regexp"
	"slices"

	"gopkg.in/yaml.v3"
)

// Auth handler names for auth.use.
const (
	AuthBasic = "basic"
	// AuthForm gives browsers a login page instead of Basic auth; API
	// clients send keys as with basic. It replaces basic rather than joining
	// it: in form mode a browser's Basic login must not count.
	AuthForm = "form"
	// AuthDeny may end auth.use to show that a request no handler allows is
	// denied, which is always the case. On its own it denies every request.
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

	// Access limits named keys: a key with an entry may only use the models
	// it lists, and nothing else, such as the web UI or the /api/ endpoints.
	// A key without an entry has full access. Authentication (use) and
	// what a key may do (access) stay separate, so a handler added later
	// shares these rules for the names it reports.
	Access map[string]AccessConfig `yaml:"access"`

	// Throttle slows down guessing keys: off unless Failures is set.
	Throttle ThrottleConfig `yaml:"throttle"`
}

// ThrottleConfig slows down an address that has sent too many wrong keys, at
// the API or the login page: its key checks wait their turn, one every Delay.
type ThrottleConfig struct {
	// Failures is how many wrong keys an address may send within Window
	// before its key checks are held one every Delay until Window ends. 0,
	// the default, turns the throttle off.
	Failures int `yaml:"failures"`
	// Window is how long, in seconds, failures are counted for and an
	// address stays throttled. Default DefaultThrottleWindow.
	Window int `yaml:"window"`
	// Delay is how long, in seconds, a throttled address waits between key
	// checks. Default DefaultThrottleDelay.
	Delay int `yaml:"delay"`
}

// DefaultThrottleWindow is the throttle window used when it is not set: one
// minute, in seconds.
const DefaultThrottleWindow = 60

// MaxThrottleWindow bounds auth.throttle.window: one day, in seconds.
const MaxThrottleWindow = 24 * 60 * 60

// DefaultThrottleDelay is the time between a throttled address's key checks
// when it is not set, in seconds.
const DefaultThrottleDelay = 1

// MaxThrottleDelay bounds auth.throttle.delay: one minute, in seconds.
const MaxThrottleDelay = 60

// EffectiveWindow returns the window in seconds as it applies.
func (t ThrottleConfig) EffectiveWindow() int {
	if t.Window == 0 {
		return DefaultThrottleWindow
	}
	return t.Window
}

// EffectiveDelay returns the delay in seconds as it applies.
func (t ThrottleConfig) EffectiveDelay() int {
	if t.Delay == 0 {
		return DefaultThrottleDelay
	}
	return t.Delay
}

func (t ThrottleConfig) validate() error {
	if t.Failures < 0 {
		return fmt.Errorf("auth.throttle.failures must be >= 0; 0 turns the throttle off")
	}
	if t.Window < 0 || t.Window > MaxThrottleWindow {
		return fmt.Errorf("auth.throttle.window must be between 1 and %d seconds (one day); leave it out for %d", MaxThrottleWindow, DefaultThrottleWindow)
	}
	if t.Delay < 0 || t.Delay > MaxThrottleDelay {
		return fmt.Errorf("auth.throttle.delay must be between 1 and %d seconds; leave it out for %d", MaxThrottleDelay, DefaultThrottleDelay)
	}
	return nil
}

// UnmarshalYAML decodes the auth block rejecting settings it does not know.
// The rest of the config tolerates unknown keys, but a misspelled auth setting
// such as acess silently weakens auth.
func (a *AuthConfig) UnmarshalYAML(node *yaml.Node) error {
	if node.Kind != yaml.MappingNode && node.Tag != "!!null" {
		return fmt.Errorf("auth: must be a map of settings such as use and settings")
	}
	type plain AuthConfig
	raw, err := yaml.Marshal(node)
	if err != nil {
		return err
	}
	dec := yaml.NewDecoder(bytes.NewReader(raw))
	dec.KnownFields(true)
	var out plain
	if err := dec.Decode(&out); err != nil && !errors.Is(err, io.EOF) {
		if m := unknownField.FindStringSubmatch(err.Error()); m != nil {
			return fmt.Errorf("auth: unknown setting %q", m[1])
		}
		return fmt.Errorf("auth: %w", err)
	}
	*a = AuthConfig(out)
	return nil
}

var unknownField = regexp.MustCompile(`field (\S+) not found in type`)

// AccessConfig is what one named key may do.
type AccessConfig struct {
	// Models the key may use, by any name a client can send: a model ID,
	// alias, selector, profile pin or peer model. A model's aliases count as
	// the model. "*" allows every model.
	Models []string `yaml:"models"`

	// Load is whether the key's requests may start one of this instance's
	// models, and so swap others out. False keeps it to models already
	// running: a read-only consumer. Not set means true; read it with
	// MayLoad.
	Load *bool `yaml:"load"`

	// UI lets the key use the web UI, scoped to its models and its own
	// requests: the Models, Playground and Activity pages. Without it a
	// limited key is for API clients only. Logs, other keys' activity,
	// config, the Help agent and every control (unload, pause, profiles)
	// stay closed either way.
	UI bool `yaml:"ui"`
}

// MayLoad reports whether the key's requests may start a model.
func (e AccessConfig) MayLoad() bool {
	return e.Load == nil || *e.Load
}

type AuthSettings struct {
	// Basic is the list of API keys the basic handler accepts.
	Basic Keys             `yaml:"basic"`
	Form  FormAuthSettings `yaml:"form"`
}

// FormAuthSettings configures the form handler.
type FormAuthSettings struct {
	// Keys are the API keys accepted, from API clients as with basic and
	// as the login page's password from browsers.
	Keys Keys `yaml:"keys"`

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
		// auth.throttle has no apiKeys equivalent, so it may sit beside it.
		return AuthConfig{
			Use:      []string{AuthBasic},
			Settings: AuthSettings{Basic: KeysOf(c.RequiredAPIKeys...)},
			Throttle: c.Auth.Throttle,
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
	// apiKeys stands in for the whole auth block, so anything else set there
	// would be silently ignored, auth.access above all.
	if len(c.RequiredAPIKeys) > 0 && (len(a.Use) > 0 || len(a.Settings.Basic) > 0 || len(a.Settings.Form.Keys) > 0 || len(a.Access) > 0) {
		return fmt.Errorf("apiKeys and auth cannot both be set; move apiKeys to auth.settings.basic and add basic to auth.use")
	}
	// Keys with no handler to check them would leave every request allowed,
	// most likely by a mistake such as a misspelled or forgotten auth.use.
	if len(a.Use) == 0 && (len(a.Settings.Basic) > 0 || len(a.Settings.Form.Keys) > 0 || len(a.Access) > 0) {
		return fmt.Errorf("auth: keys are set but auth.use is empty, which allows every request; add basic or form to auth.use")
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
	if err := a.Throttle.validate(); err != nil {
		return err
	}
	return validateKeys("auth.settings.basic", a.Settings.Basic)
}

// identities returns the names auth.access may limit: those of the handlers
// in use that report named identities, and where they are configured. A
// handler added later whose identities are not keys, such as OAuth users,
// adds its names here.
func (a AuthConfig) identities() (names map[string]bool, field string) {
	switch {
	case a.Uses(AuthForm):
		return a.Settings.Form.Keys.Names(), "auth.settings.form.keys"
	case a.Uses(AuthBasic):
		return a.Settings.Basic.Names(), "auth.settings.basic"
	}
	return nil, ""
}

// validateAccess checks that every auth.access entry names a named key of
// the handler in use and lists models a client can ask for. It runs once
// models, selectors, profiles and peers are loaded.
func (c Config) validateAccess() error {
	a := c.EffectiveAuth()
	if len(a.Access) == 0 {
		return nil
	}
	names, field := a.identities()
	if field == "" {
		return fmt.Errorf("auth.access: needs auth.use basic or form, whose named keys it limits")
	}
	valid := publicTailcatModelIDs(c)
	for name, entry := range a.Access {
		if !names[name] {
			// An unknown name is most likely a typo, and would leave the key
			// it meant to limit with full access.
			return fmt.Errorf("auth.access.%s: no key named %q in %s", name, name, field)
		}
		if len(entry.Models) == 0 {
			return fmt.Errorf("auth.access.%s.models: list at least one model, or \"*\" for all", name)
		}
		for i, model := range entry.Models {
			if model == "*" {
				continue
			}
			if _, _, discoverable := c.DiscoveryPeerFor(model); !discoverable {
				if _, ok := valid[model]; !ok {
					return fmt.Errorf("auth.access.%s.models[%d]: unknown model %q", name, i, model)
				}
			}
		}
	}
	return nil
}

// AccessFor returns the entry limiting the key named who, if it has one.
func (a AuthConfig) AccessFor(who string) (AccessConfig, bool) {
	if who == "" {
		return AccessConfig{}, false
	}
	entry, ok := a.Access[who]
	return entry, ok
}

// AllowsModel reports whether the entry allows a request naming model. The
// model's aliases count as the model, so an alias and its model compare
// equal through cfg. A name a selector or profile pin routes elsewhere must be
// listed as itself: a profile pinning an alias to another model would
// otherwise turn a grant on the model into one on the pin's target.
func (e AccessConfig) AllowsModel(cfg Config, model string) bool {
	real, _ := cfg.RealModelName(model)
	if cfg.reroutes(model) {
		real = ""
	}
	for _, allowed := range e.Models {
		if allowed == "*" || allowed == model {
			return true
		}
		if real != "" {
			if r, _ := cfg.RealModelName(allowed); r == real {
				return true
			}
		}
	}
	return false
}

// reroutes reports whether a selector or a profile pin answers to name, and
// so may send a request for it to a model other than the one it names.
func (c Config) reroutes(name string) bool {
	if _, ok := c.Selectors[name]; ok {
		return true
	}
	for _, profile := range c.Profiles {
		if _, ok := profile.Pins[name]; ok {
			return true
		}
	}
	return false
}
