package config

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"gopkg.in/yaml.v3"
)

func TestConfig_Auth(t *testing.T) {
	t.Run("apiKeys is shorthand for basic", func(t *testing.T) {
		cfg, err := LoadConfigFromReader(strings.NewReader("apiKeys: [alpha, beta]\n"))
		assert.NoError(t, err)
		assert.Equal(t, AuthConfig{
			Use:      []string{AuthBasic},
			Settings: AuthSettings{Basic: KeysOf("alpha", "beta")},
		}, cfg.EffectiveAuth())
	})

	t.Run("auth block", func(t *testing.T) {
		t.Setenv("TEST_AUTH_KEY", "from-env")
		cfg, err := LoadConfigFromReader(strings.NewReader(`
auth:
  use: [basic, deny]
  settings:
    basic: ["${env.TEST_AUTH_KEY}", other]
`))
		assert.NoError(t, err)
		a := cfg.EffectiveAuth()
		assert.Equal(t, []string{"basic", "deny"}, a.Use)
		assert.Equal(t, KeysOf("from-env", "other"), a.Settings.Basic)
		assert.True(t, a.Uses(AuthBasic))
	})

	t.Run("no auth allows all", func(t *testing.T) {
		cfg, err := LoadConfigFromReader(strings.NewReader("models: {}\n"))
		assert.NoError(t, err)
		assert.Empty(t, cfg.EffectiveAuth().Use)
	})

	for name, c := range map[string]struct{ yaml, want string }{
		"apiKeys and auth":  {"apiKeys: [a]\nauth:\n  use: [basic]\n  settings:\n    basic: [b]\n", "apiKeys and auth cannot both be set"},
		"unknown handler":   {"auth:\n  use: [oauth]\n", `unknown handler "oauth"`},
		"listed twice":      {"auth:\n  use: [basic, basic]\n  settings:\n    basic: [a]\n", "basic is listed twice"},
		"deny not last":     {"auth:\n  use: [deny, basic]\n  settings:\n    basic: [a]\n", "deny must be last"},
		"basic without key": {"auth:\n  use: [basic]\n", "basic needs at least one key"},
		"key with space":    {"auth:\n  use: [basic]\n  settings:\n    basic: [\"a b\"]\n", "auth.settings.basic[0]: api key cannot contain whitespace"},
		"empty key":         {"auth:\n  use: [basic]\n  settings:\n    basic: [\"\"]\n", "auth.settings.basic[0]: empty api key"},
		// Keys with no handler to check them would allow every request.
		"keys without use":   {"auth:\n  settings:\n    basic: [k1]\n", "keys are set but auth.use is empty"},
		"form keys, no use":  {"auth:\n  use: []\n  settings:\n    form:\n      keys: [k1]\n", "keys are set but auth.use is empty"},
		"misspelled use":     {"auth:\n  uses: [basic]\n  settings:\n    basic: [k1]\n", `unknown setting "uses"`},
		"misspelled access":  {"auth:\n  use: [basic]\n  settings:\n    basic: {alice: k1}\n  acess:\n    alice: {models: [m1]}\n", `unknown setting "acess"`},
		"misspelled setting": {"auth:\n  use: [form]\n  settings:\n    form:\n      keys: [k1]\n      sessionTtl: 60\n", `unknown setting "sessionTtl"`},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := LoadConfigFromReader(strings.NewReader(c.yaml))
			if assert.Error(t, err) {
				assert.Contains(t, err.Error(), c.want)
			}
		})
	}
}

// formAuth returns an auth block using form with key k1 and extra settings
// lines under auth.settings.form.
func formAuth(extra string) string {
	return "auth:\n  use: [form]\n  settings:\n    form:\n      keys: [k1]\n" + extra
}

// TestConfig_FormAuthDefaults pins the seven-day session and thirty-day cap
// when they are left out, and that an explicit 0 keeps its meaning.
func TestConfig_FormAuthDefaults(t *testing.T) {
	cfg, err := LoadConfigFromReader(strings.NewReader(formAuth("")))
	assert.NoError(t, err)
	form := cfg.EffectiveAuth().Settings.Form
	assert.True(t, cfg.EffectiveAuth().Uses(AuthForm))
	assert.Equal(t, DefaultSessionTTL, form.EffectiveSessionTTL())
	assert.Equal(t, DefaultSessionMaxLifetime, form.EffectiveSessionMaxLifetime())

	// sessionTTL 0 is the longest session browsers reliably keep, and
	// sessionMaxLifetime 0 means no cap rather than the default.
	cfg, err = LoadConfigFromReader(strings.NewReader(formAuth("      sessionTTL: 0\n      sessionMaxLifetime: 0\n")))
	assert.NoError(t, err)
	form = cfg.EffectiveAuth().Settings.Form
	assert.Equal(t, MaxSessionTTL, form.EffectiveSessionTTL())
	assert.Equal(t, 0, form.EffectiveSessionMaxLifetime())
	assert.Less(t, MaxSessionTTL, 400*24*60*60, "MaxSessionTTL must be inside the 400 days browsers keep a cookie")

	secret := strings.Repeat("s", MinSessionSecretLength)
	cfg, err = LoadConfigFromReader(strings.NewReader(formAuth("      sessionSecret: " + secret + "\n")))
	assert.NoError(t, err)
	assert.Equal(t, secret, cfg.EffectiveAuth().Settings.Form.SessionSecret)
}

// TestConfig_FormAuthRejected covers form settings that cannot work, and
// form listed alongside basic, which would let a browser's cached Basic login
// keep it logged in after logging out of the form.
func TestConfig_FormAuthRejected(t *testing.T) {
	for name, c := range map[string]struct{ yaml, want string }{
		"with basic":                          {"auth:\n  use: [basic, form]\n  settings:\n    basic: [k1]\n    form:\n      keys: [k1]\n", "form and basic cannot both be listed"},
		"with basic, form first":              {"auth:\n  use: [form, basic]\n  settings:\n    basic: [k1]\n    form:\n      keys: [k1]\n", "form and basic cannot both be listed"},
		"without keys":                        {"auth:\n  use: [form]\n", "form needs at least one key"},
		"key with whitespace":                 {"auth:\n  use: [form]\n  settings:\n    form:\n      keys: [\"k1\\n\"]\n", "auth.settings.form.keys[0]: api key cannot contain whitespace"},
		"negative sessionTTL":                 {formAuth("      sessionTTL: -1\n"), "sessionTTL must be >= 0"},
		"negative sessionMaxLifetime":         {formAuth("      sessionMaxLifetime: -1\n"), "sessionMaxLifetime must be >= 0"},
		"sessionTTL past the ceiling":         {formAuth("      sessionTTL: 17280001\n      sessionMaxLifetime: 0\n"), "sessionTTL must be at most 17280000 (200 days)"},
		"sessionTTL 0 under the default cap":  {formAuth("      sessionTTL: 0\n"), "sessionMaxLifetime (2592000, the default) is shorter than sessionTTL (0, the maximum of 17280000)"},
		"sessionMaxLifetime past the ceiling": {formAuth("      sessionMaxLifetime: 9300000000\n"), "sessionMaxLifetime must be at most"},
		"cap shorter than sessionTTL":         {formAuth("      sessionTTL: 7200\n      sessionMaxLifetime: 3600\n"), "shorter than sessionTTL"},
		"short sessionSecret":                 {formAuth("      sessionSecret: too-short\n"), "at least 32 characters"},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := LoadConfigFromReader(strings.NewReader(c.yaml))
			if assert.Error(t, err) {
				assert.Contains(t, err.Error(), c.want)
			}
		})
	}

	// Settings of a handler not in use are ignored, even when they would not
	// pass on their own.
	_, err := LoadConfigFromReader(strings.NewReader("auth:\n  use: [basic]\n  settings:\n    basic: [k1]\n    form:\n      sessionTTL: -1\n"))
	assert.NoError(t, err)
}

// TestConfig_NamedKeys pins the two ways to write a key list: a plain list
// of anonymous keys, or a map of names to keys, whose names auth handlers
// report as identities.
func TestConfig_NamedKeys(t *testing.T) {
	cfg, err := LoadConfigFromReader(strings.NewReader("auth:\n  use: [basic]\n  settings:\n    basic:\n      admin: one\n      alice: two\n"))
	assert.NoError(t, err)
	assert.ElementsMatch(t, Keys{{Name: "admin", Value: "one"}, {Name: "alice", Value: "two"}}, cfg.EffectiveAuth().Settings.Basic)
	assert.Equal(t, map[string]bool{"admin": true, "alice": true}, cfg.EffectiveAuth().Settings.Basic.Names())

	// Written back the same way, so config dumps show what was configured.
	for _, keys := range []Keys{KeysOf("one", "two"), {{Name: "admin", Value: "one"}}} {
		out, err := yaml.Marshal(keys)
		assert.NoError(t, err)
		var back Keys
		assert.NoError(t, yaml.Unmarshal(out, &back))
		assert.Equal(t, keys, back, "round trip of\n%s", out)
	}

	for name, c := range map[string]struct{ yaml, want string }{
		"same key twice":    {"auth:\n  use: [basic]\n  settings:\n    basic:\n      admin: one\n      alice: one\n", "the same key is listed twice"},
		"name with a space": {"auth:\n  use: [basic]\n  settings:\n    basic:\n      \"al ice\": one\n", "key name cannot contain whitespace"},
		"not a list or map": {"auth:\n  use: [basic]\n  settings:\n    basic: one\n", "a list of keys or a map of names to keys"},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := LoadConfigFromReader(strings.NewReader(c.yaml))
			if assert.Error(t, err) {
				assert.Contains(t, err.Error(), c.want)
			}
		})
	}
}

// accessConfig returns a config with models m1 (alias m1-alias) and m2, a
// selector, a peer, named basic keys admin and alice, and accessYAML under
// auth.
func accessConfig(accessYAML string) string {
	return `
models:
  m1:
    cmd: echo ${PORT}
    aliases: [m1-alias]
  m2:
    cmd: echo ${PORT}
selectors:
  fast:
    strategy: warm
    targets: [m1, m2]
peers:
  remote:
    proxy: http://10.0.0.5:8080
    models: [big]
auth:
  use: [basic]
  settings:
    basic:
      admin: one
      alice: two
` + accessYAML
}

func TestConfig_Access(t *testing.T) {
	cfg, err := LoadConfigFromReader(strings.NewReader(accessConfig("  access:\n    alice:\n      models: [m1, fast, remote/big]\n")))
	if !assert.NoError(t, err) {
		return
	}
	a := cfg.EffectiveAuth()
	entry, limited := a.AccessFor("alice")
	assert.True(t, limited)
	_, adminLimited := a.AccessFor("admin")
	assert.False(t, adminLimited, "a key without an entry has full access")
	_, anonLimited := a.AccessFor("")
	assert.False(t, anonLimited, "an unnamed key has full access")

	for model, want := range map[string]bool{"m1": true, "m1-alias": true, "fast": true, "remote/big": true, "m2": false, "": false} {
		assert.Equal(t, want, entry.AllowsModel(cfg, model), "AllowsModel(%q)", model)
	}
	assert.True(t, AccessConfig{Models: []string{"*"}}.AllowsModel(cfg, "m2"))

	for name, c := range map[string]struct{ yaml, want string }{
		"unknown name":  {accessConfig("  access:\n    alcie:\n      models: [m1]\n"), `no key named "alcie" in auth.settings.basic`},
		"no models":     {accessConfig("  access:\n    alice:\n      models: []\n"), "list at least one model"},
		"unknown model": {accessConfig("  access:\n    alice:\n      models: [m3]\n"), `unknown model "m3"`},
		"unnamed keys":  {"apiKeys: [one]\nauth:\n  access:\n    alice:\n      models: [m1]\n", "apiKeys and auth cannot both be set"},
		"no handler":    {"auth:\n  access:\n    alice:\n      models: [m1]\n", "auth.use is empty"},
		"deny only":     {"auth:\n  use: [deny]\n  access:\n    alice:\n      models: [m1]\n", "needs auth.use basic or form"},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := LoadConfigFromReader(strings.NewReader(c.yaml))
			if assert.Error(t, err) {
				assert.Contains(t, err.Error(), c.want)
			}
		})
	}
}

func TestConfig_AuthThrottle(t *testing.T) {
	cfg, err := LoadConfigFromReader(strings.NewReader("apiKeys: [k1]\nauth:\n  throttle:\n    failures: 5\n"))
	if assert.NoError(t, err, "auth.throttle may sit beside apiKeys") {
		th := cfg.EffectiveAuth().Throttle
		assert.Equal(t, 5, th.Failures)
		assert.Equal(t, DefaultThrottleWindow, th.EffectiveWindow())
		assert.Equal(t, DefaultThrottleDelay, th.EffectiveDelay())
	}

	cfg, err = LoadConfigFromReader(strings.NewReader("apiKeys: [k1]\n"))
	assert.NoError(t, err)
	assert.Equal(t, 0, cfg.EffectiveAuth().Throttle.Failures, "the throttle is off by default")

	for name, c := range map[string]struct{ yaml, want string }{
		"negative failures": {"apiKeys: [k1]\nauth:\n  throttle:\n    failures: -1\n", "failures must be >= 0"},
		"window too long":   {"apiKeys: [k1]\nauth:\n  throttle:\n    failures: 5\n    window: 86401\n", "window must be between 1 and 86400"},
		"delay too long":    {"apiKeys: [k1]\nauth:\n  throttle:\n    failures: 5\n    delay: 61\n", "delay must be between 1 and 60"},
		"negative delay":    {"apiKeys: [k1]\nauth:\n  throttle:\n    failures: 5\n    delay: -1\n", "delay must be between 1 and 60"},
		"misspelled":        {"apiKeys: [k1]\nauth:\n  throttle:\n    failure: 5\n", `unknown setting "failure"`},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := LoadConfigFromReader(strings.NewReader(c.yaml))
			if assert.Error(t, err) {
				assert.Contains(t, err.Error(), c.want)
			}
		})
	}
}
