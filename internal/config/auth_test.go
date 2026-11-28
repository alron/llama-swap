package config

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestConfig_Auth(t *testing.T) {
	t.Run("apiKeys is shorthand for basic", func(t *testing.T) {
		cfg, err := LoadConfigFromReader(strings.NewReader("apiKeys: [alpha, beta]\n"))
		assert.NoError(t, err)
		assert.Equal(t, AuthConfig{
			Use:      []string{AuthBasic},
			Settings: AuthSettings{Basic: []string{"alpha", "beta"}},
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
		assert.Equal(t, []string{"from-env", "other"}, a.Settings.Basic)
		assert.True(t, a.Uses(AuthBasic))
	})

	t.Run("no auth allows all", func(t *testing.T) {
		cfg, err := LoadConfigFromReader(strings.NewReader("auth:\n  settings:\n    basic: [unused]\n"))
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
