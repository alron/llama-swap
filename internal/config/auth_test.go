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
