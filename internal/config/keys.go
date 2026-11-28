package config

import (
	"fmt"
	"strings"

	"gopkg.in/yaml.v3"
)

// Key is an API key, with a name when the config gives it one. The name is
// the identity auth handlers report for the key, which auth.access can limit;
// an unnamed key has full access.
type Key struct {
	Name  string
	Value string
}

// Keys is a list of API keys. The config writes it either as a list of keys
// or as a map of names to keys:
//
//	basic: [sk-one, sk-two]
//	basic: {admin: sk-one, alice: sk-two}
type Keys []Key

// KeysOf returns unnamed keys for values, such as the apiKeys list.
func KeysOf(values ...string) Keys {
	keys := make(Keys, len(values))
	for i, v := range values {
		keys[i] = Key{Value: v}
	}
	return keys
}

// Values returns the keys themselves.
func (k Keys) Values() []string {
	values := make([]string, len(k))
	for i, key := range k {
		values[i] = key.Value
	}
	return values
}

// Names returns the names of the named keys.
func (k Keys) Names() map[string]bool {
	names := make(map[string]bool)
	for _, key := range k {
		if key.Name != "" {
			names[key.Name] = true
		}
	}
	return names
}

func (k *Keys) UnmarshalYAML(node *yaml.Node) error {
	switch node.Kind {
	case yaml.SequenceNode:
		var values []string
		if err := node.Decode(&values); err != nil {
			return err
		}
		*k = KeysOf(values...)
	case yaml.MappingNode:
		keys := make(Keys, 0, len(node.Content)/2)
		for i := 0; i+1 < len(node.Content); i += 2 {
			var name, value string
			if err := node.Content[i].Decode(&name); err != nil {
				return err
			}
			if err := node.Content[i+1].Decode(&value); err != nil {
				return fmt.Errorf("key %q: %w", name, err)
			}
			keys = append(keys, Key{Name: name, Value: value})
		}
		*k = keys
	case yaml.ScalarNode:
		if node.Tag != "!!null" {
			return fmt.Errorf("line %d: keys must be a list of keys or a map of names to keys", node.Line)
		}
		*k = nil
	default:
		return fmt.Errorf("line %d: keys must be a list of keys or a map of names to keys", node.Line)
	}
	return nil
}

// MarshalYAML writes the keys back the way the config can: a list when none
// is named, a map otherwise.
func (k Keys) MarshalYAML() (any, error) {
	if len(k.Names()) == 0 {
		return k.Values(), nil
	}
	m := &yaml.Node{Kind: yaml.MappingNode}
	for _, key := range k {
		m.Content = append(m.Content,
			&yaml.Node{Kind: yaml.ScalarNode, Value: key.Name},
			&yaml.Node{Kind: yaml.ScalarNode, Value: key.Value})
	}
	return m, nil
}

// validateKeys checks a list of API keys. Env macros are already substituted.
// The same key twice would make it ambiguous which name a request had.
func validateKeys(field string, keys Keys) error {
	seen := make(map[string]bool, len(keys))
	for i, key := range keys {
		at := fmt.Sprintf("%s[%d]", field, i)
		if key.Name != "" {
			at = field + "." + key.Name
		}
		if key.Value == "" {
			return fmt.Errorf("%s: empty api key", at)
		}
		if strings.ContainsAny(key.Value, " \t\r\n") {
			return fmt.Errorf("%s: api key cannot contain whitespace", at)
		}
		if strings.ContainsAny(key.Name, " \t\r\n") {
			return fmt.Errorf("%s: key name cannot contain whitespace", at)
		}
		if seen[key.Value] {
			return fmt.Errorf("%s: the same key is listed twice", at)
		}
		seen[key.Value] = true
	}
	if len(keys.Names()) > 0 {
		for i, key := range keys {
			if key.Name == "" {
				return fmt.Errorf("%s[%d]: key has no name; name every key or none", field, i)
			}
		}
	}
	return nil
}
