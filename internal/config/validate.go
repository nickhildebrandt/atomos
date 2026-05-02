package config

import (
	"errors"
	"regexp"
)

// requiredModules names the modules that the engine guarantees are present
// in every build. They are no longer enforced via a "must be in user
// steps" check — applyStepDefaults injects them with safe defaults when
// the user omits them — but the list is still exported so the CLI and
// docs can describe atomos' system-identity guarantees.
var requiredModules = []string{"kernel-install", "hostname"}

// stepIDPattern enforces the kebab-case rule from the spec. A leading
// underscore is permitted so the engine can name its auto-injected steps
// (e.g. "_default-kernel") in a way that cannot collide with user IDs.
var stepIDPattern = regexp.MustCompile(`^[_a-z][a-z0-9-]*$`)

// Validate runs every config-level check that does not require the module
// registry. The caller should subsequently invoke each module's typed
// Validate against its `with:` block via the modulekit.
//
// The `registered` set is the list of every module-id known to the binary;
// references to unknown ids fail validation here so users do not see those
// failures only at run time.
func (c *Config) Validate(registered map[string]bool) error {
	if c == nil {
		return errors.New("config: nil")
	}
	v := &ValidationError{}

	if c.Schema == 0 {
		v.add("schema: required")
	} else if c.Schema != SchemaVersion {
		v.add("schema: version %d not supported (this binary supports %d)", c.Schema, SchemaVersion)
	}
	if c.Name == "" {
		v.add("name: required")
	}

	c.validateBootstrap(v)
	c.validateCache(v)
	c.validateSteps(v, registered)
	return v.errOrNil()
}

func (c *Config) validateBootstrap(v *ValidationError) {
	if c.Bootstrap.Source == "" {
		v.add("bootstrap.source: required")
	} else if c.Bootstrap.Source != "oci" {
		v.add("bootstrap.source: %q not supported (only \"oci\" in v1)", c.Bootstrap.Source)
	}
	if c.Bootstrap.Image == "" {
		v.add("bootstrap.image: required")
	}
	switch c.Bootstrap.Arch {
	case "", "amd64":
		// ok (default applied earlier)
	default:
		v.add("bootstrap.arch: %q not supported (only \"amd64\" in v1)", c.Bootstrap.Arch)
	}
}

func (c *Config) validateCache(v *ValidationError) {
	switch c.Cache.Backend {
	case "", "auto", "tar", "btrfs":
		// ok
	default:
		v.add("cache.backend: %q invalid (one of: auto, tar, btrfs)", c.Cache.Backend)
	}
}

func (c *Config) validateSteps(v *ValidationError, registered map[string]bool) {
	if len(c.Steps) == 0 {
		v.add("steps: required, must list at least the required modules")
	}
	seen := make(map[string]bool, len(c.Steps))
	for i, s := range c.Steps {
		if s.ID == "" {
			v.add("steps[%d].id: required", i)
		} else if !stepIDPattern.MatchString(s.ID) {
			v.add("steps[%d].id: %q must match ^[_a-z][a-z0-9-]*$", i, s.ID)
		} else if seen[s.ID] {
			v.add("steps[%d].id: %q duplicated", i, s.ID)
		} else {
			seen[s.ID] = true
		}
		if s.Module == "" {
			v.add("steps[%d].module: required", i)
		} else if registered != nil && !registered[s.Module] {
			v.add("steps[%d].module: %q not registered", i, s.Module)
		}
	}
}

// RequiredModules returns the modules whose presence atomos guarantees in
// every produced image. The engine auto-injects them when a user config
// omits them; the slice exists so docs and the CLI can enumerate the
// guarantee without reaching into private state.
func RequiredModules() []string {
	out := make([]string, len(requiredModules))
	copy(out, requiredModules)
	return out
}
