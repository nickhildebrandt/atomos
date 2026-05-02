package config

import (
	"errors"
	"regexp"
)

// requiredModules names the modules that every config must include. This is
// the canonical list referenced in the design spec; it is intentionally
// short and load-bearing.
var requiredModules = []string{"kernel-install", "hostname"}

// stepIDPattern enforces the kebab-case rule from the spec.
var stepIDPattern = regexp.MustCompile(`^[a-z][a-z0-9-]*$`)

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

	// Required-modules check: surfaces alongside other issues so users see
	// every problem on one validation run, not one at a time.
	if err := c.checkRequiredModules(); err != nil {
		var miss *MissingRequiredModulesError
		if errors.As(err, &miss) {
			// Wrap into a single combined error so users still see other
			// validation issues. The required-modules error is preserved as
			// a structured Issues entry; tests that need to detect it can
			// also call checkRequiredModules directly.
			v.Issues = append(v.Issues, miss.Error())
		}
	}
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
			v.add("steps[%d].id: %q must match ^[a-z][a-z0-9-]*$", i, s.ID)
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

// checkRequiredModules enforces the spec's mandatory module list. It is
// exposed as its own method so tests (and a future `atomos lint` command)
// can call it without the wider Validate ceremony.
func (c *Config) checkRequiredModules() error {
	present := make(map[string]bool, len(c.Steps))
	for _, s := range c.Steps {
		present[s.Module] = true
	}
	var missing []string
	for _, m := range requiredModules {
		if !present[m] {
			missing = append(missing, m)
		}
	}
	if len(missing) > 0 {
		return &MissingRequiredModulesError{Missing: missing}
	}
	return nil
}

// RequiredModules is the package-level accessor for tests and any consumer
// that wants to enumerate the mandatory module list. It is intentionally a
// function (not a slice) so callers cannot mutate the canonical list.
func RequiredModules() []string {
	out := make([]string, len(requiredModules))
	copy(out, requiredModules)
	return out
}
