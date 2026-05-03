package config

import (
	"encoding/json"
	"fmt"
	"strings"
)

// AppliedDefaults is the list of module-id → human-readable summary
// pairs describing every step that applyStepDefaults synthesised
// because the user did not list it. It is exposed so the CLI can
// report which fields are using built-in fallbacks. The returned slice
// is a copy; callers can freely mutate it.
func (c *Config) AppliedDefaults() []string {
	out := make([]string, len(c.appliedDefaults))
	copy(out, c.appliedDefaults)
	return out
}

// applyStepDefaults injects implicit steps for the system-identity
// modules (kernel-install, timezone, keyboard, locale, hostname) when the
// user did not list them. The user's explicit steps are preserved
// verbatim and execute in the order they were written; defaults wrap
// around them so kernel-install runs first and hostname runs last.
//
// This keeps the YAML small in the common case (a config with just `name`
// and an `apt-install` step still produces a working bootable image) and
// makes the "required modules" check redundant: if a required module is
// missing from the user's input, we synthesise it instead of failing.
func (c *Config) applyStepDefaults() {
	have := make(map[string]bool, len(c.Steps))
	for _, s := range c.Steps {
		have[s.Module] = true
	}

	var prepend, postSteps []Step
	var notes []string
	note := func(s string) { notes = append(notes, s) }

	if !have["kernel-install"] {
		// Empty `with` lets the kernel-install module fall through to its
		// own DefaultPackages list.
		prepend = append(prepend, Step{
			ID:     "_default-kernel",
			Module: "kernel-install",
			With:   json.RawMessage(`{}`),
		})
		note("kernel-install: linux-image-amd64 + systemd + UKI stub + fakeroot")
	}

	if !have["timezone"] {
		postSteps = append(postSteps, Step{
			ID:     "_default-timezone",
			Module: "timezone",
			With:   json.RawMessage(`{"timezone":"Etc/UTC"}`),
		})
		note("timezone: Etc/UTC")
	}
	if !have["keyboard"] {
		postSteps = append(postSteps, Step{
			ID:     "_default-keyboard",
			Module: "keyboard",
			With:   json.RawMessage(`{"layout":"us","model":"pc105"}`),
		})
		note("keyboard: layout=us model=pc105")
	}
	if !have["locale"] {
		postSteps = append(postSteps, Step{
			ID:     "_default-locale",
			Module: "locale",
			With:   json.RawMessage(`{"generate":["en_US.UTF-8 UTF-8"],"default":"en_US.UTF-8"}`),
		})
		note("locale: en_US.UTF-8")
	}
	if !have["hostname"] {
		host := SanitizeHostname(c.Name)
		postSteps = append(postSteps, Step{
			ID:     "_default-hostname",
			Module: "hostname",
			With:   json.RawMessage(fmt.Sprintf(`{"hostname":%q}`, host)),
		})
		note(fmt.Sprintf("hostname: %s (derived from name)", host))
	}

	c.appliedDefaults = notes
	if len(prepend) == 0 && len(postSteps) == 0 {
		return
	}
	out := make([]Step, 0, len(prepend)+len(c.Steps)+len(postSteps))
	out = append(out, prepend...)
	out = append(out, c.Steps...)
	out = append(out, postSteps...)
	c.Steps = out
}

// SanitizeHostname converts a build name into a value that satisfies the
// hostname module's RFC 1123 validator. Uppercase letters are
// down-cased, runs of disallowed characters become a single hyphen,
// leading and trailing hyphens are stripped, and the result is truncated
// to 63 bytes. An empty result falls back to "atomos".
func SanitizeHostname(name string) string {
	var b strings.Builder
	prevHyphen := false
	for _, r := range strings.ToLower(name) {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9':
			b.WriteRune(r)
			prevHyphen = false
		case r == '-' || r == '_' || r == ' ' || r == '.':
			if !prevHyphen && b.Len() > 0 {
				b.WriteByte('-')
				prevHyphen = true
			}
		}
	}
	out := strings.Trim(b.String(), "-")
	if len(out) > 63 {
		out = strings.TrimRight(out[:63], "-")
	}
	if out == "" {
		out = "atomos"
	}
	return out
}
