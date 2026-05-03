// Package systemdtimer is the high-level "I want this to run on a
// schedule" module. It generates a `.timer` unit and composes onto
// systemd-units to install + enable it.
//
// A timer triggers a service. atomos does not auto-create the target
// service — define one with the systemd-service module (or by
// dropping a unit through systemd-units) and reference it from the
// timer's `unit` field. Decoupling timer and service this way is
// what lets you compose them independently: the timer is one
// schedule, the service is one operation, the YAML wires them up.
//
// Like systemd-service, this module is a Composer; its Run() is a
// no-op and the actual install happens in the composed
// systemd-units sub-step. Test inheritance is automatic.
package systemdtimer

import (
	"errors"
	"fmt"
	"strings"

	"atomos/internal/modulekit"
	"atomos/internal/testkit"
)

// ID is the registered module name.
const ID = "systemd-timer"

// Config is the typed YAML "with:" block.
type Config struct {
	// Name is the unit filename (without `.timer`). Defaults to the
	// step's id.
	Name string `json:"name,omitempty"`

	// Description is mapped to systemd's `Description=`.
	Description string `json:"description,omitempty"`

	// Unit is the service the timer activates. If empty, systemd
	// defaults to `<timer-name>.service`. We surface the field so
	// timer and service names can differ when the user wants them
	// to.
	Unit string `json:"unit,omitempty"`

	// OnCalendar is a systemd OnCalendar= expression
	// (`hourly`, `daily`, `*:0/15`, etc.). At least one of
	// OnCalendar / OnBootSec / OnUnitActiveSec must be set.
	OnCalendar string `json:"onCalendar,omitempty"`
	// OnBootSec is the delay after boot before first activation
	// (e.g. "5min").
	OnBootSec string `json:"onBootSec,omitempty"`
	// OnUnitActiveSec is the delay between successive activations
	// after the unit was last active (e.g. "1h").
	OnUnitActiveSec string `json:"onUnitActiveSec,omitempty"`

	// Persistent makes systemd run the unit immediately on next
	// boot if a calendar event was missed (e.g. machine off when
	// the cron-style time fired).
	Persistent bool `json:"persistent,omitempty"`

	// WantedBy controls install symlinks; defaults to
	// `timers.target`. Almost no one needs to change this.
	WantedBy []string `json:"wantedBy,omitempty"`

	// Enable mirrors `systemctl enable`. Defaults to true.
	Enable *bool `json:"enable,omitempty"`
}

// Validate implements modulekit.Config.
func (c *Config) Validate() error {
	if strings.TrimSpace(c.OnCalendar) == "" &&
		strings.TrimSpace(c.OnBootSec) == "" &&
		strings.TrimSpace(c.OnUnitActiveSec) == "" {
		return errors.New("systemd-timer: at least one of onCalendar, onBootSec, onUnitActiveSec is required")
	}
	if c.Name != "" && strings.ContainsAny(c.Name, "/ \t") {
		return fmt.Errorf("systemd-timer: name %q must not contain whitespace or slashes", c.Name)
	}
	return nil
}

func (c *Config) enabled() bool {
	if c.Enable == nil {
		return true
	}
	return *c.Enable
}

// timerName returns the unit filename ending in `.timer`.
func timerName(stepID string, c *Config) string {
	base := c.Name
	if base == "" {
		base = stepID
	}
	if !strings.HasSuffix(base, ".timer") {
		base += ".timer"
	}
	return base
}

// Module implements modulekit.Module + modulekit.Composer.
type Module struct{}

func (Module) ID() string                                            { return ID }
func (Module) NewConfig() modulekit.Config                           { return &Config{} }
func (Module) Run(modulekit.Context, modulekit.Config) error         { return nil }

// Compose returns the systemd-units sub-step that installs the
// generated `.timer` body.
func (Module) Compose(stepID string, cfg modulekit.Config) ([]modulekit.ComposedStep, error) {
	c := cfg.(*Config)
	name := timerName(stepID, c)
	body := generateTimerBody(c)
	return []modulekit.ComposedStep{{
		ID:     "unit",
		Module: "systemd-units",
		With: map[string]any{
			"units": []map[string]any{{
				"name":     name,
				"contents": body,
				"enable":   c.enabled(),
			}},
		},
	}}, nil
}

// Tests asserts the schedule directives the user requested are
// actually in the generated body. Lower-level checks (file exists,
// is-enabled) come from the composed systemd-units sub-step
// automatically — no duplication needed here.
func (Module) Tests(cfg modulekit.Config) []testkit.Test {
	c := cfg.(*Config)
	body := generateTimerBody(c)
	out := []testkit.Test{}
	if c.OnCalendar != "" {
		if !strings.Contains(body, "OnCalendar="+c.OnCalendar) {
			out = append(out, failingTest{
				name: "systemd-timer:onCalendar",
				err:  fmt.Errorf("generated body missing OnCalendar=%s", c.OnCalendar),
			})
		}
	}
	if c.OnBootSec != "" {
		if !strings.Contains(body, "OnBootSec="+c.OnBootSec) {
			out = append(out, failingTest{
				name: "systemd-timer:onBootSec",
				err:  fmt.Errorf("generated body missing OnBootSec=%s", c.OnBootSec),
			})
		}
	}
	return out
}

// generateTimerBody renders a `.timer` unit from cfg. Deterministic.
func generateTimerBody(c *Config) string {
	var b strings.Builder

	b.WriteString("[Unit]\n")
	if c.Description != "" {
		fmt.Fprintf(&b, "Description=%s\n", c.Description)
	}

	b.WriteString("\n[Timer]\n")
	if c.Unit != "" {
		fmt.Fprintf(&b, "Unit=%s\n", c.Unit)
	}
	if c.OnCalendar != "" {
		fmt.Fprintf(&b, "OnCalendar=%s\n", c.OnCalendar)
	}
	if c.OnBootSec != "" {
		fmt.Fprintf(&b, "OnBootSec=%s\n", c.OnBootSec)
	}
	if c.OnUnitActiveSec != "" {
		fmt.Fprintf(&b, "OnUnitActiveSec=%s\n", c.OnUnitActiveSec)
	}
	if c.Persistent {
		b.WriteString("Persistent=true\n")
	}

	b.WriteString("\n[Install]\n")
	wantedBy := c.WantedBy
	if wantedBy == nil {
		wantedBy = []string{"timers.target"}
	}
	for _, w := range wantedBy {
		fmt.Fprintf(&b, "WantedBy=%s\n", w)
	}
	return b.String()
}

type failingTest struct {
	name string
	err  error
}

func (f failingTest) Name() string             { return f.name }
func (f failingTest) Run(testkit.Client) error { return f.err }

func init() { modulekit.Register(Module{}) }
