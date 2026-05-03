// Package hostname implements the required `hostname` module. It writes
// /etc/hostname and ensures /etc/hosts contains both a localhost line and a
// 127.0.1.1 line for the configured name (matching what Debian's installer
// produces).
package hostname

import (
	"errors"
	"regexp"

	"atomos/internal/modulekit"
	"atomos/internal/modulekit/helpers"
	"atomos/internal/testkit"
)

// ID is the registered module name.
const ID = "hostname"

// rfc1123 enforces the section-2.1 rules: 1–63 chars, lowercase letters,
// digits, hyphens, neither leading nor trailing hyphen.
var rfc1123 = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

// Config is the typed YAML "with:" block for this module.
type Config struct {
	Hostname string `json:"hostname"`
}

// Validate implements modulekit.Config.
func (c *Config) Validate() error {
	if c.Hostname == "" {
		return errors.New("hostname: hostname required")
	}
	if !rfc1123.MatchString(c.Hostname) {
		return errors.New("hostname: invalid hostname (RFC 1123: 1–63 chars, lowercase letters, digits, hyphens, no leading/trailing hyphen)")
	}
	return nil
}

// Module implements modulekit.Module.
type Module struct{}

// ID returns the module id.
func (Module) ID() string { return ID }

// NewConfig returns a fresh typed config.
func (Module) NewConfig() modulekit.Config { return &Config{} }

// Run writes /etc/hostname and ensures the /etc/hosts entries exist.
func (Module) Run(ctx modulekit.Context, cfg modulekit.Config) error {
	c := cfg.(*Config)
	rfs := ctx.Rootfs()
	if err := helpers.WriteIfChanged(rfs, "etc/hostname", []byte(c.Hostname+"\n"), 0o644); err != nil {
		return err
	}
	if err := helpers.EnsureLine(rfs, "etc/hosts", "127.0.0.1\tlocalhost", 0o644); err != nil {
		return err
	}
	return helpers.EnsureLine(rfs, "etc/hosts", "127.0.1.1\t"+c.Hostname, 0o644)
}

// Tests returns the auto-derived assertions for this module: the
// configured hostname must appear in /etc/hostname, the running
// system's `hostname` command must report it, and /etc/hosts must
// contain both the localhost line and the 127.0.1.1 alias.
func (Module) Tests(cfg modulekit.Config) []testkit.Test {
	c := cfg.(*Config)
	return []testkit.Test{
		testkit.File{
			TestName: "hostname:/etc/hostname",
			Path:     "/etc/hostname",
			Equals:   []byte(c.Hostname + "\n"),
		},
		testkit.File{
			TestName: "hostname:/etc/hosts/loopback",
			Path:     "/etc/hosts",
			Contains: "127.0.0.1\tlocalhost",
		},
		testkit.File{
			TestName: "hostname:/etc/hosts/alias",
			Path:     "/etc/hosts",
			Contains: "127.0.1.1\t" + c.Hostname,
		},
		testkit.Command{
			TestName:     "hostname:running",
			Argv:         []string{"hostname"},
			StdoutEquals: c.Hostname,
		},
	}
}

func init() { modulekit.Register(Module{}) }
