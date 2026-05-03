// Package timezone sets the system timezone by writing /etc/timezone,
// replacing /etc/localtime with a symlink to the appropriate zoneinfo
// file, and running dpkg-reconfigure tzdata so post-install hooks bake the
// change into the rootfs.
package timezone

import (
	"errors"
	"path/filepath"
	"strings"

	"atomos/internal/modulekit"
	"atomos/internal/modulekit/helpers"
	"atomos/internal/testkit"
)

// ID is the registered module name.
const ID = "timezone"

// Config is the typed YAML "with:" block.
type Config struct {
	Timezone string `json:"timezone"`
}

// Validate implements modulekit.Config.
func (c *Config) Validate() error {
	if c.Timezone == "" {
		return errors.New("timezone: timezone required")
	}
	if filepath.IsAbs(c.Timezone) || strings.HasPrefix(c.Timezone, "/") {
		return errors.New("timezone: must be a zone name (e.g. Europe/Berlin), not a path")
	}
	if strings.Contains(c.Timezone, "..") {
		return errors.New("timezone: zone name may not contain '..'")
	}
	return nil
}

// Module implements modulekit.Module.
type Module struct{}

// ID returns the module id.
func (Module) ID() string { return ID }

// NewConfig returns a fresh typed config.
func (Module) NewConfig() modulekit.Config { return &Config{} }

// Run ensures tzdata is installed, writes the canonical files, and
// reconfigures tzdata.
func (Module) Run(ctx modulekit.Context, cfg modulekit.Config) error {
	c := cfg.(*Config)
	if err := helpers.AptEnsureInstalled(ctx, "tzdata"); err != nil {
		return err
	}
	rfs := ctx.Rootfs()
	if err := helpers.WriteIfChanged(rfs, "etc/timezone", []byte(c.Timezone+"\n"), 0o644); err != nil {
		return err
	}
	target := filepath.ToSlash(filepath.Join("/usr/share/zoneinfo", c.Timezone))
	if err := rfs.Symlink(target, "etc/localtime"); err != nil {
		return err
	}
	return helpers.DpkgReconfigure(ctx, "tzdata")
}

// Tests returns the auto-derived assertions: /etc/timezone holds the
// configured zone, /etc/localtime symlinks to the matching zoneinfo
// file. We deliberately do NOT include a `date +%Z` assertion: the
// expected abbreviation is config-specific (CET/CEST for Berlin,
// EST/EDT for New_York, single-letter codes for some zones) and would
// require a per-zone table to be sound.
func (Module) Tests(cfg modulekit.Config) []testkit.Test {
	c := cfg.(*Config)
	return []testkit.Test{
		testkit.File{
			TestName: "timezone:/etc/timezone",
			Path:     "/etc/timezone",
			Equals:   []byte(c.Timezone + "\n"),
		},
		testkit.Link{
			TestName: "timezone:/etc/localtime",
			Path:     "/etc/localtime",
			Target:   "/usr/share/zoneinfo/" + c.Timezone,
		},
	}
}

func init() { modulekit.Register(Module{}) }
