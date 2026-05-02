// Package aptinstall installs an arbitrary set of Debian packages into the
// rootfs by invoking apt-get inside the build chroot.
package aptinstall

import (
	"errors"

	"atomos/internal/modulekit"
	"atomos/internal/modulekit/helpers"
)

// ID is the registered module name.
const ID = "apt-install"

// Config is the typed YAML "with:" block.
type Config struct {
	Packages   []string `json:"packages"`
	Recommends bool     `json:"recommends,omitempty"`
}

// Validate implements modulekit.Config.
func (c *Config) Validate() error {
	if len(c.Packages) == 0 {
		return errors.New("apt-install: packages required")
	}
	return nil
}

// Module implements modulekit.Module.
type Module struct{}

// ID returns the module id.
func (Module) ID() string { return ID }

// NewConfig returns a fresh typed config.
func (Module) NewConfig() modulekit.Config { return &Config{} }

// Run installs the configured packages.
func (Module) Run(ctx modulekit.Context, cfg modulekit.Config) error {
	c := cfg.(*Config)
	if err := helpers.AptUpdate(ctx); err != nil {
		return err
	}
	return helpers.AptInstall(ctx, c.Packages, c.Recommends)
}

func init() { modulekit.Register(Module{}) }
