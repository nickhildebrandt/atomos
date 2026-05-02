// Package kernelinstall installs the kernel, systemd, the systemd UKI
// stub, and (when configured) microcode into the rootfs. It is a required
// module: without the kernel and the stub the output stage cannot produce
// a UKI.
package kernelinstall

import (
	"fmt"
	"path/filepath"

	"atomos/internal/modulekit"
	"atomos/internal/modulekit/helpers"

	"os"
)

// ID is the registered module name.
const ID = "kernel-install"

// DefaultPackages is the package list applied when the user supplies no
// explicit list. It is intentionally minimal so users can extend it freely.
var DefaultPackages = []string{
	"linux-image-amd64",
	"systemd",
	"systemd-sysv",
	"systemd-boot-efi",
	"fakeroot",
}

// Config is the typed YAML "with:" block.
type Config struct {
	Packages []string `json:"packages,omitempty"`
}

// Validate implements modulekit.Config.
func (c *Config) Validate() error { return nil }

// Module implements modulekit.Module.
type Module struct{}

// ID returns the module id.
func (Module) ID() string { return ID }

// NewConfig returns a fresh typed config.
func (Module) NewConfig() modulekit.Config { return &Config{} }

// Run installs the configured packages and asserts the kernel and UKI stub
// are present afterwards.
func (Module) Run(ctx modulekit.Context, cfg modulekit.Config) error {
	c := cfg.(*Config)
	pkgs := c.Packages
	if len(pkgs) == 0 {
		pkgs = DefaultPackages
	}
	if err := helpers.AptUpdate(ctx); err != nil {
		return err
	}
	if err := helpers.AptInstall(ctx, pkgs, false); err != nil {
		return err
	}
	rfs := ctx.Rootfs()
	root := rfs.Path()
	matches, err := filepath.Glob(filepath.Join(root, "boot", "vmlinuz-*"))
	if err != nil {
		return err
	}
	if len(matches) == 0 {
		// Some images install a bare /boot/vmlinuz symlink without the
		// versioned filename; accept either.
		if _, err := os.Stat(filepath.Join(root, "boot", "vmlinuz")); err != nil {
			return fmt.Errorf("kernel-install: no /boot/vmlinuz* found after install")
		}
	}
	stub := filepath.Join(root, "usr", "lib", "systemd", "boot", "efi", "linuxx64.efi.stub")
	if _, err := os.Stat(stub); err != nil {
		return fmt.Errorf("kernel-install: UKI stub %s missing (need systemd-boot-efi)", stub)
	}
	return nil
}

func init() { modulekit.Register(Module{}) }
