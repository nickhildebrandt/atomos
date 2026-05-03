// Package systemdunits manages systemd unit files inside the rootfs:
// installing new units from host-side files (rendered through atomos'
// templating helper), and toggling the enabled / disabled / masked
// state of any unit known to the system.
//
// The module exists for two reasons. First, the test harness needs to
// install a small Go daemon as a systemd service inside the test image.
// Second, real images frequently want to disable services that come
// pre-enabled (e.g. apt-daily.timer) or enable ones that ship disabled
// (e.g. systemd-networkd). Both scenarios are routine enough to deserve
// a typed module instead of ad-hoc file-copy + post-install scripts.
//
// State changes use `systemctl enable/disable/mask` inside the build
// chroot. systemctl in offline mode (no PID 1) only manipulates
// symlinks under /etc/systemd/system, which is exactly what we want.
package systemdunits

import (
	"errors"
	"fmt"
	"path/filepath"

	"atomos/internal/modulekit"
	"atomos/internal/modulekit/helpers"
)

// ID is the registered module name.
const ID = "systemd-units"

// Unit describes a unit file to install. The host-side `Src` path is
// rendered through atomos' templating helper before being written to
// /etc/systemd/system/<Name>; today the data set is always empty, but
// the templating step is wired in so future builds with global
// variables work without changing this module.
type Unit struct {
	// Name is the on-rootfs unit filename, e.g. "atomos-testd.service".
	// Must include the .service / .timer / .target / … suffix.
	Name string `json:"name"`
	// Src is a host-side path to the unit file. It is processed
	// through Go text/template before being written.
	Src string `json:"src"`
	// Enable mirrors `systemctl enable <Name>` after the file is in
	// place. Defaults to false; users that just want to drop a unit
	// without enabling it leave this off.
	Enable bool `json:"enable,omitempty"`
}

// Config is the typed YAML "with:" block.
type Config struct {
	// Units installs new unit files from host paths.
	Units []Unit `json:"units,omitempty"`
	// Enable runs `systemctl enable` for unit names that already exist
	// in the rootfs (typically because their package is installed).
	Enable []string `json:"enable,omitempty"`
	// Disable runs `systemctl disable` for the named units.
	Disable []string `json:"disable,omitempty"`
	// Mask runs `systemctl mask` for the named units (replaces the
	// unit with a symlink to /dev/null so it cannot be started).
	Mask []string `json:"mask,omitempty"`
}

// Validate implements modulekit.Config.
func (c *Config) Validate() error {
	if len(c.Units) == 0 && len(c.Enable) == 0 && len(c.Disable) == 0 && len(c.Mask) == 0 {
		return errors.New("systemd-units: at least one of units, enable, disable, or mask is required")
	}
	seen := map[string]bool{}
	for i, u := range c.Units {
		if u.Name == "" {
			return fmt.Errorf("systemd-units: units[%d].name required", i)
		}
		if filepath.Base(u.Name) != u.Name {
			return fmt.Errorf("systemd-units: units[%d].name must not contain a path separator", i)
		}
		if u.Src == "" {
			return fmt.Errorf("systemd-units: units[%d].src required", i)
		}
		if seen[u.Name] {
			return fmt.Errorf("systemd-units: duplicate unit %q", u.Name)
		}
		seen[u.Name] = true
	}
	for _, name := range c.Enable {
		if name == "" {
			return errors.New("systemd-units: enable contains empty name")
		}
	}
	for _, name := range c.Disable {
		if name == "" {
			return errors.New("systemd-units: disable contains empty name")
		}
	}
	for _, name := range c.Mask {
		if name == "" {
			return errors.New("systemd-units: mask contains empty name")
		}
	}
	return nil
}

// Module implements modulekit.Module.
type Module struct{}

// ID returns the module id.
func (Module) ID() string { return ID }

// NewConfig returns a fresh typed config.
func (Module) NewConfig() modulekit.Config { return &Config{} }

// Run installs each unit, then applies the enable / disable / mask
// state changes. Order matters: install before enable, and apply mask
// last so a freshly-enabled unit can be re-masked deliberately.
func (Module) Run(ctx modulekit.Context, cfg modulekit.Config) error {
	c := cfg.(*Config)
	rfs := ctx.Rootfs()

	for _, u := range c.Units {
		body, err := helpers.RenderTemplate(u.Src, ctx.Vars())
		if err != nil {
			return fmt.Errorf("systemd-units: render %s: %w", u.Name, err)
		}
		dst := filepath.ToSlash(filepath.Join("etc/systemd/system", u.Name))
		if err := helpers.WriteIfChanged(rfs, dst, body, 0o644); err != nil {
			return fmt.Errorf("systemd-units: write %s: %w", u.Name, err)
		}
		if u.Enable {
			if err := systemctl(ctx, "enable", u.Name); err != nil {
				return fmt.Errorf("systemd-units: enable %s: %w", u.Name, err)
			}
		}
	}
	for _, name := range c.Enable {
		if err := systemctl(ctx, "enable", name); err != nil {
			return fmt.Errorf("systemd-units: enable %s: %w", name, err)
		}
	}
	for _, name := range c.Disable {
		if err := systemctl(ctx, "disable", name); err != nil {
			return fmt.Errorf("systemd-units: disable %s: %w", name, err)
		}
	}
	for _, name := range c.Mask {
		if err := systemctl(ctx, "mask", name); err != nil {
			return fmt.Errorf("systemd-units: mask %s: %w", name, err)
		}
	}
	return nil
}

// AuxInputs hashes every host-side unit file referenced by Units so
// the cache key changes when an edit changes a unit body without a
// corresponding YAML change.
func (Module) AuxInputs(cfg modulekit.Config) ([]modulekit.InputDigest, error) {
	c := cfg.(*Config)
	out := make([]modulekit.InputDigest, 0, len(c.Units))
	for _, u := range c.Units {
		d, err := helpers.FileDigest(u.Src)
		if err != nil {
			return nil, fmt.Errorf("systemd-units: digest %s: %w", u.Src, err)
		}
		out = append(out, modulekit.InputDigest{Name: u.Src + "→" + u.Name, Digest: d})
	}
	return out, nil
}

// systemctl spawns systemctl <op> <unit> in the chroot. The chroot
// has no PID 1, so systemctl runs in offline mode and only manipulates
// the unit symlinks under /etc/systemd/system — exactly the scope of
// changes this module is responsible for.
func systemctl(ctx modulekit.Context, op, unit string) error {
	return ctx.Exec().RunFakeroot(
		[]string{"systemctl", op, unit},
		modulekit.RunOptions{Env: env()},
	)
}

func env() map[string]string {
	return map[string]string{
		"PATH":            "/usr/sbin:/usr/bin:/sbin:/bin",
		"DEBIAN_FRONTEND": "noninteractive",
	}
}

func init() { modulekit.Register(Module{}) }
