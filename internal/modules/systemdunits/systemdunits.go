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
	"atomos/internal/testkit"
)

// ID is the registered module name.
const ID = "systemd-units"

// Unit describes a unit file to install. The body comes from one of:
//
//   - Src: a host-side path; the file is run through atomos'
//     templating helper before being written.
//   - Contents: an inline string, taken as-is.
//
// Exactly one of Src or Contents must be set. The Contents path is
// what higher-level modules (systemd-service, systemd-timer) use
// when they compose into systemd-units — they generate the unit body
// in Go and hand it to this module pre-rendered.
type Unit struct {
	// Name is the on-rootfs unit filename, e.g. "atomos-testd.service".
	// Must include the .service / .timer / .target / … suffix.
	Name string `json:"name"`
	// Src is a host-side path to the unit file. It is processed
	// through Go text/template before being written.
	Src string `json:"src,omitempty"`
	// Contents is the inline unit body, written verbatim. Used by
	// composers that generate units in code rather than reading them
	// off disk; the templating step is skipped.
	Contents string `json:"contents,omitempty"`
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
		if u.Src == "" && u.Contents == "" {
			return fmt.Errorf("systemd-units: units[%d] (%q): one of src or contents required", i, u.Name)
		}
		if u.Src != "" && u.Contents != "" {
			return fmt.Errorf("systemd-units: units[%d] (%q): src and contents are mutually exclusive", i, u.Name)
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
		body, err := unitBody(u, ctx.Vars())
		if err != nil {
			return fmt.Errorf("systemd-units: %s: %w", u.Name, err)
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

// AuxInputs hashes the body of every unit so the cache key changes
// when a body edit happens without a corresponding YAML change. For
// `Src`-based units that means the file's content; for `Contents`-
// based units the inline string is hashed as-is.
func (Module) AuxInputs(cfg modulekit.Config) ([]modulekit.InputDigest, error) {
	c := cfg.(*Config)
	out := make([]modulekit.InputDigest, 0, len(c.Units))
	for _, u := range c.Units {
		var d, name string
		if u.Src != "" {
			h, err := helpers.FileDigest(u.Src)
			if err != nil {
				return nil, fmt.Errorf("systemd-units: digest %s: %w", u.Src, err)
			}
			d = h
			name = u.Src + "→" + u.Name
		} else {
			d = "sha256:" + helpers.HashString(u.Contents)
			name = "inline→" + u.Name
		}
		out = append(out, modulekit.InputDigest{Name: name, Digest: d})
	}
	return out, nil
}

// unitBody returns the bytes that go into /etc/systemd/system/<name>.
// Contents-bearing units bypass templating; src-bearing units are
// rendered through the standard helper.
func unitBody(u Unit, vars map[string]string) ([]byte, error) {
	if u.Contents != "" {
		return []byte(u.Contents), nil
	}
	return helpers.RenderTemplate(u.Src, vars)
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

// Tests returns assertions that:
//
//   - each installed unit's file exists at /etc/systemd/system/<name>
//     with the rendered content,
//   - each unit installed with Enable=true is reported `enabled` by
//     systemctl is-enabled,
//   - each name in the explicit Enable / Disable / Mask lists has the
//     matching state.
//
// We do NOT assert that enabled units are currently active: a unit
// installed with Enable=true still runs only when its WantedBy/After
// graph fires, and image authors may legitimately enable a unit they
// expect to start later (oneshot timer payload, etc.). Use a manual
// `tests` step to assert is-active when that is the intent.
func (Module) Tests(cfg modulekit.Config) []testkit.Test {
	c := cfg.(*Config)
	out := []testkit.Test{}
	for _, u := range c.Units {
		body, err := unitBody(u, nil)
		if err != nil {
			// Defer to a test failure rather than panicking during
			// plan walk; matches file-copy's behaviour.
			out = append(out, failingTest{
				name: "systemd-units:file/" + u.Name,
				err:  err,
			})
		} else {
			out = append(out, testkit.File{
				TestName: "systemd-units:file/" + u.Name,
				Path:     "/etc/systemd/system/" + u.Name,
				Equals:   body,
			})
		}
		if u.Enable {
			out = append(out, isEnabledTest("systemd-units:enabled/"+u.Name, u.Name, "enabled"))
		}
	}
	for _, name := range c.Enable {
		out = append(out, isEnabledTest("systemd-units:enabled/"+name, name, "enabled"))
	}
	for _, name := range c.Disable {
		out = append(out, isEnabledTest("systemd-units:disabled/"+name, name, "disabled"))
	}
	for _, name := range c.Mask {
		out = append(out, isEnabledTest("systemd-units:masked/"+name, name, "masked"))
	}
	return out
}

// isEnabledTest builds a `systemctl is-enabled <name>` assertion. The
// command exits 0 for "enabled" / "alias" / "static" / "indirect" and
// non-zero for "disabled" / "masked", so we cannot rely on exit code
// alone — we assert on the trimmed stdout instead.
func isEnabledTest(testName, unit, want string) testkit.Test {
	return testkit.Command{
		TestName:     testName,
		Argv:         []string{"systemctl", "is-enabled", unit},
		IgnoreExit:   true,
		StdoutEquals: want,
	}
}

// failingTest is the same defer-failure shim file-copy uses. Inlined
// here so the systemd-units module has no test-time dependency on
// another module.
type failingTest struct {
	name string
	err  error
}

func (f failingTest) Name() string             { return f.name }
func (f failingTest) Run(testkit.Client) error { return f.err }

func init() { modulekit.Register(Module{}) }
