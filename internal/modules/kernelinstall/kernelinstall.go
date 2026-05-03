// Package kernelinstall installs the kernel, systemd, the systemd UKI
// stub, and (when configured) microcode/firmware into the rootfs. Before
// invoking apt it ensures the contrib + non-free-firmware components are
// enabled so packages like firmware-linux and amd64-microcode are
// reachable; modern Debian moved firmware blobs out of `main`, and the
// official OCI image only enables `main` by default.
//
// kernel-install is required for every build because the output stage
// cannot assemble a UKI without a kernel and the systemd-boot stub.
package kernelinstall

import (
	"fmt"
	"path/filepath"
	"strings"

	"atomos/internal/modulekit"
	"atomos/internal/modulekit/helpers"

	"os"
)

// ID is the registered module name.
const ID = "kernel-install"

// DefaultPackages is the package list applied when the user supplies no
// explicit list. It is intentionally minimal so users can extend it freely.
//
// `kmod` is required at runtime by atomos-init: it is pulled in for
// modprobe/insmod userspace tooling fallback if our finit_module path
// hits a quirky kernel. systemd already depends on it but we list it
// explicitly so the dependency is visible.
//
// `zstd` lands in the runtime image so users have it available for
// general compression; it is also installed *before* the kernel via a
// separate apt step (see Run) so initramfs-tools' update-initramfs
// trigger picks it up instead of falling back to gzip.
var DefaultPackages = []string{
	"linux-image-amd64",
	"systemd",
	"systemd-sysv",
	"systemd-boot-efi",
	"fakeroot",
	"kmod",
	"zstd",
}

// preKernelPackages are installed in their own apt-get step before the
// main kernel package list. The only entry today is `zstd`: when
// `linux-image-amd64` is set up, dpkg fires
// /etc/kernel/postinst.d/initramfs-tools, which runs `update-initramfs`,
// which looks for `zstd` on PATH to compress the generated
// /boot/initrd.img-* file. Without zstd present the script logs
//
//	W: No zstd in /usr/bin:/sbin:/bin, using gzip
//
// and falls back to gzip — wasting space in the squashfs we are about
// to build (gzipped initrd is bigger than the zstd one). Splitting
// the install guarantees `zstd` is staged on disk before the postinst
// trigger runs.
var preKernelPackages = []string{"zstd"}

// extraComponents are the apt components added by ensureNonFreeFirmware.
// They unlock firmware/microcode packages without changing what is in
// `main` or `non-free` (full).
var extraComponents = []string{"contrib", "non-free-firmware"}

// Config is the typed YAML "with:" block.
type Config struct {
	// Packages overrides DefaultPackages when non-empty.
	Packages []string `json:"packages,omitempty"`
	// EnableNonFreeFirmware controls whether the module adds contrib +
	// non-free-firmware to apt sources. Defaults to true; set to false for
	// strictly main-only images.
	EnableNonFreeFirmware *bool `json:"enableNonFreeFirmware,omitempty"`
}

// Validate implements modulekit.Config.
func (c *Config) Validate() error { return nil }

// EnableNonFree returns the user's choice, defaulting to true.
func (c *Config) EnableNonFree() bool {
	if c.EnableNonFreeFirmware == nil {
		return true
	}
	return *c.EnableNonFreeFirmware
}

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

	if c.EnableNonFree() {
		if err := ensureNonFreeFirmware(ctx); err != nil {
			return fmt.Errorf("kernel-install: enable non-free-firmware: %w", err)
		}
	}

	if err := helpers.AptUpdate(ctx); err != nil {
		return err
	}
	// Pre-install packages that the kernel postinst expects on PATH.
	// Right now only `zstd`; see preKernelPackages for the rationale.
	// Installing them as their own dpkg run guarantees the binaries
	// are on disk before the kernel package's postinst trigger runs
	// update-initramfs.
	if err := helpers.AptInstall(ctx, preKernelPackages, false); err != nil {
		return fmt.Errorf("kernel-install: pre-install %v: %w", preKernelPackages, err)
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

// ensureNonFreeFirmware adds contrib + non-free-firmware to every
// `Components:` line in the rootfs's apt sources. It handles both the
// modern deb822 format (/etc/apt/sources.list.d/debian.sources, which the
// official Debian OCI image uses) and the legacy /etc/apt/sources.list.
// Files that already include the components are left untouched.
func ensureNonFreeFirmware(ctx modulekit.Context) error {
	rfs := ctx.Rootfs()
	type src struct {
		path     string
		modifier func([]byte, []string) []byte
	}
	candidates := []src{
		{"etc/apt/sources.list.d/debian.sources", addComponentsDeb822},
		{"etc/apt/sources.list", addComponentsLegacy},
	}
	touched := false
	for _, s := range candidates {
		data, err := rfs.ReadFile(s.path)
		if err != nil {
			continue
		}
		modified := s.modifier(data, extraComponents)
		if string(modified) != string(data) {
			if err := rfs.WriteFile(s.path, modified, 0o644); err != nil {
				return err
			}
		}
		touched = true
	}
	if !touched {
		// No sources file at all is suspicious but not fatal; apt will
		// raise its own error if the package list is empty.
		ctx.Log().Warn("no apt sources found in rootfs; skipping component enablement")
	}
	return nil
}

// addComponentsDeb822 adds the requested components to every
// `Components:` line in a deb822-format sources file. Order is preserved
// and components already present are not duplicated.
func addComponentsDeb822(data []byte, extras []string) []byte {
	lines := strings.Split(string(data), "\n")
	for i, line := range lines {
		trim := strings.TrimSpace(line)
		if !strings.HasPrefix(trim, "Components:") {
			continue
		}
		// Preserve any leading whitespace so deb822 indentation rules
		// (continuation lines must start with whitespace) keep working.
		indent := line[:len(line)-len(strings.TrimLeft(line, " \t"))]
		rest := strings.TrimSpace(strings.TrimPrefix(trim, "Components:"))
		existing := strings.Fields(rest)
		seen := make(map[string]bool, len(existing))
		for _, e := range existing {
			seen[e] = true
		}
		for _, e := range extras {
			if !seen[e] {
				existing = append(existing, e)
			}
		}
		lines[i] = indent + "Components: " + strings.Join(existing, " ")
	}
	return []byte(strings.Join(lines, "\n"))
}

// addComponentsLegacy adds the requested components to every `deb …`
// line in a one-line-per-source legacy sources.list file. Comments and
// blank lines pass through unchanged.
func addComponentsLegacy(data []byte, extras []string) []byte {
	lines := strings.Split(string(data), "\n")
	for i, line := range lines {
		trim := strings.TrimSpace(line)
		if trim == "" || strings.HasPrefix(trim, "#") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 4 || (fields[0] != "deb" && fields[0] != "deb-src") {
			continue
		}
		// Layout: deb [options] URL suite component1 component2 ...
		// Find where components start: first field after URL that does
		// not begin with '['.
		urlIdx := 1
		for urlIdx < len(fields) && strings.HasPrefix(fields[urlIdx], "[") {
			// options can span multiple bracketed fields; advance until ]
			for urlIdx < len(fields) && !strings.HasSuffix(fields[urlIdx], "]") {
				urlIdx++
			}
			urlIdx++
		}
		// fields[urlIdx] = URL, fields[urlIdx+1] = suite, rest = components
		compStart := urlIdx + 2
		if compStart >= len(fields) {
			continue
		}
		components := append([]string(nil), fields[compStart:]...)
		seen := make(map[string]bool, len(components))
		for _, c := range components {
			seen[c] = true
		}
		for _, e := range extras {
			if !seen[e] {
				components = append(components, e)
			}
		}
		fields = append(fields[:compStart], components...)
		lines[i] = strings.Join(fields, " ")
	}
	return []byte(strings.Join(lines, "\n"))
}

func init() { modulekit.Register(Module{}) }
