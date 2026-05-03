// Package preflight checks that the host has every userspace
// command atomos plans to invoke before the build starts. The check
// is centralised so a missing tool produces one actionable error
// listing every tool that is missing, instead of a partial failure
// halfway through the pipeline.
//
// The check runs at the top of `atomos build`. It does NOT run
// inside the engine because cache backends and modules can degrade
// (e.g. missing `btrfs` falls back to the tar cache) and the
// engine's job is to do the work, not to tell the user how to set
// up their machine.
package preflight

import (
	"fmt"
	"os/exec"
	"strings"
)

// Tool names a host-side command atomos invokes. Each Tool carries
// the install hint shown when the binary is missing on PATH.
type Tool struct {
	// Name is the executable basename atomos exec.Command()s.
	Name string
	// Why is the human-readable reason atomos needs it.
	Why string
	// DebianPackage is the apt package providing the binary on
	// Debian / Ubuntu. The error message tells the user how to
	// install only on Debian; other distros (Fedora, Arch) have
	// their own equivalent that the user can map.
	DebianPackage string
}

// BuildTools is the set of host commands atomos invokes during a
// production `atomos build`. Optional tools (btrfs userspace, qemu)
// are checked elsewhere — only the ones every build needs are here.
var BuildTools = []Tool{
	{
		Name:          "unshare",
		Why:           "rootless build sandbox (user / mount / pid namespaces)",
		DebianPackage: "util-linux",
	},
	{
		Name:          "mksquashfs",
		Why:           "compress the rootfs into the read-only squashfs image",
		DebianPackage: "squashfs-tools",
	},
	{
		Name:          "newuidmap",
		Why:           "multi-uid mapping so dpkg postinst chowns succeed without fakeroot",
		DebianPackage: "uidmap",
	},
	{
		Name:          "newgidmap",
		Why:           "multi-gid mapping (companion to newuidmap)",
		DebianPackage: "uidmap",
	},
}

// MissingError lists tools the preflight could not find. Format()
// produces the actionable error message shown to the user.
type MissingError struct {
	Missing []Tool
}

// Error implements error.
func (m *MissingError) Error() string {
	var b strings.Builder
	b.WriteString("preflight: missing required host tools:\n")
	pkgs := map[string]struct{}{}
	for _, t := range m.Missing {
		fmt.Fprintf(&b, "  - %-12s  (%s)\n", t.Name, t.Why)
		pkgs[t.DebianPackage] = struct{}{}
	}
	if len(pkgs) > 0 {
		b.WriteString("\non Debian / Ubuntu, install with:\n  sudo apt install")
		// Stable order: collect, sort, print.
		seen := make([]string, 0, len(pkgs))
		for p := range pkgs {
			seen = append(seen, p)
		}
		// Tiny in-place sort; sort.Strings would pull "sort" for one
		// caller. Fine either way; using the std import here.
		for i := 1; i < len(seen); i++ {
			for j := i; j > 0 && seen[j-1] > seen[j]; j-- {
				seen[j-1], seen[j] = seen[j], seen[j-1]
			}
		}
		for _, p := range seen {
			b.WriteString(" " + p)
		}
		b.WriteByte('\n')
	}
	return b.String()
}

// Check runs every tool through exec.LookPath and returns a
// MissingError listing the failures, or nil when every tool is
// available.
func Check(tools []Tool) error {
	var missing []Tool
	for _, t := range tools {
		if _, err := exec.LookPath(t.Name); err != nil {
			missing = append(missing, t)
		}
	}
	if len(missing) > 0 {
		return &MissingError{Missing: missing}
	}
	return nil
}
