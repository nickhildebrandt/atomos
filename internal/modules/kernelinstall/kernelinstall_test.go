package kernelinstall

import (
	"path/filepath"
	"testing"

	"atomos/internal/modulekit"
	"atomos/internal/modulekit/mockctx"

	"github.com/stretchr/testify/require"
)

func TestRun_DefaultPackagesPresentInArgv(t *testing.T) {
	c := mockctx.New(t)
	// Pre-create kernel + stub so the post-install asserts pass.
	mustWrite(t, c, "boot/vmlinuz-test", []byte("ELF"))
	mustWrite(t, c, "usr/lib/systemd/boot/efi/linuxx64.efi.stub", []byte("PE"))

	require.NoError(t, Module{}.Run(c, &Config{}))

	// Find the apt-get install call that contains the kernel package
	// (the pre-install only contains zstd; the main one contains the
	// rest of DefaultPackages).
	var kernelCall *struct {
		argv []string
	}
	for _, call := range c.Exe.Calls() {
		if len(call.Argv) >= 2 && call.Argv[0] == "apt-get" && call.Argv[1] == "install" {
			for _, a := range call.Argv {
				if a == "linux-image-amd64" {
					kernelCall = &struct{ argv []string }{call.Argv}
				}
			}
		}
	}
	require.NotNil(t, kernelCall, "no install call with linux-image-amd64 found")
	for _, want := range DefaultPackages {
		require.Contains(t, kernelCall.argv, want, "want %s in install argv", want)
	}
}

func TestRun_PreKernelInstallsZstdFirst(t *testing.T) {
	c := mockctx.New(t)
	mustWrite(t, c, "boot/vmlinuz-test", []byte("ELF"))
	mustWrite(t, c, "usr/lib/systemd/boot/efi/linuxx64.efi.stub", []byte("PE"))

	require.NoError(t, Module{}.Run(c, &Config{}))

	calls := c.Exe.Calls()
	var zstdIdx, kernelIdx int = -1, -1
	for i, call := range calls {
		if len(call.Argv) < 2 || call.Argv[0] != "apt-get" || call.Argv[1] != "install" {
			continue
		}
		hasZstd := false
		hasKernel := false
		for _, a := range call.Argv {
			if a == "zstd" {
				hasZstd = true
			}
			if a == "linux-image-amd64" {
				hasKernel = true
			}
		}
		// The pre-install call has zstd but not the kernel.
		if hasZstd && !hasKernel && zstdIdx == -1 {
			zstdIdx = i
		}
		if hasKernel && kernelIdx == -1 {
			kernelIdx = i
		}
	}
	require.NotEqual(t, -1, zstdIdx, "zstd pre-install call missing")
	require.NotEqual(t, -1, kernelIdx, "kernel install call missing")
	require.Less(t, zstdIdx, kernelIdx,
		"zstd must be installed before linux-image-amd64 so update-initramfs uses it")
}

func TestRun_AssertsKernelExists(t *testing.T) {
	c := mockctx.New(t)
	mustWrite(t, c, "usr/lib/systemd/boot/efi/linuxx64.efi.stub", []byte("PE"))
	err := Module{}.Run(c, &Config{})
	require.Error(t, err)
	require.Contains(t, err.Error(), "no /boot/vmlinuz")
}

func TestRun_AssertsStubExists(t *testing.T) {
	c := mockctx.New(t)
	mustWrite(t, c, "boot/vmlinuz-test", []byte("ELF"))
	err := Module{}.Run(c, &Config{})
	require.Error(t, err)
	require.Contains(t, err.Error(), "stub")
}

func TestRun_UsesFakeroot(t *testing.T) {
	c := mockctx.New(t)
	mustWrite(t, c, "boot/vmlinuz-test", []byte("ELF"))
	mustWrite(t, c, "usr/lib/systemd/boot/efi/linuxx64.efi.stub", []byte("PE"))
	require.NoError(t, Module{}.Run(c, &Config{}))
	for _, call := range c.Exe.Calls() {
		if call.Argv[0] == "apt-get" {
			require.True(t, call.Fakeroot, "apt-get must be invoked under fakeroot, argv=%v", call.Argv)
		}
	}
}

func TestRun_CustomPackages(t *testing.T) {
	c := mockctx.New(t)
	mustWrite(t, c, "boot/vmlinuz-test", []byte("ELF"))
	mustWrite(t, c, "usr/lib/systemd/boot/efi/linuxx64.efi.stub", []byte("PE"))
	require.NoError(t, Module{}.Run(c, &Config{Packages: []string{"only-this"}}))

	// Two install calls now: the pre-kernel zstd one and the main
	// custom-packages one. We assert that the main one carries the
	// user's package and never the default kernel image.
	var found bool
	for _, call := range c.Exe.Calls() {
		if len(call.Argv) < 2 || call.Argv[0] != "apt-get" || call.Argv[1] != "install" {
			continue
		}
		for _, a := range call.Argv {
			if a == "only-this" {
				found = true
				require.NotContains(t, call.Argv, "linux-image-amd64")
			}
		}
	}
	require.True(t, found, "main install call must contain only-this")
}

func mustWrite(t *testing.T, c *mockctx.Context, path string, body []byte) {
	t.Helper()
	require.NoError(t, c.Rfs.MkdirAll(filepath.Dir(path), 0o755))
	require.NoError(t, c.Rfs.WriteFile(path, body, 0o644))
}

// silence unused import warning when running -coverpkg:
var _ = modulekit.Module(Module{})
