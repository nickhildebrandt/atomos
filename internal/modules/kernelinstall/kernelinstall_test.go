package kernelinstall

import (
	"path/filepath"
	"strings"
	"testing"

	"atomos/internal/modulekit"
	"atomos/internal/modulekit/mockctx"

	"github.com/stretchr/testify/require"
)

func TestRun_DefaultPackagesPresentInArgv(t *testing.T) {
	c := mockctx.New(t)
	mustWrite(t, c, "var/lib/dpkg/status", []byte("Package: bash\nStatus: install ok installed\n\n"))
	mustWrite(t, c, "boot/vmlinuz-test", []byte("ELF"))
	mustWrite(t, c, "usr/lib/systemd/boot/efi/linuxx64.efi.stub", []byte("PE"))

	require.NoError(t, Module{}.Run(c, &Config{}))

	call, ok := c.Exe.Find("apt-get", "install")
	require.True(t, ok)
	for _, want := range DefaultPackages {
		require.Contains(t, call.Argv, want, "want %s in install argv", want)
	}
}

func TestRun_InjectsDummyInitramfsProvider(t *testing.T) {
	c := mockctx.New(t)
	// The status file must exist before kernel-install runs (it
	// always does in a real Debian rootfs).
	mustWrite(t, c, "var/lib/dpkg/status", []byte("Package: bash\nStatus: install ok installed\n\n"))
	mustWrite(t, c, "boot/vmlinuz-test", []byte("ELF"))
	mustWrite(t, c, "usr/lib/systemd/boot/efi/linuxx64.efi.stub", []byte("PE"))

	require.NoError(t, Module{}.Run(c, &Config{}))

	body, err := c.Rfs.ReadFile("var/lib/dpkg/status")
	require.NoError(t, err)
	s := string(body)
	require.Contains(t, s, "Package: linux-initramfs-tool")
	// The dummy provides every alternative real Debian kernel
	// packages list as the "something will build an initramfs"
	// candidate.
	require.Contains(t, s, "initramfs-tools")
	require.Contains(t, s, "linux-initramfs-tool")
	require.Contains(t, s, "tiny-initramfs")
}

func TestRun_DummyProviderIsIdempotent(t *testing.T) {
	c := mockctx.New(t)
	mustWrite(t, c, "var/lib/dpkg/status", []byte("Package: bash\nStatus: install ok installed\n\n"))
	mustWrite(t, c, "boot/vmlinuz-test", []byte("ELF"))
	mustWrite(t, c, "usr/lib/systemd/boot/efi/linuxx64.efi.stub", []byte("PE"))

	require.NoError(t, Module{}.Run(c, &Config{}))
	require.NoError(t, Module{}.Run(c, &Config{}))

	body, err := c.Rfs.ReadFile("var/lib/dpkg/status")
	require.NoError(t, err)
	require.Equal(t, 1, strings.Count(string(body), "Package: linux-initramfs-tool"),
		"dummy stanza must be inserted exactly once")
}

func TestRun_AssertsKernelExists(t *testing.T) {
	c := mockctx.New(t)
	mustWrite(t, c, "var/lib/dpkg/status", []byte("Package: bash\nStatus: install ok installed\n\n"))
	mustWrite(t, c, "usr/lib/systemd/boot/efi/linuxx64.efi.stub", []byte("PE"))
	err := Module{}.Run(c, &Config{})
	require.Error(t, err)
	require.Contains(t, err.Error(), "no /boot/vmlinuz")
}

func TestRun_AssertsStubExists(t *testing.T) {
	c := mockctx.New(t)
	mustWrite(t, c, "var/lib/dpkg/status", []byte("Package: bash\nStatus: install ok installed\n\n"))
	mustWrite(t, c, "boot/vmlinuz-test", []byte("ELF"))
	err := Module{}.Run(c, &Config{})
	require.Error(t, err)
	require.Contains(t, err.Error(), "stub")
}

func TestRun_UsesFakeroot(t *testing.T) {
	c := mockctx.New(t)
	mustWrite(t, c, "var/lib/dpkg/status", []byte("Package: bash\nStatus: install ok installed\n\n"))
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
	mustWrite(t, c, "var/lib/dpkg/status", []byte("Package: bash\nStatus: install ok installed\n\n"))
	mustWrite(t, c, "boot/vmlinuz-test", []byte("ELF"))
	mustWrite(t, c, "usr/lib/systemd/boot/efi/linuxx64.efi.stub", []byte("PE"))
	require.NoError(t, Module{}.Run(c, &Config{Packages: []string{"only-this"}}))
	call, ok := c.Exe.Find("apt-get", "install")
	require.True(t, ok)
	require.Contains(t, call.Argv, "only-this")
	require.NotContains(t, call.Argv, "linux-image-amd64")
}

func mustWrite(t *testing.T, c *mockctx.Context, path string, body []byte) {
	t.Helper()
	require.NoError(t, c.Rfs.MkdirAll(filepath.Dir(path), 0o755))
	require.NoError(t, c.Rfs.WriteFile(path, body, 0o644))
}

// silence unused import warning when running -coverpkg:
var _ = modulekit.Module(Module{})
