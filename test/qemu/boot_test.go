//go:build qemu

// Package qemu_test is the smoke test that exercises the entire atomos
// pipeline end-to-end and then boots the produced UKI under OVMF in QEMU.
// It is gated behind the `qemu` build tag because it requires
// qemu-system-x86_64 and OVMF firmware to be installed on the host.
package qemu

import (
	"bytes"
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"atomos/internal/engine"
	"atomos/internal/executor"
	"atomos/internal/initramfs"
	_ "atomos/internal/modules/all"
	"atomos/internal/testharness"

	"github.com/stretchr/testify/require"
)

// strconvAtoi and initramfsBuild are tiny aliases so the helper above
// can be defined alongside TestMain without ordering issues.
var (
	strconvAtoi    = strconv.Atoi
	initramfsBuild = initramfs.Build
)

// TestMain hands control to the namespace helpers when the test binary
// is re-execed with one of the executor's sentinels; otherwise the
// helper invocation would run the entire test suite again under the
// namespace, recursively.
func TestMain(m *testing.M) {
	if len(os.Args) >= 2 {
		switch os.Args[1] {
		case executor.HelperSentinel:
			executor.RunNamespaceHelper(os.Args[2:])
			return
		case executor.PackInitramfsSentinel:
			runPackInitramfs(os.Args[2:])
			return
		}
	}
	os.Exit(m.Run())
}

// runPackInitramfs mirrors cmd/atomos/main.go's handler. We can't
// import that file (it is package main); copying the small helper is
// less invasive than splitting it into a separately importable
// subpackage just for tests.
func runPackInitramfs(args []string) {
	if len(args) != 3 {
		os.Stderr.WriteString("test pack-initramfs: usage: <rootfs> <dst> <level>\n")
		os.Exit(2)
	}
	level, err := strconvAtoi(args[2])
	if err != nil {
		os.Stderr.WriteString("test pack-initramfs: bad level: " + err.Error() + "\n")
		os.Exit(2)
	}
	if err := initramfsBuild(args[0], args[1], level); err != nil {
		os.Stderr.WriteString("test pack-initramfs: " + err.Error() + "\n")
		os.Exit(1)
	}
}

// TestUKIBootsUnderQEMU is the load-bearing acceptance test. It builds a
// minimal image with serial-console + auto-poweroff, hands the resulting
// .efi straight to `qemu-system-x86_64 -kernel` (OVMF picks it up via
// QemuKernelLoaderFsDxe — no FAT staging required), and asserts that
// systemd reaches our hostname and powers the machine off cleanly.
func TestUKIBootsUnderQEMU(t *testing.T) {
	if _, err := exec.LookPath("qemu-system-x86_64"); err != nil {
		t.Skip("qemu-system-x86_64 not on PATH")
	}
	ovmfCode, err := testharness.FindOVMFCode()
	if err != nil {
		t.Skipf("OVMF firmware not available: %v", err)
	}

	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "atomos.yaml")
	require.NoError(t, os.WriteFile(cfgPath, []byte(testYAML(dir)), 0o644))

	mfst, _, err := engine.BuildAll(context.Background(), engine.Opts{
		ConfigPath:    cfgPath,
		AtomosVersion: "test",
	})
	require.NoError(t, err)

	ukiPath := filepath.Join(dir, "artifacts", mfst.Outputs.UKI.Path)
	t.Logf("built UKI at %s (%d bytes)", ukiPath, mustSize(t, ukiPath))

	varsPath := filepath.Join(dir, "OVMF_VARS.fd")
	require.NoError(t, testharness.CopyOVMFVars(varsPath))

	// QEMU command line. -display none plus -monitor none means stdio is
	// available exclusively for the serial console; otherwise QEMU
	// refuses to bind multiple character devices to stdio.
	args := []string{
		"-machine", "q35,accel=kvm:tcg",
		"-cpu", "host",
		"-m", "2G",
		"-drive", "if=pflash,format=raw,readonly=on,file=" + ovmfCode,
		"-drive", "if=pflash,format=raw,file=" + varsPath,
		"-kernel", ukiPath,
		"-display", "none",
		"-monitor", "none",
		"-serial", "stdio",
		"-no-reboot",
	}
	t.Logf("qemu argv: %v", args)

	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "qemu-system-x86_64", args...)
	var out bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &out
	runErr := cmd.Run()
	logs := out.String()
	t.Logf("---- QEMU output (last 4000 chars) ----\n%s\n----", tail(logs, 4000))

	// Acceptance:
	// 1. systemd boot line is visible
	// 2. our hostname is visible (systemd writes "Hostname set to <X>")
	// 3. the machine reached the poweroff target (clean shutdown)
	require.Contains(t, logs, "systemd[1]:", "no systemd boot line found")
	require.Contains(t, logs, "Hostname set to <minimal>", "hostname not set as expected")
	require.Contains(t, logs, "Reached target poweroff.target", "no clean poweroff")

	// QEMU returning a non-zero status when it powers off is benign on
	// some kernels; the log assertions above are what determines pass/fail.
	if runErr != nil {
		t.Logf("qemu exit: %v", runErr)
	}
}

func testYAML(dir string) string {
	return `schema: 1
name: minimal

bootstrap:
  source: oci
  image: debian:stable

cache:
  dir: ` + cacheDirForTest() + `
  backend: auto

output:
  dir: ` + filepath.Join(dir, "artifacts") + `
  initramfs:
    compression: zstd
    level: 3
  uki:
    cmdline: [rw, console=ttyS0, console=tty0, systemd.unit=poweroff.target]

steps:
  - id: kernel
    module: kernel-install
    with:
      packages:
        - linux-image-amd64
        - systemd
        - systemd-sysv
        - systemd-boot-efi
        - fakeroot

  - id: host
    module: hostname
    with:
      hostname: minimal
`
}

// cacheDirForTest returns ~/.cache/atomos when the user's home directory
// is known and absolute. Falling through to /tmp would work but defeats
// the purpose of the test (which exercises the same cache the manual
// `atomos build` populates so the OCI image does not need to be pulled
// twice in a row).
func cacheDirForTest() string {
	if h, err := os.UserHomeDir(); err == nil && h != "" {
		return filepath.Join(h, ".cache", "atomos")
	}
	return filepath.Join(os.TempDir(), "atomos-cache")
}

func mustSize(t *testing.T, p string) int64 {
	t.Helper()
	st, err := os.Stat(p)
	require.NoError(t, err)
	return st.Size()
}

func tail(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return "…" + strings.TrimSpace(s[len(s)-n:])
}
