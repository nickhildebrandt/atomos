//go:build qemu

package qemu

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"atomos/internal/engine"

	"github.com/stretchr/testify/require"
)

// moduleTest is one end-to-end check: build a minimal UKI that runs
// `kernel-install` plus the module under test, drop in a verifier shell
// script and a oneshot systemd unit that runs the script after
// multi-user.target and poweroffs, then boot the result and assert that
// the verifier wrote `ATOMOS_TEST_PASS` to the serial console.
type moduleTest struct {
	// Name is the suite identifier, e.g. "locale". Used as the build's
	// `name:` field and to tag tmp files.
	Name string

	// ExtraSteps are inserted after the implicit kernel-install step.
	// Each entry is a YAML "steps[]" element minus indentation; its
	// `with:` block must be a JSON-serialisable map.
	ExtraSteps []moduleStep

	// BuildSteps, when non-nil, is consulted instead of ExtraSteps and
	// receives the harness's per-test scratch directory. Tests that
	// need to reference host files (e.g. file-copy sources) use it to
	// stage the file under dir and embed the resulting absolute path
	// in the step config.
	BuildSteps func(t *testing.T, dir string) []moduleStep

	// Verify is the body of the /usr/local/bin/atomos-test shell script.
	// It MUST print exactly "ATOMOS_TEST_PASS" to /dev/console on
	// success, or "ATOMOS_TEST_FAIL: <reason>" on failure. The harness
	// asserts on those markers.
	Verify string

	// Cmdline overrides the default kernel cmdline (rw + serial). It is
	// rarely needed; modules that require a non-standard boot flag use
	// it.
	Cmdline []string
}

// moduleStep is one YAML step. With is JSON-serialised inline.
type moduleStep struct {
	ID     string
	Module string
	With   map[string]any
}

// runModuleTest is the shared driver. Each module test calls it with a
// moduleTest description; the harness writes YAML, builds, boots, and
// asserts.
func runModuleTest(t *testing.T, mt moduleTest) {
	t.Helper()
	if testing.Short() {
		t.Skip("module qemu tests build a full image; use -run with -tags qemu without -short")
	}
	if _, err := exec.LookPath("qemu-system-x86_64"); err != nil {
		t.Skip("qemu-system-x86_64 not on PATH")
	}
	ovmfCode, err := FindOVMFCode()
	if err != nil {
		t.Skipf("OVMF firmware not available: %v", err)
	}

	dir := t.TempDir()
	if mt.BuildSteps != nil {
		mt.ExtraSteps = mt.BuildSteps(t, dir)
	}
	scriptPath := filepath.Join(dir, "atomos-test.sh")
	require.NoError(t, os.WriteFile(scriptPath,
		[]byte(verifierWrapper(mt.Verify)), 0o755))

	unitPath := filepath.Join(dir, "atomos-test.service")
	require.NoError(t, os.WriteFile(unitPath, []byte(testServiceUnit), 0o644))

	dropinPath := filepath.Join(dir, "atomos-test.conf")
	require.NoError(t, os.WriteFile(dropinPath, []byte(testDropin), 0o644))

	yaml, err := buildHarnessYAML(mt, dir, scriptPath, unitPath, dropinPath)
	require.NoError(t, err)
	cfgPath := filepath.Join(dir, "atomos.yaml")
	require.NoError(t, os.WriteFile(cfgPath, []byte(yaml), 0o644))
	t.Logf("---- YAML ----\n%s\n----", yaml)

	mfst, _, err := engine.BuildAll(context.Background(), engine.Opts{
		ConfigPath:    cfgPath,
		AtomosVersion: "test",
	})
	require.NoError(t, err)

	ukiPath := filepath.Join(dir, "artifacts", mfst.Outputs.UKI.Path)

	logs := bootAndCapture(t, ukiPath, ovmfCode, dir)
	t.Logf("---- QEMU output (last 6000 chars) ----\n%s\n----", tail(logs, 6000))

	require.NotContains(t, logs, "ATOMOS_TEST_FAIL",
		"verifier reported FAIL for module %q", mt.Name)
	require.Contains(t, logs, "ATOMOS_TEST_PASS",
		"verifier did not report PASS for module %q", mt.Name)
}

// verifierWrapper wraps the user-supplied verify body so the script
// always writes exactly one marker line and then powers the VM down
// immediately. The body is included inline (not in a subshell) so
// calls to `pass` / `fail` mutate the parent shell's state. `fail`
// short-circuits with an immediate marker write + power-down; `pass`
// only sets a flag and lets the body run to completion, after which
// the trailing block prints the PASS marker and powers down.
//
// Power-down is via SysRq `o` (kernel-side immediate poweroff) rather
// than `poweroff -f` because the latter hands control back to systemd
// for the shutdown sequence and then blocks ~90 s waiting for nothing
// in particular before the VM actually halts.
func verifierWrapper(body string) string {
	return `#!/bin/sh
# atomos end-to-end test runner — auto-generated, do not edit.
set +e

shutdown_now() {
    sync
    echo 1 > /proc/sys/kernel/sysrq 2>/dev/null
    echo o > /proc/sysrq-trigger 2>/dev/null
    # If sysrq is unavailable, fall back to plain poweroff.
    /usr/sbin/poweroff -f
    exit 0
}

fail() {
    printf 'ATOMOS_TEST_FAIL: %s\n' "$1" > /dev/console
    shutdown_now
}

ATOMOS_PASSED=0
pass() { ATOMOS_PASSED=1; }

` + body + `

if [ "$ATOMOS_PASSED" = "1" ]; then
    printf 'ATOMOS_TEST_PASS\n' > /dev/console
else
    printf 'ATOMOS_TEST_FAIL: verifier finished without calling pass\n' > /dev/console
fi
shutdown_now
`
}

// testServiceUnit is the oneshot systemd unit that runs the verifier
// after the system reaches multi-user.target. ExecStopPost guarantees
// the machine powers off whether the verifier passed or not.
const testServiceUnit = `[Unit]
Description=atomos end-to-end module test
After=multi-user.target

[Service]
Type=oneshot
StandardOutput=journal+console
StandardError=journal+console
ExecStart=/usr/local/bin/atomos-test
ExecStopPost=/usr/sbin/poweroff -f
`

// testDropin adds a Wants= dependency to multi-user.target so the
// service is scheduled at boot. We use a drop-in instead of placing the
// unit at multi-user.target.wants/ because file-copy cannot create
// symlinks and a regular file in a wants/ directory is not portable.
const testDropin = `[Unit]
Wants=atomos-test.service
`

// buildHarnessYAML assembles the atomos config for one module test. The
// kernel-install step packages are deliberately minimal — just enough
// for systemd to boot and reach multi-user.target. Module-specific
// packages are pulled in by the module's own apt-install during run.
func buildHarnessYAML(mt moduleTest, dir, scriptPath, unitPath, dropinPath string) (string, error) {
	cmdline := mt.Cmdline
	if len(cmdline) == 0 {
		// Pin the boot target to multi-user.target — Debian's default
		// is graphical.target which blocks waiting for a display
		// manager. ttyS0 is listed LAST so /dev/console maps to the
		// serial port QEMU captures (the kernel uses the last
		// `console=` as /dev/console for userspace).
		cmdline = []string{
			"rw",
			"console=tty0",
			"console=ttyS0",
			"systemd.unit=multi-user.target",
			"systemd.log_target=console",
			"systemd.log_level=info",
			// systemd auto-spawns a serial-getty on ttyS0 because of
			// `console=ttyS0`, then waits 90 s for /dev/ttyS0 to
			// "start" before giving up. Masking the unit drops the
			// 90 s pre-multi-user delay.
			"systemd.mask=serial-getty@ttyS0.service",
		}
	}
	cmdlineYAML, err := json.Marshal(cmdline)
	if err != nil {
		return "", err
	}

	var steps strings.Builder
	steps.WriteString(`  - id: kernel
    module: kernel-install
    with:
      packages:
        - linux-image-amd64
        - systemd
        - systemd-sysv
        - systemd-boot-efi
        - fakeroot
`)
	for _, s := range mt.ExtraSteps {
		withJSON, err := json.Marshal(s.With)
		if err != nil {
			return "", err
		}
		fmt.Fprintf(&steps, "  - id: %s\n    module: %s\n    with: %s\n",
			s.ID, s.Module, withJSON)
	}
	// File-copy step that drops the verifier + service unit + drop-in.
	fmt.Fprintf(&steps, `  - id: harness
    module: file-copy
    with:
      entries:
        - src: %s
          dst: /usr/local/bin/atomos-test
          mode: 0o755
        - src: %s
          dst: /etc/systemd/system/atomos-test.service
          mode: 0o644
        - src: %s
          dst: /etc/systemd/system/multi-user.target.d/atomos-test.conf
          mode: 0o644
`, scriptPath, unitPath, dropinPath)

	return fmt.Sprintf(`schema: 1
name: %s
bootstrap:
  source: oci
  image: debian:stable
cache:
  dir: %s
  backend: auto
output:
  dir: %s
  initramfs:
    compression: zstd
    level: 3
  uki:
    cmdline: %s
steps:
%s`,
		mt.Name, cacheDirForTest(),
		filepath.Join(dir, "artifacts"),
		string(cmdlineYAML), steps.String()), nil
}

// bootAndCapture runs qemu-system-x86_64 against the UKI and returns
// the combined serial / stderr output. A 180s timeout protects against
// runaway boots; that is generous because the verifier's poweroff
// usually triggers within ~25 s of QEMU start under KVM.
func bootAndCapture(t *testing.T, ukiPath, ovmfCode, dir string) string {
	t.Helper()
	varsPath := filepath.Join(dir, "OVMF_VARS.fd")
	require.NoError(t, CopyOVMFVars(varsPath))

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
	ctx, cancel := context.WithTimeout(context.Background(), 180*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "qemu-system-x86_64", args...)
	var out bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &out
	_ = cmd.Run() // exit status is ignored; serial markers determine pass/fail
	return out.String()
}
