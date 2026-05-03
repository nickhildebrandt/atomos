package testharness

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"time"

	"atomos/internal/atomostestd"
	"atomos/internal/engine"
	"atomos/internal/progress"
	"atomos/internal/testdproto"
	"atomos/internal/testrunner"
	"atomos/test/qemu/testclient"
)

// Opts controls one `atomos build --test` run.
type Opts struct {
	// ConfigPath is the user's YAML.
	ConfigPath string

	// AtomosVersion is forwarded to engine.BuildAll for the cache
	// key derivation.
	AtomosVersion string

	// Skip is the list of test names to mark as skipped without
	// running. Names that do not match any auto-derived test cause
	// Run to return an error before the build.
	Skip []string

	// Refresh, NoCache, CacheDir mirror the same-named build flags
	// and are forwarded verbatim to engine.BuildAll. Test runs go
	// through the same build pipeline, so every build flag a user
	// could pass to a production build also applies here.
	Refresh  bool
	NoCache  bool
	CacheDir string

	// Log and UI are the same logger / progress UI a production
	// build would use. They are forwarded to engine.BuildAll so
	// `--plain` / `--verbose` behave identically across build and
	// test invocations.
	Log *slog.Logger
	UI  progress.UI

	// QEMUTimeout caps the boot + assertion phase. Zero uses the
	// default of 5 minutes.
	QEMUTimeout time.Duration

	// KeepArtifacts, when true, leaves the augmented YAML and built
	// UKI on disk for debugging instead of cleaning them up.
	KeepArtifacts bool

	// Stdout receives one-line harness progress messages (separate
	// from the engine's UI). Nil means io.Discard.
	Stdout io.Writer
}

// Run is the full `atomos build --test` cycle: augment the user's
// YAML (test artefacts go to a per-run temp directory), build the
// test variant through the wrapped UI, boot QEMU with a virtio-serial
// channel wired to atomos-testd, run every module's auto-derived
// assertions against the daemon as tests on the same UI, and emit a
// single final TestSummary block carrying both build and test
// counters.
//
// The returned Summary is always populated; the error is non-nil
// only for setup failures (missing OVMF / QEMU, build failure, dial
// timeout). When tests run but some fail, Summary.AnyFailed() is
// true and the returned error is testrunner.ErrTestsFailed.
func Run(ctx context.Context, opts Opts) (testrunner.Summary, error) {
	stdout := opts.Stdout
	if stdout == nil {
		stdout = io.Discard
	}
	if opts.UI == nil {
		opts.UI = progress.Discard
	}
	if !atomostestd.Available() {
		return testrunner.Summary{}, atomostestd.ErrUnavailable
	}
	if _, err := exec.LookPath("qemu-system-x86_64"); err != nil {
		return testrunner.Summary{}, fmt.Errorf("testharness: qemu-system-x86_64 not on PATH; install qemu-system-x86 to run `atomos build --test`")
	}
	ovmfCode, err := FindOVMFCode()
	if err != nil {
		return testrunner.Summary{}, fmt.Errorf("testharness: %w; install the OVMF / edk2 firmware package", err)
	}

	scratch, err := os.MkdirTemp("", "atomos-test-")
	if err != nil {
		return testrunner.Summary{}, err
	}
	if !opts.KeepArtifacts {
		defer os.RemoveAll(scratch)
	} else {
		fmt.Fprintf(stdout, "test scratch retained at %s\n", scratch)
	}

	// Test artefacts (UKI, manifests) live in scratch/artifacts;
	// they vanish with scratch on success.
	outputDir := filepath.Join(scratch, "artifacts")
	augmentedPath, err := writeAugmentedYAML(scratch, opts.ConfigPath, outputDir, atomostestd.Binary, testdServiceUnit)
	if err != nil {
		return testrunner.Summary{}, fmt.Errorf("testharness: augment yaml: %w", err)
	}

	// Print the TEST IMAGE notice above the standard build header so
	// the operator immediately sees this run is ephemeral.
	opts.UI.TestBanner()

	mfst, _, err := engine.BuildAll(ctx, engine.Opts{
		ConfigPath:    augmentedPath,
		Refresh:       opts.Refresh,
		NoCache:       opts.NoCache,
		AtomosVersion: opts.AtomosVersion,
		CacheDir:      opts.CacheDir,
		Log:           opts.Log,
		UI:            opts.UI,
	})
	if err != nil {
		return testrunner.Summary{}, fmt.Errorf("testharness: build: %w", err)
	}

	plan, cfg, err := engine.PlanForTest(augmentedPath, opts.AtomosVersion)
	if err != nil {
		return testrunner.Summary{}, fmt.Errorf("testharness: plan: %w", err)
	}
	ukiPath := filepath.Join(cfg.Output.Dir, mfst.Outputs.UKI.Path)

	if bad := testrunner.ValidateSkips(plan, opts.Skip); len(bad) > 0 {
		return testrunner.Summary{}, fmt.Errorf("testharness: --skip names not found: %v", bad)
	}

	sock := filepath.Join(scratch, "testd.sock")
	timeout := opts.QEMUTimeout
	if timeout == 0 {
		timeout = 5 * time.Minute
	}
	qemu, qemuOut, qemuCancel, err := startQEMU(ctx, ukiPath, ovmfCode, scratch, sock, timeout)
	if err != nil {
		return testrunner.Summary{}, fmt.Errorf("testharness: start qemu: %w", err)
	}
	defer func() {
		qemuCancel()
		_ = qemu.Wait()
		if opts.KeepArtifacts {
			fmt.Fprintf(stdout, "QEMU output:\n%s\n", qemuOut.String())
		}
	}()

	// Booting and waiting for the in-VM daemon to answer can take
	// 5–15 s on a cold cache. Render it as a phase so the operator
	// sees a spinner rather than a hung terminal.
	bootStart := time.Now()
	opts.UI.PhaseStart("boot", "Booting test image")
	c, err := testclient.Dial(sock, 60*time.Second)
	if err != nil {
		opts.UI.PhaseError("boot", time.Since(bootStart), err)
		return testrunner.Summary{}, fmt.Errorf("testharness: connect testd: %w (qemu output: %s)", err, qemuOut.String())
	}
	defer c.Close()
	opts.UI.PhaseDone("boot", time.Since(bootStart), "")

	// opts.UI satisfies testrunner.Reporter via its Test* methods,
	// so each assertion renders as a step (blue PASS / red FAIL) in
	// real time on the same UI the build was using.
	summary := testrunner.Run(plan, c, opts.Skip, opts.UI)

	// Test report follows the build report. The build's own Summary
	// (steps run, cache hits, total) was emitted by engine.BuildAll
	// just before tests started; this adds the assertion outcome.
	pass, fail, skip := summary.Counts()
	opts.UI.TestSummary(progress.TestStats{
		Passed:  pass,
		Failed:  fail,
		Skipped: skip,
		Total:   summary.Total,
	})

	// Best-effort shutdown so QEMU exits cleanly under -no-reboot.
	_ = c.Shutdown()

	if summary.AnyFailed() {
		return summary, testrunner.ErrTestsFailed
	}
	return summary, nil
}

// startQEMU launches QEMU in the background with the standard test
// configuration: OVMF firmware, multi-user.target boot, virtio-serial
// daemon channel. Returns the *exec.Cmd, an output buffer, and a
// cancel function to stop it.
func startQEMU(ctx context.Context, ukiPath, ovmfCode, dir, sock string, timeout time.Duration) (*exec.Cmd, *bytes.Buffer, func(), error) {
	varsPath := filepath.Join(dir, "OVMF_VARS.fd")
	if err := CopyOVMFVars(varsPath); err != nil {
		return nil, nil, nil, err
	}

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
		"-device", "virtio-serial-pci,id=vs0",
		"-chardev", "socket,id=testd,path=" + sock + ",server=on,wait=off",
		"-device", "virtserialport,bus=vs0.0,chardev=testd,name=" + testdproto.VirtioSerialName,
	}

	cctx, cancel := context.WithTimeout(ctx, timeout)
	cmd := exec.CommandContext(cctx, "qemu-system-x86_64", args...)
	var out bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &out
	if err := cmd.Start(); err != nil {
		cancel()
		return nil, nil, nil, err
	}
	return cmd, &out, cancel, nil
}

