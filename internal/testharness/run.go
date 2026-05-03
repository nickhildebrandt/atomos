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

	// Wrap the UI so the engine's Header carries the TEST IMAGE
	// indicator, the build's Outputs section is suppressed, and the
	// build Summary is captured (not printed) for inclusion in the
	// final unified TestSummary.
	wrapped := newTestUI(opts.UI)

	mfst, _, err := engine.BuildAll(ctx, engine.Opts{
		ConfigPath:    augmentedPath,
		Refresh:       opts.Refresh,
		NoCache:       opts.NoCache,
		AtomosVersion: opts.AtomosVersion,
		CacheDir:      opts.CacheDir,
		Log:           opts.Log,
		UI:            wrapped,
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

	c, err := testclient.Dial(sock, 60*time.Second)
	if err != nil {
		return testrunner.Summary{}, fmt.Errorf("testharness: connect testd: %w (qemu output: %s)", err, qemuOut.String())
	}
	defer c.Close()

	// The wrapped UI exposes the UI's Test* methods unchanged, so
	// passing it as the runner's Reporter renders each assertion
	// like a step (blue ✓ / red ✗) in real time.
	summary := testrunner.Run(plan, c, opts.Skip, opts.UI)

	// Emit the single final summary block carrying both build and
	// test counters.
	opts.UI.TestSummary(progress.TestStats{
		BuildTotal: wrapped.BuildTotal,
		Hits:       wrapped.Hits,
		Misses:     wrapped.Misses,
		Passed:     summaryCount(summary, summaryPassed),
		Failed:     summaryCount(summary, summaryFailed),
		Skipped:    summaryCount(summary, summarySkipped),
		TestTotal:  summary.Total,
	})

	// Best-effort shutdown so QEMU exits cleanly under -no-reboot.
	_ = c.Shutdown()

	if summary.AnyFailed() {
		return summary, testrunner.ErrTestsFailed
	}
	return summary, nil
}

type summaryKind int

const (
	summaryPassed summaryKind = iota
	summaryFailed
	summarySkipped
)

// summaryCount projects the runner's Summary into the three counters
// the unified TestSummary block consumes.
func summaryCount(s testrunner.Summary, kind summaryKind) int {
	pass, fail, skip := s.Counts()
	switch kind {
	case summaryPassed:
		return pass
	case summaryFailed:
		return fail
	case summarySkipped:
		return skip
	}
	return 0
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

