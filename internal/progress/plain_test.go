package progress

import (
	"bytes"
	"errors"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func newPlain(t *testing.T) (*Plain, *bytes.Buffer) {
	t.Helper()
	var buf bytes.Buffer
	log := slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug}))
	return NewPlain(log, &buf), &buf
}

func TestPlain_Header(t *testing.T) {
	p, buf := newPlain(t)
	p.Header("client", "debian@sha256:1", "btrfs", HeaderBuild)
	require.Contains(t, buf.String(), `msg="build start"`)
	require.Contains(t, buf.String(), "name=client")
	require.Contains(t, buf.String(), "cache=btrfs")
}

func TestPlain_Defaults(t *testing.T) {
	p, buf := newPlain(t)
	p.Defaults([]string{"timezone: UTC", "keyboard: us"})
	out := buf.String()
	require.Equal(t, 2, strings.Count(out, "default applied"))
}

func TestPlain_StepLifecycle(t *testing.T) {
	p, buf := newPlain(t)
	p.StepStart("kernel", "kernel-install")
	p.StepHit("kernel", "kernel-install", 200*time.Millisecond)
	p.StepDone("kernel", "kernel-install", time.Second)
	p.StepError("host", "hostname", time.Second, errors.New("boom"))
	out := buf.String()
	require.Contains(t, out, "step start")
	require.Contains(t, out, "step cache hit")
	require.Contains(t, out, "step done")
	require.Contains(t, out, "step failed")
	require.Contains(t, out, "boom")
}

func TestPlain_PhaseLifecycle(t *testing.T) {
	p, buf := newPlain(t)
	p.PhaseStart("squashfs", "Building squashfs")
	p.PhaseDone("squashfs", time.Second, "300 MiB · zstd-15")
	p.PhaseError("uki", time.Second, errors.New("oops"))
	out := buf.String()
	require.Contains(t, out, "phase start")
	require.Contains(t, out, "phase done")
	require.Contains(t, out, "300 MiB")
	require.Contains(t, out, "phase failed")
	require.Contains(t, out, "oops")
}

func TestPlain_PhaseDone_NoInfo(t *testing.T) {
	p, buf := newPlain(t)
	p.PhaseDone("uki", time.Second, "")
	out := buf.String()
	require.Contains(t, out, "phase done")
	require.NotContains(t, out, "info=")
}

func TestPlain_CommandOutput_Plain(t *testing.T) {
	p, buf := newPlain(t)
	p.CommandOutput("kernel", "Setting up linux-image-amd64", slog.LevelInfo)
	out := buf.String()
	require.Contains(t, out, "Setting up linux-image-amd64")
	require.Contains(t, out, "step=kernel")
}

func TestPlain_CommandOutput_VerbosePassthrough(t *testing.T) {
	p, buf := newPlain(t)
	p.Verbose = true
	p.CommandOutput("kernel", "Setting up linux-image-amd64", slog.LevelInfo)
	out := buf.String()
	require.Contains(t, out, "[kernel] Setting up linux-image-amd64")
	// Verbose mode bypasses slog so there is no level=, msg= etc.
	require.NotContains(t, out, `msg="Setting up linux-image-amd64"`)
}

func TestPlain_OutputsAndSummary(t *testing.T) {
	p, buf := newPlain(t)
	p.Outputs("./artifacts/img.efi", "sha256:abc")
	p.Summary(2*time.Second, 3, 1)
	out := buf.String()
	require.Contains(t, out, "artifact")
	require.Contains(t, out, "img.efi")
	require.Contains(t, out, "build complete")
	require.Contains(t, out, "hits=3")
}

func TestPlain_InfoWarn(t *testing.T) {
	p, buf := newPlain(t)
	p.Info("hello", "key", "val")
	p.Warn("something")
	out := buf.String()
	require.Contains(t, out, "hello")
	require.Contains(t, out, "key=val")
	require.Contains(t, out, "level=WARN")
}

func TestPlain_StepError_DumpsBufferedLines(t *testing.T) {
	p, buf := newPlain(t)
	p.StepStart("kernel", "kernel-install")
	p.CommandOutput("kernel", "first line", slog.LevelInfo)
	p.CommandOutput("kernel", "second line", slog.LevelInfo)
	p.StepError("kernel", "kernel-install", time.Second, errors.New("boom"))
	out := buf.String()
	require.Contains(t, out, "--- output of kernel")
	require.Contains(t, out, "  first line")
	require.Contains(t, out, "  second line")
	require.Contains(t, out, "step failed")
}

func TestPlain_StepDone_DropsBufferedLines(t *testing.T) {
	p, buf := newPlain(t)
	p.StepStart("kernel", "kernel-install")
	p.CommandOutput("kernel", "first line", slog.LevelInfo)
	p.StepDone("kernel", "kernel-install", time.Second)
	// A subsequent StepError on a different id must not see the cleared buffer.
	p.StepError("kernel", "kernel-install", time.Second, errors.New("oops"))
	out := buf.String()
	require.NotContains(t, out, "--- output of kernel")
}

func TestPlain_StepError_VerboseSkipsDump(t *testing.T) {
	p, buf := newPlain(t)
	p.Verbose = true
	p.StepStart("kernel", "kernel-install")
	p.CommandOutput("kernel", "verbose line", slog.LevelInfo)
	p.StepError("kernel", "kernel-install", time.Second, errors.New("boom"))
	out := buf.String()
	// Verbose already printed the line verbatim once; no second dump.
	require.NotContains(t, out, "--- output of kernel")
	require.Equal(t, 1, strings.Count(out, "[kernel] verbose line"))
}

func TestPlain_PhaseError_DumpsBufferedLines(t *testing.T) {
	p, buf := newPlain(t)
	p.PhaseStart("squashfs", "Building squashfs")
	p.CommandOutput("squashfs", "Parallel mksquashfs: Using 16 processors", slog.LevelInfo)
	p.PhaseError("squashfs", time.Second, errors.New("disk full"))
	out := buf.String()
	require.Contains(t, out, "--- output of squashfs")
	require.Contains(t, out, "  Parallel mksquashfs")
	require.Contains(t, out, "phase failed")
}

