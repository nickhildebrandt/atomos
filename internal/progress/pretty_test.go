package progress

import (
	"bytes"
	"errors"
	"log/slog"
	"os"
	"testing"
	"time"

	"github.com/pterm/pterm"
	"github.com/stretchr/testify/require"
)

// Pretty's output goes through pterm which talks directly to stdout
// via package-level state. We swap pterm's writers to a buffer for
// these tests so assertions stay deterministic.
func newPrettyWithBuffer(t *testing.T) (*Pretty, *bytes.Buffer) {
	t.Helper()
	var buf bytes.Buffer
	pterm.SetDefaultOutput(&buf)
	t.Cleanup(func() { pterm.SetDefaultOutput(os.Stdout) })
	return NewPretty(&buf), &buf
}

func TestPretty_Header_RendersBoxAndKeys(t *testing.T) {
	p, buf := newPrettyWithBuffer(t)
	p.Header("client", "debian@sha256:1", "btrfs", HeaderBuild)
	out := buf.String()
	require.Contains(t, out, "atomos build")
	require.Contains(t, out, "client")
	require.Contains(t, out, "debian@sha256:1")
	require.Contains(t, out, "btrfs")
}

func TestPretty_Defaults_NilIsNoOp(t *testing.T) {
	p, buf := newPrettyWithBuffer(t)
	p.Defaults(nil)
	require.Empty(t, buf.String())
}

func TestPretty_Defaults_RendersList(t *testing.T) {
	p, buf := newPrettyWithBuffer(t)
	p.Defaults([]string{"timezone: UTC"})
	require.Contains(t, buf.String(), "timezone: UTC")
}

func TestPretty_PhaseDoneCarriesInfo(t *testing.T) {
	p, _ := newPrettyWithBuffer(t)
	p.PhaseStart("squashfs", "Compressing rootfs")
	// PhaseStart starts a spinner. PhaseDone Should not panic.
	p.PhaseDone("squashfs", time.Second, "300 MiB · zstd-15")
}

func TestPretty_PhaseError_NoSpinner(t *testing.T) {
	p, _ := newPrettyWithBuffer(t)
	p.PhaseError("squashfs", time.Second, errors.New("nope"))
}

func TestPretty_StepLifecycle_NoPanic(t *testing.T) {
	p, _ := newPrettyWithBuffer(t)
	p.StepStart("kernel", "kernel-install")
	p.StepHit("kernel", "kernel-install", time.Millisecond*100)
	p.StepStart("host", "hostname")
	p.StepDone("host", "hostname", time.Second)
	p.StepStart("oops", "thing")
	p.StepError("oops", "thing", time.Second, errors.New("err"))
}

func TestPretty_CommandOutputUpdatesSpinner(t *testing.T) {
	p, _ := newPrettyWithBuffer(t)
	p.StepStart("kernel", "kernel-install")
	p.CommandOutput("kernel", "Setting up linux-image-amd64", slog.LevelInfo)
	// Long lines are truncated.
	long := bytes.Repeat([]byte("x"), 200)
	p.CommandOutput("kernel", string(long), slog.LevelInfo)
	// Empty lines are ignored.
	p.CommandOutput("kernel", "", slog.LevelInfo)
	p.StepDone("kernel", "kernel-install", time.Second)
}

func TestPretty_OutputsAndSummary(t *testing.T) {
	p, buf := newPrettyWithBuffer(t)
	p.Outputs("./artifacts/img.efi", "sha256:abc")
	p.Summary(15*time.Second, 5, 2)
	out := buf.String()
	require.Contains(t, out, "img.efi")
	require.Contains(t, out, "sha256:abc")
	require.Contains(t, out, "Done")
}

func TestPretty_InfoWarn(t *testing.T) {
	p, buf := newPrettyWithBuffer(t)
	p.Info("hello", "k1", "v1")
	p.Warn("careful")
	out := buf.String()
	require.Contains(t, out, "hello")
	require.Contains(t, out, "careful")
}

func TestPretty_StepError_DumpsBufferedLines(t *testing.T) {
	p, buf := newPrettyWithBuffer(t)
	p.StepStart("kernel", "kernel-install")
	p.CommandOutput("kernel", "first line", slog.LevelInfo)
	p.CommandOutput("kernel", "second line", slog.LevelInfo)
	p.StepError("kernel", "kernel-install", time.Second, errors.New("boom"))
	out := buf.String()
	require.Contains(t, out, "output of kernel")
	require.Contains(t, out, "first line")
	require.Contains(t, out, "second line")
}

func TestPretty_StepDone_DropsBuffer(t *testing.T) {
	p, buf := newPrettyWithBuffer(t)
	p.StepStart("kernel", "kernel-install")
	p.CommandOutput("kernel", "discarded", slog.LevelInfo)
	p.StepDone("kernel", "kernel-install", time.Second)
	require.NotContains(t, buf.String(), "output of kernel")
}

func TestPretty_PhaseError_DumpsBufferedLines(t *testing.T) {
	p, buf := newPrettyWithBuffer(t)
	p.PhaseStart("squashfs", "Compressing")
	p.CommandOutput("squashfs", "Parallel mksquashfs: 16 procs", slog.LevelInfo)
	p.PhaseError("squashfs", time.Second, errors.New("disk full"))
	out := buf.String()
	require.Contains(t, out, "output of squashfs")
	require.Contains(t, out, "Parallel mksquashfs")
}

func TestHumaniseLabel(t *testing.T) {
	require.Equal(t, "build squashfs", humaniseLabel("build-squashfs"))
	require.Equal(t, "", humaniseLabel(""))
}

func TestIsTerminal_NilFile(t *testing.T) {
	require.False(t, IsTerminal(nil))
}

func TestIsTerminal_RegularFile(t *testing.T) {
	f, err := os.CreateTemp(t.TempDir(), "")
	require.NoError(t, err)
	defer f.Close()
	require.False(t, IsTerminal(f), "regular file is not a TTY")
}
