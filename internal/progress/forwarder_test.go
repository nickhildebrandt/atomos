package progress

import (
	"log/slog"
	"testing"

	"github.com/stretchr/testify/require"
)

// recordUI is a tiny UI that captures CommandOutput calls for assertion.
type recordUI struct {
	discardUI
	lines []recorded
}

type recorded struct {
	step string
	line string
	lvl  slog.Level
}

func (r *recordUI) CommandOutput(step, line string, lvl slog.Level) {
	r.lines = append(r.lines, recorded{step, line, lvl})
}

func TestLineForwarder_SplitsAtNewlines(t *testing.T) {
	ui := &recordUI{}
	w := NewLineForwarder(ui, "step1", slog.LevelInfo)

	_, _ = w.Write([]byte("first line\nsecond line\n"))
	require.Len(t, ui.lines, 2)
	require.Equal(t, "first line", ui.lines[0].line)
	require.Equal(t, "second line", ui.lines[1].line)
}

func TestLineForwarder_BuffersPartialLines(t *testing.T) {
	ui := &recordUI{}
	w := NewLineForwarder(ui, "step1", slog.LevelInfo)

	_, _ = w.Write([]byte("partial "))
	require.Empty(t, ui.lines)
	_, _ = w.Write([]byte("line\n"))
	require.Len(t, ui.lines, 1)
	require.Equal(t, "partial line", ui.lines[0].line)
}

func TestLineForwarder_DetectsAptError(t *testing.T) {
	ui := &recordUI{}
	w := NewLineForwarder(ui, "step1", slog.LevelInfo)

	_, _ = w.Write([]byte("E: apt error\nW: apt warn\nordinary\n"))
	require.Equal(t, slog.LevelError, ui.lines[0].lvl)
	require.Equal(t, slog.LevelWarn, ui.lines[1].lvl)
	require.Equal(t, slog.LevelInfo, ui.lines[2].lvl)
}

func TestLineForwarder_StripsCarriageReturns(t *testing.T) {
	ui := &recordUI{}
	w := NewLineForwarder(ui, "step1", slog.LevelInfo)

	_, _ = w.Write([]byte("dos line\r\n"))
	require.Len(t, ui.lines, 1)
	require.Equal(t, "dos line", ui.lines[0].line)
}
