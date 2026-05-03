package progress

import (
	"log/slog"
	"testing"

	"github.com/stretchr/testify/require"
)

type captureUI struct {
	discardUI
	infos []string
	warns []string
	args  [][]any
}

func (c *captureUI) Info(msg string, args ...any) {
	c.infos = append(c.infos, msg)
	c.args = append(c.args, append([]any(nil), args...))
}
func (c *captureUI) Warn(msg string, args ...any) {
	c.warns = append(c.warns, msg)
	c.args = append(c.args, append([]any(nil), args...))
}

func TestLogHandler_RoutesInfoAndWarn(t *testing.T) {
	ui := &captureUI{}
	log := slog.New(NewLogHandler(ui, slog.LevelInfo))

	log.Info("hello", "key", "val")
	log.Warn("careful", "n", 7)

	require.Equal(t, []string{"hello"}, ui.infos)
	require.Equal(t, []string{"careful"}, ui.warns)
	require.Equal(t, []any{"key", "val"}, ui.args[0])
	require.Equal(t, []any{"n", int64(7)}, ui.args[1])
}

func TestLogHandler_DropsBelowLevel(t *testing.T) {
	ui := &captureUI{}
	log := slog.New(NewLogHandler(ui, slog.LevelWarn))

	log.Info("dropped")
	log.Warn("kept")

	require.Empty(t, ui.infos)
	require.Equal(t, []string{"kept"}, ui.warns)
}

func TestLogHandler_PreservesAttrsFromWith(t *testing.T) {
	ui := &captureUI{}
	log := slog.New(NewLogHandler(ui, slog.LevelInfo)).With("step", "kernel")

	log.Info("doing thing", "extra", "x")

	require.Equal(t, []string{"doing thing"}, ui.infos)
	require.Equal(t, []any{"step", "kernel", "extra", "x"}, ui.args[0])
}

func TestLogHandler_GroupPrefixesKeys(t *testing.T) {
	ui := &captureUI{}
	log := slog.New(NewLogHandler(ui, slog.LevelInfo)).WithGroup("ctx").With("a", 1)

	log.Info("msg", "b", 2)

	require.Equal(t, []string{"msg"}, ui.infos)
	require.Equal(t, []any{"ctx.a", int64(1), "ctx.b", int64(2)}, ui.args[0])
}
