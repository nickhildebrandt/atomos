// Package logr provides the project-wide structured logger used by atomos.
//
// Every package logs through a *slog.Logger obtained either from New (for the
// root logger) or by deriving a per-step child via WithStep. Putting all
// logger construction in a single package makes it trivial to swap handlers,
// adjust formatting, or redirect output during tests.
package logr

import (
	"io"
	"log/slog"
	"os"
)

// New returns the project-wide root logger writing to stderr at the given
// level. The text handler is preferred over JSON because atomos' primary
// output channel is the developer terminal during a build.
func New(level slog.Level) *slog.Logger {
	return NewWithWriter(os.Stderr, level)
}

// NewWithWriter is identical to New but writes to the supplied writer. It is
// used by tests to capture log output without touching stderr.
func NewWithWriter(w io.Writer, level slog.Level) *slog.Logger {
	h := slog.NewTextHandler(w, &slog.HandlerOptions{Level: level})
	return slog.New(h)
}

// WithStep returns a child logger that tags every record with the given step
// id. Engine and module code use this so log entries from different steps
// remain distinguishable when interleaved.
func WithStep(l *slog.Logger, stepID string) *slog.Logger {
	return l.With("step", stepID)
}

// ParseLevel maps a textual level (debug, info, warn, error) to slog.Level.
// An empty string is treated as info. Unknown values produce an error so the
// CLI can surface a useful message instead of silently defaulting.
func ParseLevel(s string) (slog.Level, error) {
	switch s {
	case "", "info":
		return slog.LevelInfo, nil
	case "debug":
		return slog.LevelDebug, nil
	case "warn":
		return slog.LevelWarn, nil
	case "error":
		return slog.LevelError, nil
	default:
		return 0, &UnknownLevelError{Value: s}
	}
}

// UnknownLevelError is returned by ParseLevel when the input does not match
// any of the recognised level names.
type UnknownLevelError struct{ Value string }

func (e *UnknownLevelError) Error() string {
	return "logr: unknown log level: " + e.Value
}
