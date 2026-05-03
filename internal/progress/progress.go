// Package progress is the user-facing reporting layer for `atomos build`.
// The engine drives a UI implementation (one per-step event, plus a few
// build-level lifecycle events) and the implementation decides how to
// render it: a styled spinner-and-checkmark TUI when stdout is a TTY, or
// quiet structured slog lines for log files and CI.
package progress

import (
	"io"
	"log/slog"
	"time"
)

// UI is the contract between the engine and whatever renders to the user.
// Calls happen serially, never concurrently — the engine processes one
// step at a time.
type UI interface {
	// Header is called once at the top of a build, before any step.
	Header(name, image, backend string)

	// Defaults is called once for each system-identity module that the
	// engine had to auto-inject because the user did not list it. The
	// `summary` is a short human-readable description such as
	// "timezone: Etc/UTC".
	Defaults(items []string)

	// StepStart is called when a step is about to execute. Returns an
	// opaque handle the engine passes back to StepDone / StepError /
	// StepHit so each step's UI element can be located.
	StepStart(id, module string)

	// StepHit is called when a step's layer was already in the cache and
	// the module was therefore skipped. duration is how long the
	// restore took (typically a fraction of a second on btrfs).
	StepHit(id, module string, duration time.Duration)

	// StepDone is called when a step completed by running its module.
	StepDone(id, module string, duration time.Duration)

	// StepError is called when a step failed; err is the error value
	// the engine will propagate up to BuildAll's caller.
	StepError(id, module string, duration time.Duration, err error)

	// CommandOutput is called whenever an executed program writes a line
	// to stdout/stderr. The implementation may show, drop, or buffer the
	// line. lvl is roughly the priority — Info for stdout, Warn/Error
	// for things matching apt's "E:" / "W:" prefixes.
	CommandOutput(stepID string, line string, lvl slog.Level)

	// PhaseStart is called when an internal pipeline phase (squashfs
	// build, initramfs pack, UKI assembly, …) starts. Phases differ
	// from steps in that they have no cache key and always re-run.
	PhaseStart(id, label string)

	// PhaseDone is called when an internal phase completes. `info` is
	// a short human-readable detail, e.g. "232 MiB · zstd-15".
	PhaseDone(id string, dur time.Duration, info string)

	// PhaseError is called when an internal phase fails.
	PhaseError(id string, dur time.Duration, err error)

	// Outputs is called once after the output stage finishes building
	// the EFI / initramfs.
	Outputs(efiPath, efiDigest string)

	// Summary is called once at the very end of a build.
	Summary(total time.Duration, hits, misses int)

	// Info logs a non-step-specific informational message.
	Info(msg string, args ...any)

	// Warn logs a non-step-specific warning.
	Warn(msg string, args ...any)

	// Stderr returns the writer command-runner output should go to when
	// CommandOutput is not used (legacy plain logger). Currently unused
	// outside tests; kept for forward-compatibility.
	Stderr() io.Writer
}

// Discard is a UI that drops every event. Tests use it to silence
// output that they do not assert against.
var Discard UI = discardUI{}

type discardUI struct{}

func (discardUI) Header(string, string, string)                              {}
func (discardUI) Defaults([]string)                                          {}
func (discardUI) StepStart(string, string)                                   {}
func (discardUI) StepHit(string, string, time.Duration)                      {}
func (discardUI) StepDone(string, string, time.Duration)                     {}
func (discardUI) StepError(string, string, time.Duration, error)             {}
func (discardUI) PhaseStart(string, string)                                  {}
func (discardUI) PhaseDone(string, time.Duration, string)                    {}
func (discardUI) PhaseError(string, time.Duration, error)                    {}
func (discardUI) CommandOutput(string, string, slog.Level)                   {}
func (discardUI) Outputs(string, string)                                     {}
func (discardUI) Summary(time.Duration, int, int)                            {}
func (discardUI) Info(string, ...any)                                        {}
func (discardUI) Warn(string, ...any)                                        {}
func (discardUI) Stderr() io.Writer                                          { return io.Discard }
