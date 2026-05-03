// Package progress is the user-facing reporting layer for `atomos build`.
// The engine drives a UI implementation (one per-step event, plus a few
// build-level lifecycle events) and the implementation decides how to
// render it: a styled spinner-and-checkmark TUI when stdout is a TTY, or
// quiet structured slog lines for log files and CI.
package progress

import (
	"log/slog"
	"time"
)

// HeaderKind tags a Header call so the renderer can adjust the title
// banner. The empty string is a normal production build; "test" tells
// the renderer to show a TEST IMAGE indicator (bold red on Pretty,
// kind=test on Plain) inside the title row.
type HeaderKind string

const (
	// HeaderBuild is the default kind for `atomos build` (no banner).
	HeaderBuild HeaderKind = ""
	// HeaderTest is set by the testharness so the user sees at a
	// glance that the running build will boot under QEMU and run
	// assertions rather than ship a production image.
	HeaderTest HeaderKind = "test"
)

// TestStats bundles every number the test-mode summary line shows:
// the build statistics carried over from `atomos build`'s normal
// Summary, plus the test runner's pass / fail / skip counts and
// wall-clock duration.
type TestStats struct {
	// BuildTotal is the wall-clock time of the build phase.
	BuildTotal time.Duration
	// Hits is the number of cached layers reused.
	Hits int
	// Misses is the number of layers built fresh (modules executed).
	Misses int

	// Passed / Failed / Skipped come from the testrunner.
	Passed  int
	Failed  int
	Skipped int

	// TestTotal is the wall-clock time the assertions took to run
	// against the booted image. It excludes build and boot.
	TestTotal time.Duration
}

// UI is the contract between the engine and whatever renders to the user.
// Calls happen serially, never concurrently — the engine processes one
// step at a time.
type UI interface {
	// Header is called once at the top of a build, before any step.
	// kind selects the banner: "" for production, "test" for the
	// TEST IMAGE call-out used by `atomos build --test`.
	Header(name, image, backend string, kind HeaderKind)

	// Defaults is called once for each system-identity module that the
	// engine had to auto-inject because the user did not list it. The
	// `summary` is a short human-readable description such as
	// "timezone: Etc/UTC".
	Defaults(items []string)

	// StepStart is called when a step is about to execute.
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
	// the EFI / initramfs. The testharness wraps the UI to suppress
	// this in `--test` mode (the test image is ephemeral).
	Outputs(efiPath, efiDigest string)

	// Summary is called once at the very end of a production build.
	// In test mode it is suppressed in favour of TestSummary.
	Summary(total time.Duration, hits, misses int)

	// TestStart marks the beginning of one auto-derived or
	// user-authored assertion against the booted image. Pretty
	// renders this with a spinner that flips to a blue checkmark on
	// Pass; Plain emits a structured info record.
	TestStart(name string)

	// TestPass closes a TestStart with a successful assertion.
	TestPass(name string, dur time.Duration)

	// TestFail closes a TestStart with a failed assertion. err is
	// the comparison detail produced by the testkit predicate.
	TestFail(name string, dur time.Duration, err error)

	// TestSkip records a test that was matched by `--skip` and was
	// not run.
	TestSkip(name, reason string)

	// TestSummary replaces Summary in test mode. It bundles the
	// build counters with the test-runner counters into one final
	// status block.
	TestSummary(stats TestStats)

	// Info logs a non-step-specific informational message.
	Info(msg string, args ...any)

	// Warn logs a non-step-specific warning.
	Warn(msg string, args ...any)
}

// Discard is a UI that drops every event. Tests use it to silence
// output that they do not assert against.
var Discard UI = discardUI{}

type discardUI struct{}

func (discardUI) Header(string, string, string, HeaderKind)        {}
func (discardUI) Defaults([]string)                                {}
func (discardUI) StepStart(string, string)                         {}
func (discardUI) StepHit(string, string, time.Duration)            {}
func (discardUI) StepDone(string, string, time.Duration)           {}
func (discardUI) StepError(string, string, time.Duration, error)   {}
func (discardUI) PhaseStart(string, string)                        {}
func (discardUI) PhaseDone(string, time.Duration, string)          {}
func (discardUI) PhaseError(string, time.Duration, error)          {}
func (discardUI) CommandOutput(string, string, slog.Level)         {}
func (discardUI) Outputs(string, string)                           {}
func (discardUI) Summary(time.Duration, int, int)                  {}
func (discardUI) TestStart(string)                                 {}
func (discardUI) TestPass(string, time.Duration)                   {}
func (discardUI) TestFail(string, time.Duration, error)            {}
func (discardUI) TestSkip(string, string)                          {}
func (discardUI) TestSummary(TestStats)                            {}
func (discardUI) Info(string, ...any)                              {}
func (discardUI) Warn(string, ...any)                              {}
