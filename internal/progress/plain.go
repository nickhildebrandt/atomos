package progress

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"time"
)

// Plain is the unstyled fallback UI: every event becomes one structured
// log line. It is used when stdout is not a TTY (CI, log files, pipes)
// or when --log-level=debug is set so the operator can scroll through
// the full timeline.
//
// Verbose flips the formatting of CommandOutput: instead of a structured
// slog record, command lines are written verbatim to w. Internal events
// (header, step start/done, summary) are still slog records so the
// listing remains parsable. Used by --verbose where the operator wants
// raw apt/dpkg output without any rewrap.
type Plain struct {
	log     *slog.Logger
	w       io.Writer
	Verbose bool
	buf     *outputBuffer
}

// NewPlain constructs a Plain UI that emits records via the given logger.
func NewPlain(log *slog.Logger, w io.Writer) *Plain {
	return &Plain{log: log, w: w, buf: newOutputBuffer(500)}
}

func (p *Plain) Header(name, image, backend string) {
	p.log.Info("build start", "name", name, "image", image, "cache", backend)
}

// TestBanner logs that the upcoming build is the test variant.
// Plain mode is structured-log oriented; a single record is enough.
func (p *Plain) TestBanner() {
	p.log.Info("test mode", "note", "ephemeral build — discarded after assertions run")
}

func (p *Plain) Defaults(items []string) {
	for _, it := range items {
		p.log.Info("default applied", "what", it)
	}
}

func (p *Plain) StepStart(id, module string) {
	p.log.Info("step start", "step", id, "module", module)
}

func (p *Plain) StepHit(id, module string, dur time.Duration) {
	p.log.Info("step cache hit", "step", id, "module", module,
		"duration", dur.Round(time.Millisecond))
	p.buf.Clear(id)
}

func (p *Plain) StepDone(id, module string, dur time.Duration) {
	p.log.Info("step done", "step", id, "module", module,
		"duration", dur.Round(time.Millisecond))
	p.buf.Clear(id)
}

func (p *Plain) StepError(id, module string, dur time.Duration, err error) {
	p.dumpBuffered(id)
	p.log.Error("step failed", "step", id, "module", module,
		"duration", dur.Round(time.Millisecond), "err", err)
}

func (p *Plain) PhaseStart(id, label string) {
	p.log.Info("phase start", "phase", id, "label", label)
}

func (p *Plain) PhaseDone(id string, dur time.Duration, info string) {
	args := []any{"phase", id, "duration", dur.Round(time.Millisecond)}
	if info != "" {
		args = append(args, "info", info)
	}
	p.log.Info("phase done", args...)
	p.buf.Clear(id)
}

func (p *Plain) PhaseError(id string, dur time.Duration, err error) {
	p.dumpBuffered(id)
	p.log.Error("phase failed", "phase", id,
		"duration", dur.Round(time.Millisecond), "err", err)
}

func (p *Plain) CommandOutput(stepID, line string, lvl slog.Level) {
	if p.Verbose {
		// Verbatim passthrough so apt's progress lines, dpkg setup
		// messages, and any other tool output look exactly like they
		// would when run interactively. The step id is prefixed so the
		// operator can tell apart concurrent or interleaved steps.
		fmt.Fprintf(p.w, "[%s] %s\n", stepID, line)
		// Verbose already prints every line; no need to re-dump on error.
		return
	}
	// Buffer the line so StepError / PhaseError can reprint the trail
	// of output that led up to a failure. The non-verbose Plain UI
	// otherwise drops command output below the slog level threshold,
	// hiding the context the operator needs to diagnose the failure.
	p.buf.Append(stepID, line)
	p.log.Log(context.Background(), lvl, line, "step", stepID)
}

// dumpBuffered writes the captured stdout/stderr trail of the failing
// step or phase to the Plain UI's output writer. Skipped under Verbose
// because every line was already printed verbatim.
func (p *Plain) dumpBuffered(id string) {
	if p.Verbose {
		return
	}
	lines := p.buf.Drain(id)
	if len(lines) == 0 {
		return
	}
	fmt.Fprintf(p.w, "--- output of %s (last %d lines) ---\n", id, len(lines))
	for _, l := range lines {
		fmt.Fprintf(p.w, "  %s\n", l)
	}
}

func (p *Plain) Outputs(efiPath, efiDigest string) {
	p.log.Info("artifact", "path", efiPath, "digest", efiDigest)
}

func (p *Plain) Summary(total time.Duration, hits, misses int) {
	p.log.Info("build complete",
		"total", total.Round(time.Millisecond), "hits", hits, "misses", misses)
}

// TestStart logs the start of one assertion.
func (p *Plain) TestStart(name string) {
	p.log.Info("test start", "test", name)
}

// TestPass logs a successful assertion.
func (p *Plain) TestPass(name string, dur time.Duration) {
	p.log.Info("test pass", "test", name,
		"duration", dur.Round(time.Millisecond))
	p.buf.Clear(name)
}

// TestFail logs a failed assertion. The error message goes in a
// distinct field so it can be read without parsing the slog line.
func (p *Plain) TestFail(name string, dur time.Duration, err error) {
	p.log.Error("test fail", "test", name,
		"duration", dur.Round(time.Millisecond), "err", err)
	p.buf.Clear(name)
}

// TestSkip logs a test that was excluded by --skip.
func (p *Plain) TestSkip(name, reason string) {
	args := []any{"test", name}
	if reason != "" {
		args = append(args, "reason", reason)
	}
	p.log.Info("test skip", args...)
}

// TestSummary logs the final test-only counters. The build's own
// Summary record (steps run, cache hits, total) was already emitted
// earlier in the run.
func (p *Plain) TestSummary(s TestStats) {
	p.log.Info("test run complete",
		"passed", s.Passed,
		"failed", s.Failed,
		"skipped", s.Skipped,
		"total", s.Total.Round(time.Millisecond),
	)
}

func (p *Plain) Info(msg string, args ...any) {
	p.log.Info(msg, args...)
}

func (p *Plain) Warn(msg string, args ...any) {
	p.log.Warn(msg, args...)
}
