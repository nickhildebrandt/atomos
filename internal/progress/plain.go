package progress

import (
	"fmt"
	"io"
	"log/slog"
	"time"
)

// Plain is the unstyled fallback UI: every event becomes one structured
// log line. It is used when stdout is not a TTY (CI, log files, pipes)
// or when --log-level=debug is set so the operator can scroll through
// the full timeline.
type Plain struct {
	log *slog.Logger
	w   io.Writer
}

// NewPlain constructs a Plain UI that emits records via the given logger.
func NewPlain(log *slog.Logger, w io.Writer) *Plain {
	return &Plain{log: log, w: w}
}

func (p *Plain) Stderr() io.Writer { return p.w }

func (p *Plain) Header(name, image, backend string) {
	p.log.Info("build start", "name", name, "image", image, "cache", backend)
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
}

func (p *Plain) StepDone(id, module string, dur time.Duration) {
	p.log.Info("step done", "step", id, "module", module,
		"duration", dur.Round(time.Millisecond))
}

func (p *Plain) StepError(id, module string, dur time.Duration, err error) {
	p.log.Error("step failed", "step", id, "module", module,
		"duration", dur.Round(time.Millisecond), "err", err)
}

func (p *Plain) CommandOutput(stepID, line string, lvl slog.Level) {
	p.log.Log(nil, lvl, line, "step", stepID)
}

func (p *Plain) Outputs(efiPath, efiDigest string) {
	p.log.Info("artifact", "path", efiPath, "digest", efiDigest)
}

func (p *Plain) Summary(total time.Duration, hits, misses int) {
	p.log.Info("build complete",
		"total", total.Round(time.Millisecond), "hits", hits, "misses", misses)
}

func (p *Plain) Info(msg string, args ...any) {
	p.log.Info(msg, args...)
}

func (p *Plain) Warn(msg string, args ...any) {
	p.log.Warn(msg, args...)
}

// MustWrite is a tiny helper used by tests to dump a literal banner line
// to the underlying writer regardless of log level.
func (p *Plain) MustWrite(s string) { fmt.Fprintln(p.w, s) }
