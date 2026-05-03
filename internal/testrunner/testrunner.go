// Package testrunner walks an atomos plan, collects the auto-derived
// assertions each module exposes via its TestProducer interface, and
// executes them against a testkit.Client (typically the host-side
// connection to atomos-testd inside a booted test image).
//
// The runner is the single source of truth for "what does it mean to
// pass `atomos test`?" It is also used by the QEMU smoke test so the
// CLI command and the project's own integration test exercise exactly
// the same code path.
package testrunner

import (
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"atomos/internal/engine"
	"atomos/internal/modulekit"
	"atomos/internal/testkit"
)

// Result records one test execution.
type Result struct {
	// Name is the testkit.Test's stable identifier.
	Name string
	// StepID is the YAML step that produced the test.
	StepID string
	// ModuleID is the module that produced the test.
	ModuleID string
	// Skipped is true when the test name matched a --skip filter.
	Skipped bool
	// SkipReason carries the matching skip pattern, populated when
	// Skipped is true.
	SkipReason string
	// Err is non-nil when the test ran and failed.
	Err error
	// Duration is wall-clock time for Run().
	Duration time.Duration
}

// Passed reports whether the result counts as a pass: ran without
// error, or was skipped (skipping is a deliberate operator decision,
// not a regression).
func (r Result) Passed() bool { return r.Err == nil }

// Summary aggregates one full run of all derived tests.
type Summary struct {
	Results []Result
	Total   time.Duration
}

// Counts returns pass / fail / skip totals from the result set.
func (s Summary) Counts() (pass, fail, skip int) {
	for _, r := range s.Results {
		switch {
		case r.Skipped:
			skip++
		case r.Err == nil:
			pass++
		default:
			fail++
		}
	}
	return
}

// AnyFailed reports whether at least one test failed (excludes skips).
func (s Summary) AnyFailed() bool {
	for _, r := range s.Results {
		if !r.Skipped && r.Err != nil {
			return true
		}
	}
	return false
}

// planTest pairs a testkit.Test with the originating step / module ids
// so the runner can attribute results back to the YAML that produced
// them. It is intentionally unexported — Run and ValidateSkips are
// the package's public surface.
type planTest struct {
	test     testkit.Test
	stepID   string
	moduleID string
}

// collect walks the plan and gathers every TestProducer module's
// derived tests in YAML order.
func collect(plan []engine.PlannedStep) []planTest {
	out := []planTest{}
	for _, step := range plan {
		tp, ok := step.Module.(modulekit.TestProducer)
		if !ok {
			continue
		}
		for _, t := range tp.Tests(step.Config) {
			out = append(out, planTest{
				test: t, stepID: step.StepID, moduleID: step.ModuleID,
			})
		}
	}
	return out
}

// Reporter is called by Run for each test as it starts and finishes
// so a UI can render progress in real time. progress.UI satisfies
// this interface; tests pass nil to disable reporting.
type Reporter interface {
	TestStart(name string)
	TestPass(name string, dur time.Duration)
	TestFail(name string, dur time.Duration, err error)
	TestSkip(name, reason string)
}

// nopReporter drops every event; used when callers pass nil.
type nopReporter struct{}

func (nopReporter) TestStart(string)                          {}
func (nopReporter) TestPass(string, time.Duration)            {}
func (nopReporter) TestFail(string, time.Duration, error)     {}
func (nopReporter) TestSkip(string, string)                   {}

// Run executes every test in plan against c, honouring skips. The
// result preserves Collect order. A test that matches any skip
// pattern is recorded as Skipped and its Run is not invoked.
//
// Skip patterns are simple equality checks against Test.Name(). The
// caller may pre-validate them and reject unknown names; this package
// stays lenient (a skip pattern that matches nothing is silent).
//
// reporter receives lifecycle calls as each test starts and finishes;
// pass nil to disable reporting (common in unit tests).
func Run(plan []engine.PlannedStep, c testkit.Client, skip []string, reporter Reporter) Summary {
	if reporter == nil {
		reporter = nopReporter{}
	}
	tests := collect(plan)
	skipSet := map[string]bool{}
	for _, s := range skip {
		skipSet[s] = true
	}
	results := make([]Result, 0, len(tests))
	t0 := time.Now()
	for _, pt := range tests {
		r := Result{
			Name:     pt.test.Name(),
			StepID:   pt.stepID,
			ModuleID: pt.moduleID,
		}
		if skipSet[r.Name] {
			r.Skipped = true
			r.SkipReason = "matched --skip"
			reporter.TestSkip(r.Name, r.SkipReason)
			results = append(results, r)
			continue
		}
		reporter.TestStart(r.Name)
		start := time.Now()
		r.Err = pt.test.Run(c)
		r.Duration = time.Since(start)
		if r.Err == nil {
			reporter.TestPass(r.Name, r.Duration)
		} else {
			reporter.TestFail(r.Name, r.Duration, r.Err)
		}
		results = append(results, r)
	}
	return Summary{Results: results, Total: time.Since(t0)}
}

// FormatSummary returns a human-readable multi-line report for s. The
// CLI uses this to print the pass/fail listing; tests use it for
// helpful failure messages.
func FormatSummary(s Summary) string {
	var b strings.Builder
	pass, fail, skip := s.Counts()
	for _, r := range s.Results {
		switch {
		case r.Skipped:
			fmt.Fprintf(&b, "  SKIP  %s\n", r.Name)
		case r.Err == nil:
			fmt.Fprintf(&b, "  PASS  %s\n", r.Name)
		default:
			fmt.Fprintf(&b, "  FAIL  %s\n        %s\n", r.Name, r.Err)
		}
	}
	fmt.Fprintf(&b, "\n%d passed, %d failed, %d skipped (%s total)\n",
		pass, fail, skip, s.Total.Round(time.Millisecond))
	return b.String()
}

// ValidateSkips returns the skip patterns that did not match any test
// name in plan. The caller can use this to warn the operator about
// typos before running.
func ValidateSkips(plan []engine.PlannedStep, skip []string) []string {
	if len(skip) == 0 {
		return nil
	}
	known := map[string]bool{}
	for _, pt := range collect(plan) {
		known[pt.test.Name()] = true
	}
	var bad []string
	for _, s := range skip {
		if !known[s] {
			bad = append(bad, s)
		}
	}
	sort.Strings(bad)
	return bad
}

// ErrTestsFailed signals that the run completed but some assertions
// failed. The CLI returns it from `atomos test` so the shell exit
// code reflects test status.
var ErrTestsFailed = errors.New("testrunner: one or more tests failed")
