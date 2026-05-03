package testrunner

import (
	"errors"
	"testing"
	"time"

	"atomos/internal/engine"
	"atomos/internal/modulekit"
	"atomos/internal/testkit"

	"github.com/stretchr/testify/require"
)

// stub modules that emit canned tests so the runner can be exercised
// without standing up a real plan-builder.

type stubMod struct {
	id    string
	tests []testkit.Test
}

func (s stubMod) ID() string                    { return s.id }
func (s stubMod) NewConfig() modulekit.Config   { return &stubCfg{} }
func (s stubMod) Run(modulekit.Context, modulekit.Config) error {
	return nil
}
func (s stubMod) Tests(modulekit.Config) []testkit.Test { return s.tests }

type stubCfg struct{}

func (*stubCfg) Validate() error { return nil }

// silentMod implements Module but NOT TestProducer.
type silentMod struct{}

func (silentMod) ID() string                    { return "silent" }
func (silentMod) NewConfig() modulekit.Config   { return &stubCfg{} }
func (silentMod) Run(modulekit.Context, modulekit.Config) error {
	return nil
}

type pass struct{ name string }

func (p pass) Name() string                  { return p.name }
func (p pass) Run(testkit.Client) error      { return nil }

type fail struct{ name string; err error }

func (f fail) Name() string             { return f.name }
func (f fail) Run(testkit.Client) error { return f.err }

func plan(steps ...engine.PlannedStep) []engine.PlannedStep { return steps }

func step(id string, mod modulekit.Module) engine.PlannedStep {
	return engine.PlannedStep{StepID: id, ModuleID: mod.ID(), Module: mod, Config: &stubCfg{}}
}

func TestRun_ReportsPassesAndFailures(t *testing.T) {
	p := plan(
		step("a", stubMod{id: "modA", tests: []testkit.Test{
			pass{name: "modA:ok"},
			fail{name: "modA:bad", err: errors.New("nope")},
		}}),
		step("b", silentMod{}), // produces no tests
		step("c", stubMod{id: "modC", tests: []testkit.Test{
			pass{name: "modC:ok"},
		}}),
	)
	s := Run(p, nil, nil, nil)
	require.Len(t, s.Results, 3)

	pass, failC, skip := s.Counts()
	require.Equal(t, 2, pass)
	require.Equal(t, 1, failC)
	require.Equal(t, 0, skip)
	require.True(t, s.AnyFailed())
}

func TestRun_OrderIsYAMLOrder(t *testing.T) {
	p := plan(
		step("first", stubMod{id: "x", tests: []testkit.Test{
			pass{name: "first:1"},
			pass{name: "first:2"},
		}}),
		step("second", stubMod{id: "y", tests: []testkit.Test{
			pass{name: "second:1"},
		}}),
	)
	s := Run(p, nil, nil, nil)
	require.Equal(t, []string{"first:1", "first:2", "second:1"},
		[]string{s.Results[0].Name, s.Results[1].Name, s.Results[2].Name})
	require.Equal(t, "first", s.Results[0].StepID)
	require.Equal(t, "second", s.Results[2].StepID)
}

func TestRun_SkipFiltersByName(t *testing.T) {
	p := plan(step("a", stubMod{id: "m", tests: []testkit.Test{
		pass{name: "m:keep"},
		pass{name: "m:drop"},
	}}))
	s := Run(p, nil, []string{"m:drop"}, nil)
	require.False(t, s.Results[0].Skipped)
	require.True(t, s.Results[1].Skipped)
	pass, _, skip := s.Counts()
	require.Equal(t, 1, pass)
	require.Equal(t, 1, skip)
	require.False(t, s.AnyFailed(), "skip is not a failure")
}

func TestRun_SkippedTestNotExecuted(t *testing.T) {
	called := false
	type sentinel struct{}
	custom := struct {
		modulekit.Module
		t testkit.Test
	}{
		Module: stubMod{id: "x"},
		t: fail{
			name: "x:would-fail",
			err:  errors.New("must not run"),
		},
	}
	_ = custom
	_ = called
	// Mark a fail-test as skipped: even though Run would error, the
	// skip prevents Run from being called.
	p := plan(step("a", stubMod{id: "x", tests: []testkit.Test{
		fail{name: "x:would-fail", err: errors.New("must not run")},
	}}))
	s := Run(p, nil, []string{"x:would-fail"}, nil)
	require.True(t, s.Results[0].Skipped)
	require.False(t, s.AnyFailed())
}

func TestValidateSkips_FlagsUnknownNames(t *testing.T) {
	p := plan(step("a", stubMod{id: "m", tests: []testkit.Test{
		pass{name: "m:exists"},
	}}))
	bad := ValidateSkips(p, []string{"m:exists", "m:typo", "another:typo"})
	require.Equal(t, []string{"another:typo", "m:typo"}, bad)
}

func TestValidateSkips_NilWhenAllKnown(t *testing.T) {
	p := plan(step("a", stubMod{id: "m", tests: []testkit.Test{
		pass{name: "m:a"}, pass{name: "m:b"},
	}}))
	require.Empty(t, ValidateSkips(p, []string{"m:a", "m:b"}))
}

// recordingReporter logs every callback so a test can assert on the
// exact sequence emitted to a UI.
type recordingReporter struct{ events []string }

func (r *recordingReporter) TestStart(name string) {
	r.events = append(r.events, "start:"+name)
}
func (r *recordingReporter) TestPass(name string, _ time.Duration) {
	r.events = append(r.events, "pass:"+name)
}
func (r *recordingReporter) TestFail(name string, _ time.Duration, err error) {
	r.events = append(r.events, "fail:"+name+":"+err.Error())
}
func (r *recordingReporter) TestSkip(name, reason string) {
	r.events = append(r.events, "skip:"+name+":"+reason)
}

func TestRun_FiresReporterCallbacks(t *testing.T) {
	p := plan(step("a", stubMod{id: "m", tests: []testkit.Test{
		pass{name: "m:ok"},
		fail{name: "m:bad", err: errors.New("boom")},
		pass{name: "m:skipped"},
	}}))
	rec := &recordingReporter{}
	_ = Run(p, nil, []string{"m:skipped"}, rec)
	require.Equal(t, []string{
		"start:m:ok",
		"pass:m:ok",
		"start:m:bad",
		"fail:m:bad:boom",
		"skip:m:skipped:matched --skip",
	}, rec.events)
}

func TestFormatSummary_RendersAllStates(t *testing.T) {
	p := plan(step("a", stubMod{id: "m", tests: []testkit.Test{
		pass{name: "m:good"},
		fail{name: "m:bad", err: errors.New("boom")},
		pass{name: "m:also-good"},
	}}))
	s := Run(p, nil, []string{"m:also-good"}, nil)
	out := FormatSummary(s)
	require.Contains(t, out, "PASS  m:good")
	require.Contains(t, out, "FAIL  m:bad")
	require.Contains(t, out, "boom")
	require.Contains(t, out, "SKIP  m:also-good")
	require.Contains(t, out, "1 passed, 1 failed, 1 skipped")
}
