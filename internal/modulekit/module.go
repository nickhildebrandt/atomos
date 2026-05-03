// Package modulekit defines the contract every atomos module satisfies and
// the supporting types modules consume during a build. It is intentionally
// the only package modules import; everything they need (path-safe rootfs,
// chroot executor, apt and dpkg helpers, structured logger, run context)
// flows through types defined here.
package modulekit

import (
	"context"
	"io"
	"log/slog"

	"atomos/internal/testkit"
)

// Module is the contract every built-in or external module satisfies. The
// engine resolves a YAML "module:" name to a Module via the registry, asks
// it for a fresh typed Config, unmarshals the YAML "with:" block into that
// Config, validates it, and finally calls Run.
type Module interface {
	// ID is the YAML "module:" name. Must be lower-kebab-case, globally unique.
	ID() string

	// NewConfig returns a fresh pointer to the module's typed Config. The
	// engine unmarshals YAML "with:" into the value returned here.
	NewConfig() Config

	// Run executes the module against the rootfs exposed via Context.
	// Returning an error fails the step and aborts the pipeline.
	Run(ctx Context, cfg Config) error
}

// Config is any module-specific configuration struct. Validate is called
// before Run; it should return a descriptive error per problem found.
type Config interface {
	Validate() error
}

// AuxInputter is implemented by modules that read host-side inputs not
// captured by their YAML "with:" alone. Cache key derivation hashes the
// returned digests so changing input files invalidates the relevant layer.
type AuxInputter interface {
	AuxInputs(cfg Config) ([]InputDigest, error)
}

// TestProducer is implemented by modules that can derive runtime
// assertions from their config. The test runner calls Tests after a
// module's image has been built and booted; each returned Test is
// executed against the in-VM daemon. Tests must be sound — every
// returned assertion must hold true whenever the module's Run
// completed successfully against the same config.
//
// Modules that have nothing meaningful to assert (or whose effects
// are entirely covered by a sibling module) may simply not implement
// this interface; the runner treats a missing TestProducer as
// "module produces no derived tests".
type TestProducer interface {
	Tests(cfg Config) []testkit.Test
}

// Composer is implemented by modules that build their effect by
// expanding into one or more lower-level module steps rather than
// (or in addition to) mutating the rootfs themselves.
//
// At plan time, the engine asks the composer for its sub-steps and
// inserts them into the plan immediately after the parent step.
// Inserted, not replacing — the parent step still appears so its
// own Tests() participate in the test run alongside the sub-steps'
// Tests(). A typical composer's Run() is therefore a no-op (or a
// minimal sanity check); the rootfs work happens in the composed
// sub-steps.
//
// Composition is the project's primary mechanism for building
// high-level modules: systemd-service composes into systemd-units
// with secure-by-default directives baked in; systemd-timer composes
// the same way for .timer units. Test coverage is inherited
// transitively because every level's TestProducer is consulted by
// the test runner.
type Composer interface {
	Compose(stepID string, cfg Config) ([]ComposedStep, error)
}

// ComposedStep is one sub-step a Composer wants the engine to plan.
// The planner prefixes ID with "<parent>." so the resulting plan
// keeps unique, traceable step ids even when a composer is itself
// composed.
type ComposedStep struct {
	// ID is a relative step id (e.g. "unit"). The planner produces
	// the full id as "<parent-step-id>.<ID>".
	ID string
	// Module is the registered id of the module that handles this
	// sub-step (e.g. "systemd-units").
	Module string
	// With is marshalled to JSON and unmarshalled into the sub
	// module's NewConfig — same path a hand-written YAML step takes.
	With any
}

// InputDigest names a side input and its content digest. Engine code
// concatenates names and digests to produce a stable canonical form.
type InputDigest struct {
	Name   string
	Digest string
}

// Context is the only API surface a module sees during Run. It carries
// cancellation, the per-step logger, the rootfs handle, the executor, and a
// place to look up shared variables (currently always empty in v1).
type Context interface {
	Ctx() context.Context
	Log() *slog.Logger
	Rootfs() Rootfs
	Exec() Executor
	Vars() map[string]string
}

// Executor runs commands inside the chroot (with namespacing applied by the
// real implementation in internal/executor). Tests inject a mock that
// records calls and returns canned output.
type Executor interface {
	Run(argv []string, opts RunOptions) error
	RunFakeroot(argv []string, opts RunOptions) error
}

// RunOptions controls one execution. Sensible defaults: empty Env means
// "use a clean environment with PATH set", Network=false means "do not
// unshare the host network namespace" (because we want apt to work).
type RunOptions struct {
	Stdin   io.Reader
	Env     map[string]string
	User    string // "root" by default; reserved for future use
	Network bool   // currently informational; the real executor inherits host net
}
