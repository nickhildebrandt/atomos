// Package mockctx provides an in-memory modulekit.Context implementation
// suitable for unit-testing modules. The mock executor records every Run
// and RunFakeroot invocation so tests can assert exact argv and options.
package mockctx

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"os"
	"strings"
	"sync"
	"testing"

	"atomos/internal/modulekit"
)

// Call records a single executor invocation.
type Call struct {
	Argv     []string
	Opts     modulekit.RunOptions
	Fakeroot bool
}

// Executor is the mock modulekit.Executor.
type Executor struct {
	mu       sync.Mutex
	calls    []Call
	handlers map[string]func(argv []string, opts modulekit.RunOptions) error
	def      func(argv []string, opts modulekit.RunOptions) error
}

// NewExecutor returns a new mock executor whose default behaviour is to
// succeed silently for every command.
func NewExecutor() *Executor {
	return &Executor{
		handlers: map[string]func(argv []string, opts modulekit.RunOptions) error{},
		def:      func(_ []string, _ modulekit.RunOptions) error { return nil },
	}
}

// Calls returns the captured calls in order.
func (e *Executor) Calls() []Call {
	e.mu.Lock()
	defer e.mu.Unlock()
	out := make([]Call, len(e.calls))
	copy(out, e.calls)
	return out
}

// On installs a handler keyed on the first argv element. The handler runs
// in place of the default success behaviour.
func (e *Executor) On(prog string, fn func(argv []string, opts modulekit.RunOptions) error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.handlers[prog] = fn
}

// SetDefault overrides the default success behaviour.
func (e *Executor) SetDefault(fn func(argv []string, opts modulekit.RunOptions) error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.def = fn
}

// Run implements modulekit.Executor.
func (e *Executor) Run(argv []string, opts modulekit.RunOptions) error {
	return e.dispatch(argv, opts, false)
}

// RunFakeroot implements modulekit.Executor.
func (e *Executor) RunFakeroot(argv []string, opts modulekit.RunOptions) error {
	return e.dispatch(argv, opts, true)
}

func (e *Executor) dispatch(argv []string, opts modulekit.RunOptions, fr bool) error {
	e.mu.Lock()
	e.calls = append(e.calls, Call{Argv: append([]string(nil), argv...), Opts: opts, Fakeroot: fr})
	h := e.handlers[argv[0]]
	def := e.def
	e.mu.Unlock()
	if h != nil {
		return h(argv, opts)
	}
	return def(argv, opts)
}

// Find returns the first call whose argv starts with the given prefix.
func (e *Executor) Find(argvPrefix ...string) (Call, bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	for _, c := range e.calls {
		if hasPrefix(c.Argv, argvPrefix) {
			return c, true
		}
	}
	return Call{}, false
}

func hasPrefix(argv, prefix []string) bool {
	if len(argv) < len(prefix) {
		return false
	}
	for i, v := range prefix {
		if argv[i] != v {
			return false
		}
	}
	return true
}

// String returns a debug-friendly listing of recorded calls.
func (e *Executor) String() string {
	e.mu.Lock()
	defer e.mu.Unlock()
	lines := []string{}
	for i, c := range e.calls {
		tag := "Run"
		if c.Fakeroot {
			tag = "RunFakeroot"
		}
		lines = append(lines, fmt.Sprintf("%d. %s %v", i, tag, c.Argv))
	}
	return strings.Join(lines, "\n")
}

// Context wraps an Executor and a real or in-memory rootfs into a Context
// that tests can pass to module.Run.
type Context struct {
	Stdctx context.Context
	Logger *slog.Logger
	Rfs    modulekit.Rootfs
	Exe    *Executor
	Vmap   map[string]string
}

// New creates a fully-wired Context for tests. The rootfs is at t.TempDir().
func New(t *testing.T) *Context {
	t.Helper()
	rfs := modulekit.NewRootfs(t.TempDir())
	return &Context{
		Stdctx: context.Background(),
		Logger: slog.New(slog.NewTextHandler(io.Discard, &slog.HandlerOptions{})),
		Rfs:    rfs,
		Exe:    NewExecutor(),
		Vmap:   map[string]string{},
	}
}

// Ctx implements modulekit.Context.
func (c *Context) Ctx() context.Context { return c.Stdctx }

// Log implements modulekit.Context.
func (c *Context) Log() *slog.Logger { return c.Logger }

// Rootfs implements modulekit.Context.
func (c *Context) Rootfs() modulekit.Rootfs { return c.Rfs }

// Exec implements modulekit.Context.
func (c *Context) Exec() modulekit.Executor { return c.Exe }

// Vars implements modulekit.Context.
func (c *Context) Vars() map[string]string { return c.Vmap }

// HostPath returns the host-side path for the test rootfs (tests sometimes
// need to inspect what a module wrote).
func (c *Context) HostPath() string { return c.Rfs.Path() }

// Reset clears recorded executor calls for re-use within a test.
func (c *Context) Reset() {
	c.Exe = NewExecutor()
}

var _ modulekit.Context = (*Context)(nil)

// EnsureFile is a tiny test convenience: writes data at path inside the
// Context's rootfs, creating parents.
func (c *Context) EnsureFile(t *testing.T, path string, data []byte) {
	t.Helper()
	if err := c.Rfs.WriteFile(path, data, 0o644); err != nil {
		t.Fatal(err)
	}
	_ = os.Chtimes // silence unused import in some configurations
}

// WrapStub installs a handler that succeeds and writes a file as a side
// effect, matching how dpkg-reconfigure would update files in real life.
func (c *Context) WrapStub(prog string, sideEffect func() error) {
	c.Exe.On(prog, func(_ []string, _ modulekit.RunOptions) error {
		if sideEffect != nil {
			return sideEffect()
		}
		return nil
	})
}
