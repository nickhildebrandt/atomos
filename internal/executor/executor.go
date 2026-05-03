// Package executor implements the rootless command runner used by every
// pipeline step. It clones a new user, mount, pid, uts, and ipc namespace,
// applies a single-uid mapping (host uid → 0 inside the namespace), bind-
// mounts the necessary kernel filesystems into the rootfs, pivots into it,
// and execs the requested command.
//
// The host network namespace is intentionally NOT unshared so that apt and
// other network-using commands continue to work without ad-hoc network
// plumbing inside the build sandbox.
package executor

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"os"
	"path/filepath"

	"atomos/internal/modulekit"
)

// HelperSentinel is the first argv element that signals to the atomos
// binary that it is being re-execed as a namespace helper rather than as a
// regular CLI invocation. main.go checks for it before any cobra wiring.
const HelperSentinel = "__atomos_ns_helper__"

// PackInitramfsSentinel marks an atomos re-exec whose only job is to
// build the initramfs from a rootfs whose files may have sub-uid
// ownership. main.go dispatches this sentinel before cobra; the child
// runs inside a user namespace where the host's /etc/subuid range is
// mapped, so every file in the rootfs is readable.
const PackInitramfsSentinel = "__atomos_pack_initramfs__"

// Executor implements modulekit.Executor over a real Linux user namespace.
type Executor struct {
	rootfs string
	log    *slog.Logger
	stdout io.Writer
	stderr io.Writer
}

// New constructs an Executor for the rootfs at root. log is used for
// streamed command output if Stdout/Stderr are not overridden.
func New(root string, log *slog.Logger) *Executor {
	return &Executor{rootfs: root, log: log}
}

// SetIO overrides the writers receiving the executed command's stdout and
// stderr. Useful for tests.
func (e *Executor) SetIO(stdout, stderr io.Writer) {
	e.stdout = stdout
	e.stderr = stderr
}

// Rootfs returns the path the executor chroots into.
func (e *Executor) Rootfs() string { return e.rootfs }

// runOptionsContext threads context.Context into the executor without
// changing the modulekit interface, which would otherwise need a Run that
// takes a ctx.
type runOptionsContext struct {
	ctx context.Context
	opt modulekit.RunOptions
}

// RunWithContext is the same as Run but lets callers (the engine) supply a
// cancelable context.
func (e *Executor) RunWithContext(ctx context.Context, argv []string, opts modulekit.RunOptions) error {
	return e.run(ctx, argv, opts, false)
}

// Run implements modulekit.Executor.
func (e *Executor) Run(argv []string, opts modulekit.RunOptions) error {
	return e.run(context.Background(), argv, opts, false)
}

// RunFakeroot implements modulekit.Executor by prepending "fakeroot --" to
// argv when fakeroot is available inside the chroot. When it is not yet
// installed (typical during the very first kernel-install step), the call
// falls back to plain Run; this is safe because the namespace already
// carries a multi-uid mapping that lets dpkg postinst chowns succeed.
func (e *Executor) RunFakeroot(argv []string, opts modulekit.RunOptions) error {
	useFakeroot := false
	for _, p := range []string{"usr/bin/fakeroot", "usr/sbin/fakeroot"} {
		if _, err := os.Stat(filepath.Join(e.rootfs, p)); err == nil {
			useFakeroot = true
			break
		}
	}
	return e.run(context.Background(), argv, opts, useFakeroot)
}

func (e *Executor) run(ctx context.Context, argv []string, opts modulekit.RunOptions, fakeroot bool) error {
	final, err := buildArgv(argv, fakeroot)
	if err != nil {
		return err
	}
	return e.spawn(ctx, final, opts)
}

// buildArgv applies the fakeroot prefix when requested. It is exposed at
// package scope so tests can verify the wiring without spawning a process.
func buildArgv(argv []string, fakeroot bool) ([]string, error) {
	if len(argv) == 0 {
		return nil, errors.New("executor: empty argv")
	}
	if fakeroot {
		out := make([]string, 0, len(argv)+2)
		out = append(out, "fakeroot", "--")
		out = append(out, argv...)
		return out, nil
	}
	return argv, nil
}

var _ modulekit.Executor = (*Executor)(nil)
