//go:build linux

package executor

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
	"syscall"

	"atomos/internal/modulekit"
)

// spawn runs argv inside the chroot at e.rootfs, setting up the user
// namespace and mount tree via a re-exec into HelperSentinel.
//
// The atomos binary is re-execed with arguments:
//
//	HelperSentinel <rootfs> <argv...>
//
// main.go intercepts that sentinel and runs RunNamespaceHelper before any
// cobra wiring, so the helper code path does not depend on cobra or any
// other userspace state.
func (e *Executor) spawn(ctx context.Context, argv []string, opts modulekit.RunOptions) error {
	self, err := os.Executable()
	if err != nil {
		return fmt.Errorf("executor: locate self: %w", err)
	}

	helperArgs := append([]string{HelperSentinel, e.rootfs}, argv...)
	cmd := exec.CommandContext(ctx, self, helperArgs...)

	cmd.SysProcAttr = &syscall.SysProcAttr{
		Cloneflags: syscall.CLONE_NEWUSER |
			syscall.CLONE_NEWNS |
			syscall.CLONE_NEWPID |
			syscall.CLONE_NEWUTS |
			syscall.CLONE_NEWIPC,
		UidMappings: []syscall.SysProcIDMap{
			{ContainerID: 0, HostID: os.Getuid(), Size: 1},
		},
		GidMappings: []syscall.SysProcIDMap{
			{ContainerID: 0, HostID: os.Getgid(), Size: 1},
		},
		GidMappingsEnableSetgroups: false,
	}

	cmd.Env = optsEnv(opts)
	cmd.Stdin = opts.Stdin
	if e.stdout != nil {
		cmd.Stdout = e.stdout
	} else {
		cmd.Stdout = os.Stdout
	}
	if e.stderr != nil {
		cmd.Stderr = e.stderr
	} else {
		cmd.Stderr = os.Stderr
	}

	if err := cmd.Run(); err != nil {
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			return fmt.Errorf("executor: %s exited %d", argv[0], ee.ExitCode())
		}
		return fmt.Errorf("executor: %s: %w", argv[0], err)
	}
	return nil
}

func optsEnv(opts modulekit.RunOptions) []string {
	if opts.Env == nil {
		return []string{
			"PATH=/usr/sbin:/usr/bin:/sbin:/bin",
			"HOME=/root",
			"LC_ALL=C.UTF-8",
			"LANG=C.UTF-8",
		}
	}
	out := make([]string, 0, len(opts.Env))
	for k, v := range opts.Env {
		out = append(out, k+"="+v)
	}
	return out
}

// streamLines is a small helper that wraps a writer to log each newline-
// terminated chunk under the given level. Currently unused; kept here for
// future progress-line forwarding.
func streamLines(w io.Writer, prefix string) io.Writer {
	return &lineStreamer{w: w, prefix: prefix}
}

type lineStreamer struct {
	w      io.Writer
	prefix string
	buf    strings.Builder
}

func (s *lineStreamer) Write(p []byte) (int, error) {
	for _, b := range p {
		if b == '\n' {
			fmt.Fprintf(s.w, "%s %s\n", s.prefix, s.buf.String())
			s.buf.Reset()
			continue
		}
		s.buf.WriteByte(b)
	}
	return len(p), nil
}
