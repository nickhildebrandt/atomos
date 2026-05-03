//go:build linux

package executor

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/user"
	"strconv"
	"strings"

	"atomos/internal/modulekit"
)

// spawn runs argv inside the chroot at e.rootfs by:
//
//  1. invoking util-linux `unshare --user --mount --pid --uts --ipc
//     --map-auto --kill-child --fork` to enter a new set of namespaces
//     with multi-uid mapping derived from /etc/subuid;
//  2. re-execing the atomos binary inside that namespace with our
//     HelperSentinel sentinel;
//  3. having the helper set up bind-mounts in the rootfs and chroot before
//     exec'ing the user's argv.
//
// Multi-uid mapping eliminates the chicken-and-egg problem of installing
// fakeroot before any apt postinst can chown to non-root: every host
// subuid in /etc/subuid is mapped into the namespace so dpkg's chown to
// _apt:_apt etc. just works.
func (e *Executor) spawn(ctx context.Context, argv []string, opts modulekit.RunOptions) error {
	self, err := os.Executable()
	if err != nil {
		return fmt.Errorf("executor: locate self: %w", err)
	}

	// Build the unshare invocation. We always map host uid → root inside
	// the namespace; if /etc/subuid carries a sub-range for this user we
	// additionally map it as inner uids 1..N so dpkg postinst chowns to
	// non-root succeed without fakeroot.
	unshareArgs := []string{
		"--user", "--mount", "--pid", "--uts", "--ipc",
		"--map-root-user", "--kill-child", "--fork",
		"--propagation=private",
		"--mount-proc",
	}
	if subUID, subGID, ok := readSubID(); ok {
		unshareArgs = append(unshareArgs,
			"--map-users=1:"+strconv.FormatUint(uint64(subUID.Start), 10)+
				":"+strconv.FormatUint(uint64(subUID.Count), 10),
			"--map-groups=1:"+strconv.FormatUint(uint64(subGID.Start), 10)+
				":"+strconv.FormatUint(uint64(subGID.Count), 10),
		)
	}
	unshareArgs = append(unshareArgs, "--", self)
	unshareArgs = append(unshareArgs, HelperSentinel, e.rootfs)
	unshareArgs = append(unshareArgs, argv...)

	cmd := exec.CommandContext(ctx, "unshare", unshareArgs...)
	cmd.Env = optsEnv(opts)
	cmd.Stdin = opts.Stdin
	// Default to io.Discard when no IO has been wired up: the engine
	// always calls SetIO with a LineForwarder, so the only callers that
	// hit this branch are tests and any future consumer that has not
	// wired itself in. Falling back to os.Stdout/os.Stderr would let
	// command output bypass the central UI pipeline.
	cmd.Stdout = e.stdout
	if cmd.Stdout == nil {
		cmd.Stdout = io.Discard
	}
	cmd.Stderr = e.stderr
	if cmd.Stderr == nil {
		cmd.Stderr = io.Discard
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

// SubIDRange describes one /etc/subuid (or subgid) entry. Exported so
// other packages (engine output stage) can reuse the lookup.
type SubIDRange struct {
	Start uint32
	Count uint32
}

// subIDRange is the package-private alias kept for the existing spawn
// path's call site.
type subIDRange = SubIDRange

// ReadSubID looks up the current user's /etc/subuid and /etc/subgid
// entries. Returns ok=false if either file lacks an entry; callers fall
// back to single-uid mapping which is also functional (just no chown to
// non-zero uids inside the namespace).
func ReadSubID() (SubIDRange, SubIDRange, bool) { return readSubID() }

// readSubID is the original private lookup used by the existing spawn
// code. ReadSubID is the exported entry point.
func readSubID() (subIDRange, subIDRange, bool) {
	u, err := user.Current()
	if err != nil {
		return subIDRange{}, subIDRange{}, false
	}
	uid, err := readSubIDFile("/etc/subuid", u.Username, u.Uid)
	if err != nil {
		return subIDRange{}, subIDRange{}, false
	}
	gid, err := readSubIDFile("/etc/subgid", u.Username, u.Gid)
	if err != nil {
		return subIDRange{}, subIDRange{}, false
	}
	return uid, gid, true
}

func readSubIDFile(path, username, idStr string) (subIDRange, error) {
	f, err := os.Open(path)
	if err != nil {
		return subIDRange{}, err
	}
	defer f.Close()
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Split(line, ":")
		if len(fields) != 3 {
			continue
		}
		if fields[0] != username && fields[0] != idStr {
			continue
		}
		start, err := strconv.ParseUint(fields[1], 10, 32)
		if err != nil {
			continue
		}
		count, err := strconv.ParseUint(fields[2], 10, 32)
		if err != nil {
			continue
		}
		return subIDRange{Start: uint32(start), Count: uint32(count)}, nil
	}
	return subIDRange{}, errors.New("no entry")
}

