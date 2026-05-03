//go:build linux

package executor

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strconv"
)

// SpawnInUserNS re-execs the atomos binary in a fresh user namespace
// where the running user is mapped to root and any /etc/subuid range
// for that user is mapped onto inner uids 1..N. There is no chroot and
// no mount-namespace setup; the child sees the host filesystem with
// these uid mappings applied.
//
// Use this for short-lived helpers (the initramfs packer is the
// motivating example) that need to read files owned by sub-uids without
// having to chown the host filesystem first.
func SpawnInUserNS(ctx context.Context, stdout, stderr io.Writer, sentinel string, args ...string) error {
	self, err := os.Executable()
	if err != nil {
		return fmt.Errorf("executor: locate self: %w", err)
	}

	unshareArgs := []string{
		"--user", "--map-root-user", "--kill-child", "--fork",
	}
	if subUID, subGID, ok := ReadSubID(); ok {
		unshareArgs = append(unshareArgs,
			"--map-users=1:"+strconv.FormatUint(uint64(subUID.Start), 10)+
				":"+strconv.FormatUint(uint64(subUID.Count), 10),
			"--map-groups=1:"+strconv.FormatUint(uint64(subGID.Start), 10)+
				":"+strconv.FormatUint(uint64(subGID.Count), 10),
		)
	}
	unshareArgs = append(unshareArgs, "--", self, sentinel)
	unshareArgs = append(unshareArgs, args...)

	cmd := exec.CommandContext(ctx, "unshare", unshareArgs...)
	if stdout != nil {
		cmd.Stdout = stdout
	} else {
		cmd.Stdout = os.Stderr
	}
	if stderr != nil {
		cmd.Stderr = stderr
	} else {
		cmd.Stderr = os.Stderr
	}
	if err := cmd.Run(); err != nil {
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			return fmt.Errorf("executor: userns helper exited %d", ee.ExitCode())
		}
		return fmt.Errorf("executor: userns helper: %w", err)
	}
	return nil
}
