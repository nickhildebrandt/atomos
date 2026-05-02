//go:build linux

package executor

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

// RunNamespaceHelper is the entry point invoked by the atomos binary when
// re-execed with HelperSentinel. It expects argv (excluding the sentinel
// itself) of the form:
//
//	[rootfs, command, command-args...]
//
// On failure the function writes a short diagnostic to stderr and exits
// with a non-zero status; the parent surfaces that as an executor error.
func RunNamespaceHelper(args []string) {
	if err := runHelper(args); err != nil {
		fmt.Fprintf(os.Stderr, "atomos-helper: %v\n", err)
		os.Exit(1)
	}
}

func runHelper(args []string) error {
	if len(args) < 2 {
		return errors.New("usage: <rootfs> <command> [args...]")
	}
	rootfs, userArgv := args[0], args[1:]

	// 1. Mount propagation is set to private by `unshare --propagation=private`
	// before we are reached. We do not self-bind rootfs because we use
	// chroot (not pivot_root), which has no such requirement.

	// 2. Mount kernel filesystems inside the rootfs.
	if err := setupRootfsMounts(rootfs); err != nil {
		return err
	}

	// 4. Provide DNS for apt and friends by copying the host's resolv.conf.
	if err := copyResolvConf(rootfs); err != nil {
		return err
	}

	// 5. chroot. We use chroot rather than pivot_root because there is no
	// additional adversary inside our process model that pivot_root would
	// guard against: the namespace already prevents escape.
	if err := syscall.Chroot(rootfs); err != nil {
		return fmt.Errorf("chroot %s: %w", rootfs, err)
	}
	if err := syscall.Chdir("/"); err != nil {
		return fmt.Errorf("chdir /: %w", err)
	}

	// 6. Resolve the program path inside the chroot. The user may pass
	// either an absolute path or a bare command name; we honour the latter
	// by looking it up in PATH.
	prog, err := lookPath(userArgv[0])
	if err != nil {
		return err
	}

	if err := syscall.Exec(prog, userArgv, os.Environ()); err != nil {
		return fmt.Errorf("exec %s: %w", prog, err)
	}
	return nil
}

// setupRootfsMounts populates /proc, /sys, and /dev under rootfs by
// bind-mounting the namespace's own /proc (already mounted by unshare
// --mount-proc) plus the host's /sys and /dev. Bind-mounting works inside
// our user namespace because the source mounts already exist; mounting a
// fresh proc/sysfs from within an unprivileged userns is not permitted by
// every kernel and is unnecessary when the source is already accessible.
func setupRootfsMounts(rootfs string) error {
	procDir := filepath.Join(rootfs, "proc")
	if err := os.MkdirAll(procDir, 0o755); err != nil {
		return err
	}
	// `unshare --mount-proc` already mounted procfs at /proc inside our
	// mount namespace; bind-mount it into rootfs/proc. Use a non-recursive
	// bind so we do not pull in the parent's /proc/sys submount.
	if err := syscall.Mount("/proc", procDir, "", syscall.MS_BIND, ""); err != nil {
		return fmt.Errorf("bind /proc: %w", err)
	}

	sysDir := filepath.Join(rootfs, "sys")
	if err := os.MkdirAll(sysDir, 0o755); err != nil {
		return err
	}
	// /sys is best-effort: some sandboxes do not expose it. We carry on if
	// the bind fails.
	_ = syscall.Mount("/sys", sysDir, "bind", syscall.MS_BIND|syscall.MS_REC, "")

	devDir := filepath.Join(rootfs, "dev")
	if err := os.MkdirAll(devDir, 0o755); err != nil {
		return err
	}
	if err := syscall.Mount("/dev", devDir, "bind", syscall.MS_BIND|syscall.MS_REC, ""); err != nil {
		return fmt.Errorf("bind /dev: %w", err)
	}

	// /tmp — fresh tmpfs with proper 1777 mode. The OCI base ships /tmp
	// as a plain mode-0775 directory, which apt's _apt user cannot write
	// to; mounting a fresh tmpfs solves that and gives every step a clean
	// /tmp without leaking files into committed layers.
	tmpDir := filepath.Join(rootfs, "tmp")
	if err := os.MkdirAll(tmpDir, 0o755); err != nil {
		return err
	}
	if err := syscall.Mount("tmpfs", tmpDir, "tmpfs", 0, "mode=1777"); err != nil {
		return fmt.Errorf("mount /tmp: %w", err)
	}

	return nil
}

func copyResolvConf(rootfs string) error {
	src, err := os.Open("/etc/resolv.conf")
	if err != nil {
		// Hosts in restricted environments may not have one; that's fine.
		return nil
	}
	defer src.Close()
	dstPath := filepath.Join(rootfs, "etc", "resolv.conf")
	if err := os.MkdirAll(filepath.Dir(dstPath), 0o755); err != nil {
		return err
	}
	dst, err := os.OpenFile(dstPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o644)
	if err != nil {
		return err
	}
	defer dst.Close()
	_, err = io.Copy(dst, src)
	return err
}

// lookPath resolves prog inside the chroot. It is a tiny re-implementation
// of exec.LookPath that does not require os/exec (which would import the
// chroot's own /etc and /usr beyond what we want at this very early stage).
func lookPath(prog string) (string, error) {
	if filepath.IsAbs(prog) || strings.Contains(prog, "/") {
		if _, err := os.Stat(prog); err == nil {
			return prog, nil
		}
		return "", fmt.Errorf("not found: %s", prog)
	}
	for _, dir := range []string{"/usr/sbin", "/usr/bin", "/sbin", "/bin"} {
		full := filepath.Join(dir, prog)
		if st, err := os.Stat(full); err == nil && st.Mode().Perm()&0o111 != 0 {
			return full, nil
		}
	}
	return "", fmt.Errorf("not found in PATH: %s", prog)
}
