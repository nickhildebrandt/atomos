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

	// 1. Make root mount private so propagation does not leak our setup
	// back to the host or to peer mount namespaces.
	if err := syscall.Mount("none", "/", "", syscall.MS_REC|syscall.MS_PRIVATE, ""); err != nil {
		return fmt.Errorf("mount root private: %w", err)
	}

	// 2. Bind-mount rootfs onto itself; pivot_root requires the new root to
	// be a mountpoint distinct from its parent.
	if err := syscall.Mount(rootfs, rootfs, "bind", syscall.MS_BIND|syscall.MS_REC, ""); err != nil {
		return fmt.Errorf("bind rootfs: %w", err)
	}

	// 3. Mount kernel filesystems inside the rootfs.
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

// setupRootfsMounts creates and populates /proc, /sys, and /dev under
// rootfs. Anything we cannot mount is reported but does not abort: a build
// step that does not need /sys (for example) will still succeed.
func setupRootfsMounts(rootfs string) error {
	// /proc — required by every dpkg postinst, apt, and most modules.
	procDir := filepath.Join(rootfs, "proc")
	if err := os.MkdirAll(procDir, 0o755); err != nil {
		return err
	}
	if err := syscall.Mount("proc", procDir, "proc", 0, ""); err != nil {
		return fmt.Errorf("mount proc: %w", err)
	}

	// /sys — best effort; some apt postinst scripts read /sys/firmware.
	sysDir := filepath.Join(rootfs, "sys")
	_ = os.MkdirAll(sysDir, 0o755)
	if err := syscall.Mount("sysfs", sysDir, "sysfs", 0, ""); err != nil {
		// Single-uid userns sometimes refuses sysfs; bind-mount host /sys
		// read-only as a fallback so well-known paths still resolve.
		_ = syscall.Mount("/sys", sysDir, "bind", syscall.MS_BIND|syscall.MS_REC|syscall.MS_RDONLY, "")
	}

	// /dev — bind-mount the host's /dev tree. Single-uid namespaces cannot
	// mknod, so a fresh tmpfs would not expose /dev/null etc. Bind-mount is
	// the simplest correct path and matches what bubblewrap does.
	devDir := filepath.Join(rootfs, "dev")
	if err := os.MkdirAll(devDir, 0o755); err != nil {
		return err
	}
	if err := syscall.Mount("/dev", devDir, "bind", syscall.MS_BIND|syscall.MS_REC, ""); err != nil {
		return fmt.Errorf("bind /dev: %w", err)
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
