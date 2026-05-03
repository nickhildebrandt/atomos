// Command atomos-init is the tiny static program that runs as PID 1
// inside the initramfs of an atomos-built UKI. It loads the kernel
// modules required for squashfs and overlayfs, mounts a writable
// overlay over the embedded read-only squashfs image, switches root
// into the merged tree, and execs the real init (typically systemd).
//
// Why a custom init: the default Debian initramfs flow uses
// initramfs-tools or dracut which want a discoverable on-disk root
// filesystem (`root=…`). atomos boots from a self-contained UKI; the
// rootfs lives _inside_ the initramfs as `/rootfs.squashfs`. Standard
// tooling does not handle that, so we ship a ~5 MiB static binary that
// performs exactly the steps we need and nothing else.
//
// Boot sequence (paralleling Debian's initramfs-tools `init` script
// where it makes sense for our use case):
//
//  1. Mount the kernel pseudo-filesystems with the same security
//     options Debian uses: /proc and /sys are nodev,noexec,nosuid;
//     /dev is a devtmpfs with mode 0755,nosuid; /dev/pts is a devpts
//     with the standard tty options; /run is a tmpfs sized at 10 % of
//     RAM. Symlinks for /dev/{fd,stdin,stdout,stderr} are created so
//     scripts and CGI-style programs that rely on them work before
//     systemd-tmpfiles creates them.
//  2. finit_module() the kernel modules baked into the initramfs at
//     /modules. Compressed modules (.ko.zst / .ko.xz / .ko.gz) get
//     the MODULE_INIT_COMPRESSED_FILE flag so the kernel handles the
//     decompression — that is how kmod >= 31 talks to recent kernels.
//  3. Find a free /dev/loopN device and attach /rootfs.squashfs to it.
//  4. Mount the loop device as squashfs at /mnt/lower (read-only).
//  5. Mount a tmpfs at /mnt/upper sized per the `atomos.upper_size=`
//     cmdline parameter (default 80 %) — its `upper/` and `work/`
//     subdirectories form the overlay's writable side.
//  6. Mount overlayfs at /mnt/merged.
//  7. Move /proc, /sys, /dev, /run, /dev/pts mounts under /mnt/merged
//     so the next userspace finds them at the canonical locations.
//  8. busybox-style switch_root: recursively delete the initramfs
//     ramfs (skipping mountpoints by st_dev), move-mount /mnt/merged
//     onto /, chroot into it.
//  9. Redirect stdin/stdout/stderr to /dev/console (the default
//     run-init behaviour) so systemd's stdio lands on the right tty.
//  10. Exec the real init: respect `init=` on the cmdline, otherwise
//     try /sbin/init, /lib/systemd/systemd, /usr/lib/systemd/systemd.
//
// On error the binary either drops to /bin/sh for an interactive
// rescue shell (default, useful in development) or exits non-zero so
// the kernel panics — controlled by the `atomos.panic=` cmdline
// parameter.
package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "atomos-init:", err)
		if panicOnFailure() {
			// Returning from PID 1 (or os.Exit) makes the kernel
			// panic with a clear message. Production-style images
			// set atomos.panic=1 so they fail loudly.
			os.Exit(1)
		}
		// Development default: drop into a rescue shell so the
		// operator can inspect the half-set-up state. exec(2)
		// replaces our process so the kernel does not panic on the
		// PID 1 exit.
		_ = syscall.Exec("/bin/sh", []string{"sh"},
			[]string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "PS1=atomos-rescue# "})
		os.Exit(1)
	}
}

func run() error {
	logf("starting overlay setup")
	if err := mountInitFs(); err != nil {
		return fmt.Errorf("mount initramfs filesystems: %w", err)
	}
	if err := loadModules(); err != nil {
		return fmt.Errorf("load kernel modules: %w", err)
	}
	if err := mountOverlay(); err != nil {
		return fmt.Errorf("mount overlay: %w", err)
	}
	if err := pivotAndExec(); err != nil {
		return fmt.Errorf("pivot and exec: %w", err)
	}
	return nil
}

// mountInitFs mounts the kernel pseudo-filesystems we need with the
// security flags Debian's init script uses. devtmpfs is what populates
// /dev with the loop devices we will need shortly; /dev/pts and /run
// are mounted up-front so the booted system never has to wonder
// whether they exist.
func mountInitFs() error {
	type m struct {
		src, target, fstype, opts string
		flags                     uintptr
	}
	mounts := []m{
		// Hardening flags match what Debian's init does:
		// nodev,noexec,nosuid for the kernel pseudo-fs, and the
		// standard 0600/gid=5 for /dev/pts so PTYs are tty-group only.
		{"proc", "/proc", "proc", "", syscall.MS_NODEV | syscall.MS_NOEXEC | syscall.MS_NOSUID},
		{"sysfs", "/sys", "sysfs", "", syscall.MS_NODEV | syscall.MS_NOEXEC | syscall.MS_NOSUID},
		{"udev", "/dev", "devtmpfs", "mode=0755", syscall.MS_NOSUID},
	}
	for _, e := range mounts {
		_ = os.MkdirAll(e.target, 0o755)
		if err := syscall.Mount(e.src, e.target, e.fstype, e.flags, e.opts); err != nil {
			if !errors.Is(err, syscall.EBUSY) {
				return fmt.Errorf("%s on %s: %w", e.fstype, e.target, err)
			}
		}
	}

	// /dev/{fd,stdin,stdout,stderr} → /proc/self/fd/* — these are
	// expected by a lot of CLI tooling (shell `<(…)` redirection,
	// CGI, scripts that read /dev/stdin). systemd-tmpfiles also
	// recreates them later but we set them up early.
	for from, to := range map[string]string{
		"/proc/self/fd":   "/dev/fd",
		"/proc/self/fd/0": "/dev/stdin",
		"/proc/self/fd/1": "/dev/stdout",
		"/proc/self/fd/2": "/dev/stderr",
	} {
		_ = os.Remove(to)
		_ = os.Symlink(from, to)
	}

	// /dev/pts: PTY master/slave allocator. systemd-tmpfiles would
	// create it later, but anything that accesses a tty before then
	// (early agetty, container engines, debug shells) needs it now.
	if err := os.MkdirAll("/dev/pts", 0o755); err != nil {
		return err
	}
	if err := syscall.Mount("devpts", "/dev/pts", "devpts",
		syscall.MS_NOEXEC|syscall.MS_NOSUID, "gid=5,mode=0620,ptmxmode=0666"); err != nil {
		// devpts may already be mounted by the kernel on some
		// configurations; tolerate EBUSY but report anything else.
		if !errors.Is(err, syscall.EBUSY) {
			return fmt.Errorf("devpts: %w", err)
		}
	}

	// /run as a tmpfs: systemd's services and runtime state live
	// here. Without it, every write would land in the overlay upper,
	// which works but accumulates 'whiteouts' for things that should
	// be ephemeral. Sized at 10 % of RAM to match Debian's default.
	if err := os.MkdirAll("/run", 0o755); err != nil {
		return err
	}
	if err := syscall.Mount("tmpfs", "/run", "tmpfs",
		syscall.MS_NODEV|syscall.MS_NOEXEC|syscall.MS_NOSUID,
		"mode=0755,size=10%"); err != nil {
		if !errors.Is(err, syscall.EBUSY) {
			return fmt.Errorf("tmpfs /run: %w", err)
		}
	}
	_ = os.MkdirAll("/run/initramfs", 0o700)

	return nil
}

// loadModules finds and loads the kernel modules atomos packs into the
// initramfs at /modules. squashfs and overlay are required; loop is
// usually built-in so we tolerate its absence.
func loadModules() error {
	for _, name := range []string{"loop", "squashfs", "overlay"} {
		path, err := findModule("/modules", name)
		if err != nil {
			if name == "loop" {
				logf("loop module not in initramfs (built-in?), continuing")
				continue
			}
			return err
		}
		if err := insmod(path); err != nil {
			return fmt.Errorf("load %s: %w", name, err)
		}
	}
	return nil
}

// findModule returns the path to a kernel module file in /modules
// regardless of compression suffix (kmod-decompress understands .ko,
// .ko.zst, .ko.xz). dir is the directory to look in — at runtime
// always /modules (where the output stage stages them); the parameter
// exists so unit tests can drive the lookup against a t.TempDir.
func findModule(dir, name string) (string, error) {
	for _, ext := range []string{".ko", ".ko.zst", ".ko.xz", ".ko.gz"} {
		p := filepath.Join(dir, name+ext)
		if _, err := os.Stat(p); err == nil {
			return p, nil
		}
	}
	return "", fmt.Errorf("module %s not found in %s", name, dir)
}

// MODULE_INIT_COMPRESSED_FILE is the third-arg flag for finit_module(2)
// telling the kernel to decompress a .ko.zst / .ko.xz / .ko.gz file
// itself. Available since Linux 6.4 — older kernels would need
// userspace decompression. Debian's stable trixie kernel is 6.12 so
// this is the path we take.
const moduleInitCompressedFile = 4

// insmod loads a kernel module via finit_module(2). Compressed modules
// (any path with a .zst/.xz/.gz extension) are loaded with the
// COMPRESSED_FILE flag so the kernel does the decompression — that
// matches how `modprobe` from kmod >= 31 talks to recent kernels.
func insmod(path string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	flags := 0
	switch {
	case strings.HasSuffix(path, ".ko.zst"),
		strings.HasSuffix(path, ".ko.xz"),
		strings.HasSuffix(path, ".ko.gz"):
		flags = moduleInitCompressedFile
	}
	return unix.FinitModule(int(f.Fd()), "", flags)
}

// mountOverlay sets up the squashfs lower + tmpfs upper + overlay merge.
func mountOverlay() error {
	for _, d := range []string{"/mnt/lower", "/mnt/upper", "/mnt/merged"} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			return err
		}
	}

	// Attach /rootfs.squashfs to a free loop device.
	loopDev, err := setupLoop("/rootfs.squashfs")
	if err != nil {
		return err
	}
	logf("loop device: %s", loopDev)

	if err := syscall.Mount(loopDev, "/mnt/lower", "squashfs",
		syscall.MS_RDONLY|syscall.MS_NOATIME, ""); err != nil {
		return fmt.Errorf("mount squashfs: %w", err)
	}

	// Tmpfs for the writable upper layer. Size taken from the kernel
	// cmdline `atomos.upper_size=` parameter; default 80% of RAM.
	upperSize := upperSizeFromCmdline()
	if err := syscall.Mount("tmpfs", "/mnt/upper", "tmpfs", 0,
		"size="+upperSize); err != nil {
		return fmt.Errorf("mount tmpfs upper: %w", err)
	}
	for _, d := range []string{"/mnt/upper/upper", "/mnt/upper/work"} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			return err
		}
	}

	overlayOpts := "lowerdir=/mnt/lower,upperdir=/mnt/upper/upper,workdir=/mnt/upper/work"
	if err := syscall.Mount("overlay", "/mnt/merged", "overlay", 0, overlayOpts); err != nil {
		return fmt.Errorf("mount overlay: %w", err)
	}
	return nil
}

// pivotAndExec performs a busybox-style switch_root: it moves /proc,
// /sys, /dev, /run, /dev/pts into the merged tree, recursively deletes
// everything on the initramfs ramfs except the merged tree, move-mounts
// the merged tree onto /, chroots into it, redirects stdio to
// /dev/console, and execs the real init.
//
// We cannot use pivot_root(2) here: the kernel forbids it on the
// initial rootfs and returns EINVAL. switch_root semantics are the
// canonical way to escape an initramfs and are what busybox / dracut /
// systemd-switch-root all do.
//
// After this returns the only RAM still attributable to the
// initramfs is the loop-device-backed inode of /rootfs.squashfs (its
// directory entry is gone but the kernel keeps the inode alive while
// the loop device references it). systemd takes over from there.
func pivotAndExec() error {
	const newRoot = "/mnt/merged"

	// Re-parent the kernel filesystems we mounted earlier so the next
	// userspace finds them at the usual locations inside the merged
	// tree. /dev/pts must be moved before /dev because moving /dev
	// would leave /dev/pts dangling.
	for _, p := range []string{"dev/pts", "proc", "sys", "dev", "run"} {
		dst := newRoot + "/" + p
		_ = os.MkdirAll(dst, 0o755)
		if err := syscall.Mount("/"+p, dst, "", syscall.MS_MOVE, ""); err != nil {
			return fmt.Errorf("move %s: %w", p, err)
		}
	}

	// Recursively delete everything on the initramfs ramfs except the
	// path leading to newRoot. Kernel-internal mountpoints (proc, sys,
	// dev, run, the overlay, the upper tmpfs, the squashfs) are all on
	// different st_dev's and so are skipped automatically.
	if err := emptyRamfs(newRoot); err != nil {
		return fmt.Errorf("empty ramfs: %w", err)
	}

	if err := os.Chdir(newRoot); err != nil {
		return err
	}
	if err := syscall.Mount(".", "/", "", syscall.MS_MOVE, ""); err != nil {
		return fmt.Errorf("move root: %w", err)
	}
	if err := syscall.Chroot("."); err != nil {
		return fmt.Errorf("chroot: %w", err)
	}
	if err := os.Chdir("/"); err != nil {
		return err
	}

	prog, argv := chooseInit()
	logf("execing %s", prog)

	// Redirect stdin/stdout/stderr to /dev/console. systemd inherits
	// our file descriptors; without this redirect they point at
	// whatever the kernel handed atomos-init originally (often a
	// closed/limited handle), which makes systemd-output land in the
	// wrong place or be silently dropped. Debian's run-init does the
	// same: `<rootmnt/dev/console >rootmnt/dev/console 2>&1`.
	if err := redirectStdioToConsole(); err != nil {
		// Non-fatal: systemd is robust enough to recover, but log
		// for diagnostics.
		logf("warning: stdio redirect to /dev/console failed: %v", err)
	}

	// Drop debug-only env vars that the user might have leaked in,
	// keeping only the standard PATH so the exec'd binary can find
	// utilities. systemd reads its config from /proc/cmdline anyway.
	env := []string{
		"PATH=/usr/sbin:/usr/bin:/sbin:/bin",
		"TERM=" + envOr("TERM", "linux"),
	}

	return syscall.Exec(prog, argv, env)
}

// redirectStdioToConsole opens /dev/console and dup2's it onto fds
// 0/1/2 so the exec'd init inherits them. Has to happen after chroot
// so we use the merged tree's /dev/console, not the initramfs's.
func redirectStdioToConsole() error {
	fd, err := syscall.Open("/dev/console", syscall.O_RDWR, 0)
	if err != nil {
		return err
	}
	defer syscall.Close(fd)
	for _, target := range []int{0, 1, 2} {
		if err := syscall.Dup2(fd, target); err != nil {
			return err
		}
	}
	return nil
}

// emptyRamfs deletes every file and directory on the initramfs ramfs
// except the path leading to keep. It stays on the same st_dev as /,
// so mounts (proc, sys, dev, /mnt/lower, /mnt/upper, the overlay)
// are not descended into.
func emptyRamfs(keep string) error {
	rootSt, err := os.Stat("/")
	if err != nil {
		return err
	}
	rootDev := rootSt.Sys().(*syscall.Stat_t).Dev

	keep = strings.TrimRight(keep, "/")

	entries, err := os.ReadDir("/")
	if err != nil {
		return err
	}
	for _, e := range entries {
		p := "/" + e.Name()
		// Spare any path that lies on the way to `keep`.
		if p == keep || strings.HasPrefix(keep+"/", p+"/") {
			// Descend selectively: delete siblings of keep but not keep itself.
			if p == keep {
				continue
			}
			deleteOnDev(p, rootDev, keep)
			continue
		}
		deleteOnDev(p, rootDev, keep)
	}
	return nil
}

// deleteOnDev removes path and any children that live on the same
// st_dev as rootDev. The keep argument names a path that must survive;
// the function refuses to descend into or remove that path.
func deleteOnDev(path string, rootDev uint64, keep string) {
	if path == keep {
		return
	}
	info, err := os.Lstat(path)
	if err != nil {
		return
	}
	if sys, ok := info.Sys().(*syscall.Stat_t); ok && sys.Dev != rootDev {
		// Different filesystem (proc, sys, dev, overlay, tmpfs); skip.
		return
	}
	if info.IsDir() {
		entries, _ := os.ReadDir(path)
		for _, e := range entries {
			deleteOnDev(path+"/"+e.Name(), rootDev, keep)
		}
	}
	_ = os.Remove(path)
}

// setupLoop attaches backingFile to the first available /dev/loopN
// device using the LOOP_CTL_GET_FREE / LOOP_SET_FD ioctls.
func setupLoop(backingFile string) (string, error) {
	ctl, err := os.Open("/dev/loop-control")
	if err != nil {
		return "", fmt.Errorf("open /dev/loop-control: %w", err)
	}
	defer ctl.Close()
	idx, err := unix.IoctlRetInt(int(ctl.Fd()), unix.LOOP_CTL_GET_FREE)
	if err != nil {
		return "", fmt.Errorf("LOOP_CTL_GET_FREE: %w", err)
	}
	dev := fmt.Sprintf("/dev/loop%d", idx)

	loopFd, err := os.OpenFile(dev, os.O_RDWR, 0)
	if err != nil {
		return "", fmt.Errorf("open %s: %w", dev, err)
	}
	defer loopFd.Close()

	backing, err := os.OpenFile(backingFile, os.O_RDONLY, 0)
	if err != nil {
		return "", fmt.Errorf("open backing %s: %w", backingFile, err)
	}
	defer backing.Close()

	if err := unix.IoctlSetInt(int(loopFd.Fd()), unix.LOOP_SET_FD, int(backing.Fd())); err != nil {
		return "", fmt.Errorf("LOOP_SET_FD: %w", err)
	}
	return dev, nil
}

// upperSizeFromCmdline parses /proc/cmdline for `atomos.upper_size=` and
// falls back to "80%". The value is passed verbatim to tmpfs's size=
// option, so anything tmpfs accepts (e.g. "2G", "75%") works.
func upperSizeFromCmdline() string {
	return cmdlineToken("atomos.upper_size=", "80%")
}

// panicOnFailure reports whether atomos-init should exit (causing a
// kernel panic on PID 1 exit) instead of dropping into a rescue shell
// when initial setup fails. Operators turn this on with
// `atomos.panic=1` for production images where an unattended failure
// should fail loudly rather than wait at a shell prompt.
func panicOnFailure() bool {
	v := cmdlineToken("atomos.panic=", "")
	return v == "1" || v == "yes" || v == "true"
}

// cmdlineToken returns the value of `key<value>` on /proc/cmdline, or
// def when the token is absent. Used by upperSizeFromCmdline and
// panicOnFailure to share a tiny parser. Read errors degrade to def
// silently — at PID 1 we cannot do anything more useful.
func cmdlineToken(key, def string) string {
	data, err := os.ReadFile("/proc/cmdline")
	if err != nil {
		return def
	}
	return parseCmdlineToken(string(data), key, def)
}

// parseCmdlineToken is the pure-function half of cmdlineToken,
// extracted so unit tests can drive it without a real /proc/cmdline.
func parseCmdlineToken(cmdline, key, def string) string {
	for _, tok := range strings.Fields(cmdline) {
		if strings.HasPrefix(tok, key) {
			return strings.TrimPrefix(tok, key)
		}
	}
	return def
}

// chooseInit returns (path, argv) for the real init. It honours
// `init=` on the cmdline and falls back to a small set of usual
// suspects.
func chooseInit() (string, []string) {
	if v := cmdlineToken("init=", ""); v != "" {
		return v, []string{v}
	}
	for _, p := range []string{
		"/sbin/init",
		"/lib/systemd/systemd",
		"/usr/lib/systemd/systemd",
	} {
		if st, err := os.Stat(p); err == nil && st.Mode()&0o111 != 0 {
			return p, []string{p}
		}
	}
	return "/bin/sh", []string{"/bin/sh"}
}

func envOr(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}

func logf(format string, args ...any) {
	fmt.Fprintf(os.Stderr, "atomos-init: "+format+"\n", args...)
}
