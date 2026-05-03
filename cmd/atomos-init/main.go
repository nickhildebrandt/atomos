// Command atomos-init is the tiny static program that runs as PID 1
// inside the initramfs of an atomos-built UKI. It loads the kernel
// modules required for squashfs and overlayfs, mounts a writable
// overlay over the embedded read-only squashfs image, pivot_roots into
// the merged tree, and execs the real init (typically systemd).
//
// Why a custom init: the default Debian initramfs flow uses
// initramfs-tools or dracut which want a discoverable on-disk root
// filesystem (`root=…`). atomos boots from a self-contained UKI; the
// rootfs lives _inside_ the initramfs as `/rootfs.squashfs`. Standard
// tooling does not handle that, so we ship a ~5 MB static binary that
// performs exactly the steps we need and nothing else.
//
// Boot sequence:
//
//  1. mount /proc, /sys, /dev (devtmpfs auto-populates for us);
//  2. finit_module() the kernel modules baked into the initramfs at
//     /modules/squashfs.ko and /modules/overlay.ko (loop is usually
//     compiled in, we try regardless);
//  3. find a free /dev/loopN device, attach /rootfs.squashfs to it;
//  4. mount the loop device as squashfs at /mnt/lower;
//  5. mount a tmpfs at /mnt/upper sized per cmdline (default 80%);
//     its `upper/` and `work/` subdirs are the overlay's writable side;
//  6. mount overlayfs at /mnt/merged;
//  7. move /proc, /sys, /dev mounts under /mnt/merged so the next
//     userspace can find them;
//  8. pivot_root /mnt/merged ← /mnt/merged/old_root, lazy-unmount
//     /old_root so the kernel can later free the initramfs tmpfs;
//  9. exec the real init: respect `init=` on the cmdline, otherwise
//     try /sbin/init, /usr/sbin/init, /lib/systemd/systemd in order.
//
// On any error the binary prints a short diagnostic and execs /bin/sh
// for an interactive rescue shell — easier to debug a broken image
// than a kernel panic with no console output.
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
		// Drop into a rescue shell so the operator can inspect the
		// half-set-up state. exec(2) replaces our process so the
		// kernel does not panic on PID 1 exit.
		_ = syscall.Exec("/bin/sh", []string{"sh"}, []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "PS1=atomos-rescue# "})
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

// mountInitFs mounts the kernel pseudo-filesystems we need. devtmpfs is
// what populates /dev with the loop devices we will need shortly.
func mountInitFs() error {
	mounts := []struct{ src, target, fstype string }{
		{"proc", "/proc", "proc"},
		{"sys", "/sys", "sysfs"},
		{"dev", "/dev", "devtmpfs"},
	}
	for _, m := range mounts {
		_ = os.MkdirAll(m.target, 0o755)
		if err := syscall.Mount(m.src, m.target, m.fstype, 0, ""); err != nil {
			// Some kernels auto-mount these; an EBUSY here is benign.
			if !errors.Is(err, syscall.EBUSY) {
				return fmt.Errorf("%s on %s: %w", m.fstype, m.target, err)
			}
		}
	}
	return nil
}

// loadModules finds and loads the kernel modules atomos packs into the
// initramfs at /modules. squashfs and overlay are required; loop is
// usually built-in so we tolerate its absence.
func loadModules() error {
	for _, name := range []string{"loop", "squashfs", "overlay"} {
		path, err := findModule(name)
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
// .ko.zst, .ko.xz).
func findModule(name string) (string, error) {
	for _, ext := range []string{".ko", ".ko.zst", ".ko.xz", ".ko.gz"} {
		p := filepath.Join("/modules", name+ext)
		if _, err := os.Stat(p); err == nil {
			return p, nil
		}
	}
	return "", fmt.Errorf("module %s not found in /modules", name)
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
// /sys, /dev into the merged tree, recursively deletes everything on
// the initramfs ramfs except the merged tree, move-mounts the merged
// tree onto /, chroots into it, and execs the real init.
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
	// tree.
	for _, p := range []string{"proc", "sys", "dev"} {
		dst := newRoot + "/" + p
		_ = os.MkdirAll(dst, 0o755)
		if err := syscall.Mount("/"+p, dst, "", syscall.MS_MOVE, ""); err != nil {
			return fmt.Errorf("move %s: %w", p, err)
		}
	}

	// Recursively delete everything on the initramfs ramfs except the
	// path leading to newRoot. Kernel-internal mountpoints (proc, sys,
	// dev, the overlay, the upper tmpfs, the squashfs) are all on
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
	return syscall.Exec(prog, argv, os.Environ())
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
	data, err := os.ReadFile("/proc/cmdline")
	if err != nil {
		return "80%"
	}
	for _, tok := range strings.Fields(string(data)) {
		if strings.HasPrefix(tok, "atomos.upper_size=") {
			return strings.TrimPrefix(tok, "atomos.upper_size=")
		}
	}
	return "80%"
}

// chooseInit returns (path, argv) for the real init. It honours
// `init=` on the cmdline and falls back to a small set of usual
// suspects.
func chooseInit() (string, []string) {
	if data, err := os.ReadFile("/proc/cmdline"); err == nil {
		for _, tok := range strings.Fields(string(data)) {
			if strings.HasPrefix(tok, "init=") {
				p := strings.TrimPrefix(tok, "init=")
				return p, []string{p}
			}
		}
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

func logf(format string, args ...any) {
	fmt.Fprintf(os.Stderr, "atomos-init: "+format+"\n", args...)
}
