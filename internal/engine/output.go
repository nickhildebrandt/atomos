package engine

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"time"

	"atomos/internal/atomosinit"
	"atomos/internal/config"
	"atomos/internal/executor"
	"atomos/internal/progress"
	"atomos/internal/squashfs"
	"atomos/internal/uki"
)

// OutputResult records what BuildOutputs produced.
type OutputResult struct {
	SquashfsPath  string
	SquashfsBytes int64

	InitramfsPath   string
	InitramfsDigest string

	UKIPath   string
	UKIDigest string
}

// defaultExcludes are the paths atomos always omits from the squashfs.
// They are recreated as empty directories at runtime by tmpfiles or by
// systemd's mount units, so shipping their contents only wastes space.
var defaultExcludes = []string{
	"/proc",
	"/sys",
	"/dev",
	"/run",
	"/tmp",
	"/var/cache/apt/archives",
	"/var/lib/apt/lists",
	"/var/log/apt",
}

// BuildOutputs runs the post-step output stage.
//
// Three phases:
//
//  1. squashfs — pack the finished rootfs into a compressed read-only
//     image. Uses zstd by default for a good size/decompression-speed
//     balance.
//  2. initramfs — assemble a small cpio.zst archive containing
//     atomos-init, the kernel modules required to mount squashfs and
//     overlayfs, and the squashfs blob from phase 1.
//  3. uki — append the kernel + initramfs + cmdline + os-release as PE
//     sections to the systemd-boot stub.
//
// Each phase reports start / done events to the supplied UI; the
// per-phase done events carry a short info string (compressed size,
// algorithm, level, kernel version) so operators can see what was
// actually produced.
func BuildOutputs(ctx context.Context, rootfsDir string, cfg *config.Config, ui progress.UI) (*OutputResult, error) {
	if ui == nil {
		ui = progress.Discard
	}
	if !atomosinit.Available() {
		return nil, atomosinit.ErrUnavailable
	}
	if err := os.MkdirAll(cfg.Output.Dir, 0o755); err != nil {
		return nil, err
	}

	res := &OutputResult{
		SquashfsPath:  filepath.Join(cfg.Output.Dir, cfg.Name+".squashfs"),
		InitramfsPath: filepath.Join(cfg.Output.Dir, cfg.Name+".initramfs.cpio.zst"),
		UKIPath:       filepath.Join(cfg.Output.Dir, cfg.Name+".efi"),
	}

	// ---- Phase 1: squashfs ---------------------------------------------------
	t := time.Now()
	ui.PhaseStart("squashfs", "Compressing rootfs to squashfs")

	excludes := append([]string(nil), defaultExcludes...)
	excludes = append(excludes, cfg.Output.Squashfs.Excludes...)
	sort.Strings(excludes)

	squashOpts := squashfs.Options{
		Compression: cfg.Output.Squashfs.Compression,
		Level:       cfg.Output.Squashfs.Level,
		BlockSize:   cfg.Output.Squashfs.BlockSize,
		Excludes:    excludes,
	}
	// Forward mksquashfs's stdout/stderr through the same line-by-line
	// pipeline that step output uses: each line ends up as one
	// CommandOutput call, the Pretty UI uses it to update the spinner
	// in place rather than scrolling the screen, and Plain / verbose
	// modes still see every line.
	if err := squashfs.Build(ctx, rootfsDir, res.SquashfsPath, squashOpts,
		progress.NewLineForwarder(ui, "squashfs", slog.LevelInfo)); err != nil {
		ui.PhaseError("squashfs", time.Since(t), err)
		return nil, fmt.Errorf("engine: squashfs: %w", err)
	}
	if size, err := squashfs.SizeBytes(res.SquashfsPath); err == nil {
		res.SquashfsBytes = size
		ui.PhaseDone("squashfs", time.Since(t),
			fmt.Sprintf("%s · %s-%d", humaniseBytes(size),
				squashOpts.Compression, squashOpts.Level))
	} else {
		ui.PhaseDone("squashfs", time.Since(t), "")
	}

	// ---- Phase 2: initramfs --------------------------------------------------
	t = time.Now()
	ui.PhaseStart("initramfs", "Building boot initramfs")

	initRoot, err := stageInitramfs(rootfsDir, res.SquashfsPath)
	if err != nil {
		ui.PhaseError("initramfs", time.Since(t), err)
		return nil, fmt.Errorf("engine: stage initramfs: %w", err)
	}
	defer os.RemoveAll(initRoot)

	initOut := progress.NewLineForwarder(ui, "initramfs", slog.LevelInfo)
	initErr := progress.NewLineForwarder(ui, "initramfs", slog.LevelWarn)
	if err := executor.SpawnInUserNS(
		ctx, initOut, initErr,
		executor.PackInitramfsSentinel,
		initRoot, res.InitramfsPath, strconv.Itoa(cfg.Output.Initramfs.Level),
	); err != nil {
		ui.PhaseError("initramfs", time.Since(t), err)
		return nil, fmt.Errorf("engine: initramfs: %w", err)
	}
	res.InitramfsDigest, err = sha256OfFile(res.InitramfsPath)
	if err != nil {
		ui.PhaseError("initramfs", time.Since(t), err)
		return nil, err
	}
	if size, err := fileSize(res.InitramfsPath); err == nil {
		ui.PhaseDone("initramfs", time.Since(t),
			fmt.Sprintf("%s · cpio.zst", humaniseBytes(size)))
	} else {
		ui.PhaseDone("initramfs", time.Since(t), "")
	}

	// ---- Phase 3: UKI --------------------------------------------------------
	t = time.Now()
	ui.PhaseStart("uki", "Assembling Unified Kernel Image")

	if err := uki.Build(uki.BuildOpts{
		RootfsDir:     rootfsDir,
		InitramfsPath: res.InitramfsPath,
		OutputPath:    res.UKIPath,
		Cmdline:       cfg.Output.UKI.Cmdline,
	}); err != nil {
		ui.PhaseError("uki", time.Since(t), err)
		return nil, fmt.Errorf("engine: uki: %w", err)
	}
	res.UKIDigest, err = sha256OfFile(res.UKIPath)
	if err != nil {
		ui.PhaseError("uki", time.Since(t), err)
		return nil, err
	}
	if err := os.WriteFile(res.UKIPath+".sha256",
		[]byte(res.UKIDigest+"  "+filepath.Base(res.UKIPath)+"\n"), 0o644); err != nil {
		return nil, err
	}
	if size, err := fileSize(res.UKIPath); err == nil {
		ui.PhaseDone("uki", time.Since(t),
			fmt.Sprintf("%s · %d sections", humaniseBytes(size), 5))
	} else {
		ui.PhaseDone("uki", time.Since(t), "")
	}

	return res, nil
}

// stageInitramfs prepares the directory that becomes the cpio.zst
// initramfs image. It contains:
//
//   - /init: our atomos-init binary (extracted from the embed.FS)
//   - /modules/squashfs.ko*: copied from rootfs's /lib/modules/<ver>/
//   - /modules/overlay.ko*: same source
//   - /rootfs.squashfs: the squashfs from phase 1
//
// All files in the staging directory get root ownership and execute
// bits where appropriate; cpio captures them verbatim.
func stageInitramfs(rootfsDir, squashfsFile string) (string, error) {
	dir, err := os.MkdirTemp("", "atomos-init-")
	if err != nil {
		return "", err
	}

	// /init — the atomos-init binary.
	initPath := filepath.Join(dir, "init")
	if err := os.WriteFile(initPath, atomosinit.Binary, 0o755); err != nil {
		return dir, fmt.Errorf("write /init: %w", err)
	}

	// Copy required kernel modules.
	if err := os.MkdirAll(filepath.Join(dir, "modules"), 0o755); err != nil {
		return dir, err
	}
	modsRoot, err := findKernelModulesDir(rootfsDir)
	if err != nil {
		return dir, err
	}
	for _, name := range []string{"squashfs", "overlay", "loop"} {
		src, err := findModuleFile(modsRoot, name)
		if err != nil {
			if name == "loop" {
				// loop is usually built-in, tolerate absence.
				continue
			}
			return dir, fmt.Errorf("locate %s.ko: %w", name, err)
		}
		dst := filepath.Join(dir, "modules", filepath.Base(src))
		if err := copyFile(src, dst, 0o644); err != nil {
			return dir, fmt.Errorf("copy %s: %w", src, err)
		}
	}

	// /rootfs.squashfs.
	if err := copyFile(squashfsFile, filepath.Join(dir, "rootfs.squashfs"), 0o644); err != nil {
		return dir, fmt.Errorf("copy squashfs: %w", err)
	}

	// Empty directories the kernel expects.
	for _, d := range []string{"proc", "sys", "dev", "mnt", "modules"} {
		_ = os.MkdirAll(filepath.Join(dir, d), 0o755)
	}
	return dir, nil
}

// findKernelModulesDir returns rootfs/lib/modules/<ver> for whatever
// kernel ended up installed. We prefer the highest-versioned directory
// when several exist (matches the UKI builder's kernel selection).
func findKernelModulesDir(rootfs string) (string, error) {
	parent := filepath.Join(rootfs, "lib", "modules")
	entries, err := os.ReadDir(parent)
	if err != nil {
		return "", fmt.Errorf("read %s: %w", parent, err)
	}
	versions := []string{}
	for _, e := range entries {
		if e.IsDir() {
			versions = append(versions, e.Name())
		}
	}
	if len(versions) == 0 {
		return "", fmt.Errorf("no kernel module directories in %s", parent)
	}
	sort.Sort(sort.Reverse(sort.StringSlice(versions)))
	return filepath.Join(parent, versions[0]), nil
}

// findModuleFile locates `<name>.ko` (or .ko.zst / .ko.xz / .ko.gz) by
// walking the kernel modules dir. Required because Debian buries
// modules deep under kernel/<subsystem>/<…>/.
func findModuleFile(modsDir, name string) (string, error) {
	var hit string
	err := filepath.Walk(modsDir, func(p string, info os.FileInfo, err error) error {
		if err != nil {
			return nil // tolerate per-file lookup errors
		}
		if info.IsDir() {
			return nil
		}
		base := info.Name()
		for _, ext := range []string{".ko", ".ko.zst", ".ko.xz", ".ko.gz"} {
			if base == name+ext {
				hit = p
				return io.EOF // stop walking
			}
		}
		return nil
	})
	if err != nil && err != io.EOF {
		return "", err
	}
	if hit == "" {
		return "", fmt.Errorf("module %s not found under %s", name, modsDir)
	}
	return hit, nil
}

func copyFile(src, dst string, mode os.FileMode) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, mode)
	if err != nil {
		return err
	}
	defer out.Close()
	_, err = io.Copy(out, in)
	return err
}


func sha256OfFile(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return "sha256:" + hex.EncodeToString(h.Sum(nil)), nil
}

func fileSize(path string) (int64, error) {
	st, err := os.Stat(path)
	if err != nil {
		return 0, err
	}
	return st.Size(), nil
}

// humaniseBytes formats byte counts as human-friendly strings using
// binary prefixes (KiB / MiB / GiB) that match what mksquashfs and
// kernel pages report.
func humaniseBytes(n int64) string {
	const (
		ki = 1024
		mi = ki * 1024
		gi = mi * 1024
	)
	switch {
	case n >= gi:
		return fmt.Sprintf("%.1f GiB", float64(n)/float64(gi))
	case n >= mi:
		return fmt.Sprintf("%.0f MiB", float64(n)/float64(mi))
	case n >= ki:
		return fmt.Sprintf("%.0f KiB", float64(n)/float64(ki))
	default:
		return fmt.Sprintf("%d B", n)
	}
}
