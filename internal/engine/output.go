package engine

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"

	"atomos/internal/config"
	"atomos/internal/executor"
	"atomos/internal/uki"
)

// OutputResult records what BuildOutputs produced.
type OutputResult struct {
	InitramfsPath   string
	InitramfsDigest string
	UKIPath         string
	UKIDigest       string
}

// BuildOutputs runs the post-step output stage: pack the rootfs as a
// cpio.zst initramfs and assemble a UKI from the rootfs + initramfs.
func BuildOutputs(rootfsDir string, cfg *config.Config) (*OutputResult, error) {
	if err := os.MkdirAll(cfg.Output.Dir, 0o755); err != nil {
		return nil, err
	}

	// Strip apt's package index. We keep it between pipeline steps so
	// modules can apt-get install without re-downloading every time, but
	// the runtime image has no use for it and it adds ~50 MB to the
	// initramfs.
	for _, p := range []string{
		filepath.Join(rootfsDir, "var/lib/apt/lists"),
		filepath.Join(rootfsDir, "var/cache/apt/archives"),
	} {
		_ = wipeDirContents(p)
	}

	initrdPath := filepath.Join(cfg.Output.Dir, cfg.Name+".initramfs.zst")
	// Pack the initramfs inside a user namespace so files owned by
	// sub-uids (apt's `_apt`, daemons' service accounts, …) are
	// readable by our re-execed self with the /etc/subuid range mapped.
	// Running it directly from the host would require chowning every
	// such file to root first, which would in turn break daemon
	// ownership at runtime.
	if err := executor.SpawnInUserNS(
		context.Background(), os.Stderr, os.Stderr,
		executor.PackInitramfsSentinel,
		rootfsDir, initrdPath, strconv.Itoa(cfg.Output.Initramfs.Level),
	); err != nil {
		return nil, fmt.Errorf("engine: initramfs: %w", err)
	}
	initrdDigest, err := sha256OfFile(initrdPath)
	if err != nil {
		return nil, err
	}

	ukiPath := filepath.Join(cfg.Output.Dir, cfg.Name+".efi")
	if err := uki.Build(uki.BuildOpts{
		RootfsDir:     rootfsDir,
		InitramfsPath: initrdPath,
		OutputPath:    ukiPath,
		Cmdline:       cfg.Output.UKI.Cmdline,
	}); err != nil {
		return nil, fmt.Errorf("engine: uki: %w", err)
	}
	ukiDigest, err := sha256OfFile(ukiPath)
	if err != nil {
		return nil, err
	}
	if err := os.WriteFile(ukiPath+".sha256",
		[]byte(ukiDigest+"  "+filepath.Base(ukiPath)+"\n"), 0o644); err != nil {
		return nil, err
	}
	return &OutputResult{
		InitramfsPath:   initrdPath,
		InitramfsDigest: initrdDigest,
		UKIPath:         ukiPath,
		UKIDigest:       ukiDigest,
	}, nil
}

// wipeDirContents removes everything inside dir but keeps dir itself.
// Missing directories are silently ignored so callers do not need to
// stat first.
func wipeDirContents(dir string) error {
	entries, err := os.ReadDir(dir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	for _, e := range entries {
		if err := os.RemoveAll(filepath.Join(dir, e.Name())); err != nil {
			return err
		}
	}
	return nil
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
