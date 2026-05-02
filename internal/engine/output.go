package engine

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"atomos/internal/config"
	"atomos/internal/initramfs"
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

	initrdPath := filepath.Join(cfg.Output.Dir, cfg.Name+".initramfs.zst")
	if err := initramfs.Build(rootfsDir, initrdPath, cfg.Output.Initramfs.Level); err != nil {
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
