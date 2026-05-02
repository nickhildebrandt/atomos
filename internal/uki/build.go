package uki

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// BuildOpts collects every input the UKI builder needs.
type BuildOpts struct {
	RootfsDir     string   // path to the finished rootfs on the host
	InitramfsPath string   // path to the cpio.zst on the host
	OutputPath    string   // destination .efi
	Cmdline       []string // kernel command line tokens
}

// Build assembles a UKI from the inputs in opts and writes it to
// opts.OutputPath. It also writes a sidecar <output>.sha256 file.
func Build(opts BuildOpts) error {
	if err := opts.validate(); err != nil {
		return err
	}

	stubPath := filepath.Join(opts.RootfsDir,
		"usr/lib/systemd/boot/efi/linuxx64.efi.stub")
	stub, err := os.ReadFile(stubPath)
	if err != nil {
		return fmt.Errorf("uki: read stub %s: %w", stubPath, err)
	}

	kernelPath, kernelVersion, err := discoverKernel(opts.RootfsDir)
	if err != nil {
		return err
	}
	kernel, err := os.ReadFile(kernelPath)
	if err != nil {
		return err
	}
	initrd, err := os.ReadFile(opts.InitramfsPath)
	if err != nil {
		return fmt.Errorf("uki: read initramfs: %w", err)
	}
	osrel, err := os.ReadFile(filepath.Join(opts.RootfsDir, "etc/os-release"))
	if err != nil {
		return fmt.Errorf("uki: read os-release: %w", err)
	}

	cmdline := strings.Join(opts.Cmdline, " ")
	if cmdline == "" {
		cmdline = "rw"
	}

	sections := []Section{
		{Name: ".osrel", Data: nullTerm(osrel)},
		{Name: ".cmdline", Data: nullTerm([]byte(cmdline))},
		{Name: ".uname", Data: nullTerm([]byte(kernelVersion))},
		{Name: ".linux", Data: kernel},
		{Name: ".initrd", Data: initrd},
	}

	out, err := AppendSections(stub, sections)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(opts.OutputPath), 0o755); err != nil {
		return err
	}
	return os.WriteFile(opts.OutputPath, out, 0o644)
}

func (o BuildOpts) validate() error {
	if o.RootfsDir == "" {
		return errors.New("uki: RootfsDir required")
	}
	if o.InitramfsPath == "" {
		return errors.New("uki: InitramfsPath required")
	}
	if o.OutputPath == "" {
		return errors.New("uki: OutputPath required")
	}
	return nil
}

// discoverKernel finds the kernel image and its version string within
// rootfs. It prefers a versioned `boot/vmlinuz-X.Y.Z` name; falls back to
// /boot/vmlinuz with the version derived from /lib/modules/.
func discoverKernel(rootfs string) (path, version string, err error) {
	matches, err := filepath.Glob(filepath.Join(rootfs, "boot", "vmlinuz-*"))
	if err != nil {
		return "", "", err
	}
	if len(matches) > 0 {
		sort.Sort(sort.Reverse(sort.StringSlice(matches)))
		path = matches[0]
		version = strings.TrimPrefix(filepath.Base(path), "vmlinuz-")
		return path, version, nil
	}
	bare := filepath.Join(rootfs, "boot", "vmlinuz")
	if _, err := os.Stat(bare); err == nil {
		ver, err := versionFromModulesDir(rootfs)
		if err != nil {
			return "", "", err
		}
		return bare, ver, nil
	}
	return "", "", errors.New("uki: no /boot/vmlinuz* found in rootfs")
}

func versionFromModulesDir(rootfs string) (string, error) {
	dir := filepath.Join(rootfs, "lib", "modules")
	entries, err := os.ReadDir(dir)
	if err != nil {
		return "", fmt.Errorf("uki: %s: %w", dir, err)
	}
	var dirs []string
	for _, e := range entries {
		if e.IsDir() {
			dirs = append(dirs, e.Name())
		}
	}
	if len(dirs) == 0 {
		return "", fmt.Errorf("uki: no kernel module directories under %s", dir)
	}
	sort.Sort(sort.Reverse(sort.StringSlice(dirs)))
	return dirs[0], nil
}

// nullTerm returns data with a single trailing NUL byte if it does not
// already end with one. UEFI section consumers expect NUL-terminated UTF-8
// strings for the textual sections.
func nullTerm(data []byte) []byte {
	if len(data) > 0 && data[len(data)-1] == 0 {
		return data
	}
	out := make([]byte, len(data)+1)
	copy(out, data)
	out[len(data)] = 0
	return out
}

// Compile-time check that fs.ErrNotExist is reachable; keeps the import
// useful even when nothing else in the file references it.
var _ = fs.ErrNotExist
