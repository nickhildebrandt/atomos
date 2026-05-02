// Package qemu locates the OVMF firmware files we need to boot a UKI in
// QEMU and lets the test launch QEMU with a virtual FAT directory holding
// the EFI binary. We avoid building a real FAT32 filesystem image because
// QEMU's `-drive file=fat:rw:<dir>` mode treats a host directory as a FAT
// volume directly; this keeps the test free of dosfstools, mtools, and
// pure-Go diskfs libraries.
package qemu

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
)

// PrepareEFIDir returns a directory containing EFI/BOOT/BOOTX64.EFI =
// a copy of ukiPath. QEMU is started with `-drive file=fat:rw:<dir>` so
// it serves the directory as a virtual FAT32 volume.
func PrepareEFIDir(parent, ukiPath string) (string, error) {
	dir := filepath.Join(parent, "esp")
	bootDir := filepath.Join(dir, "EFI", "BOOT")
	if err := os.MkdirAll(bootDir, 0o755); err != nil {
		return "", err
	}
	src, err := os.Open(ukiPath)
	if err != nil {
		return "", err
	}
	defer src.Close()
	dst, err := os.Create(filepath.Join(bootDir, "BOOTX64.EFI"))
	if err != nil {
		return "", err
	}
	defer dst.Close()
	if _, err := io.Copy(dst, src); err != nil {
		return "", err
	}
	return dir, nil
}

// FindOVMFCode returns the path to a usable OVMF firmware code image, or
// an error if none is found. It walks a few common Debian / Fedora paths.
func FindOVMFCode() (string, error) {
	candidates := []string{
		"/usr/share/OVMF/OVMF_CODE_4M.fd",
		"/usr/share/OVMF/OVMF_CODE.fd",
		"/usr/share/edk2/x64/OVMF_CODE.fd",
		"/usr/share/edk2-ovmf/OVMF_CODE.fd",
	}
	return firstExisting("OVMF code", candidates)
}

// CopyOVMFVars writes a writable copy of the OVMF variables image to dst.
// QEMU needs both a code image (FindOVMFCode) and a writable variable
// store; the system one is read-only so we duplicate it.
func CopyOVMFVars(dst string) error {
	candidates := []string{
		"/usr/share/OVMF/OVMF_VARS_4M.fd",
		"/usr/share/OVMF/OVMF_VARS.fd",
		"/usr/share/edk2/x64/OVMF_VARS.fd",
	}
	src, err := firstExisting("OVMF vars", candidates)
	if err != nil {
		return err
	}
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.Create(dst)
	if err != nil {
		return err
	}
	defer out.Close()
	_, err = io.Copy(out, in)
	return err
}

func firstExisting(label string, candidates []string) (string, error) {
	for _, p := range candidates {
		if _, err := os.Stat(p); err == nil {
			return p, nil
		}
	}
	return "", fmt.Errorf("qemu: no %s firmware found in %v", label, candidates)
}
