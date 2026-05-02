// Package qemu locates the OVMF firmware files needed to boot a UKI under
// QEMU. The test passes the .efi straight to `qemu-system-x86_64 -kernel`,
// which OVMF picks up via its QemuKernelLoaderFsDxe driver, so no FAT
// staging or virtual filesystem plumbing is required.
package qemu

import (
	"fmt"
	"io"
	"os"
)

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
// OVMF refuses to boot without a writable variable store; the distro's
// copy is read-only so we duplicate it for each test run.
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
