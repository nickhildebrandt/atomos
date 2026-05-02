//go:build linux

package oci

import "syscall"

// chmodRaw sets path's mode to mode (12 bits including suid/sgid/sticky).
func chmodRaw(path string, mode uint32) error {
	return syscall.Chmod(path, mode)
}
