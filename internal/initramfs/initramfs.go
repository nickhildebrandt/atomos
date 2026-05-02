// Package initramfs assembles a zstd-compressed cpio newc archive from a
// rootfs tree. The Linux kernel mounts the resulting blob as the initial
// userspace filesystem, executes /init, and (in atomos' single-binary boot
// model) never pivots to a separate root.
package initramfs

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"

	"github.com/cavaliergopher/cpio"
	"github.com/klauspost/compress/zstd"
)

// Defaults.
const (
	DefaultCompressionLevel = 9
)

// Build packages rootfs into an initramfs and writes it to dst.
//
// Steps:
//  1. Discover an init binary inside rootfs (sbin/init or lib/systemd/systemd)
//     and create or refresh a relative /init symlink pointing at it.
//  2. Walk rootfs in a deterministic order, emitting cpio newc records.
//  3. Stream the cpio bytes through zstd at the requested level.
//
// dst is created or truncated. The function does not delete temporary files
// from rootfs (it only adds the /init symlink).
func Build(rootfs, dst string, level int) error {
	if level <= 0 {
		level = DefaultCompressionLevel
	}
	if err := EnsureInitSymlink(rootfs); err != nil {
		return err
	}
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o644)
	if err != nil {
		return err
	}
	defer out.Close()
	zlevel := zstd.EncoderLevelFromZstd(level)
	zw, err := zstd.NewWriter(out, zstd.WithEncoderLevel(zlevel))
	if err != nil {
		return err
	}
	defer zw.Close()
	if err := WriteCPIO(rootfs, zw); err != nil {
		return err
	}
	if err := zw.Close(); err != nil {
		return err
	}
	return nil
}

// EnsureInitSymlink creates a relative /init symlink in rootfs that points
// at /sbin/init when present, else at /lib/systemd/systemd. It is
// idempotent: an existing correctly-pointed symlink is left alone.
func EnsureInitSymlink(rootfs string) error {
	candidates := []string{"sbin/init", "lib/systemd/systemd"}
	var target string
	for _, c := range candidates {
		st, err := os.Lstat(filepath.Join(rootfs, c))
		if err == nil && (st.Mode().IsRegular() || st.Mode()&os.ModeSymlink != 0) {
			target = c
			break
		}
	}
	if target == "" {
		return errors.New("initramfs: no init binary found (need sbin/init or lib/systemd/systemd)")
	}
	link := filepath.Join(rootfs, "init")
	if cur, err := os.Readlink(link); err == nil && cur == target {
		return nil
	}
	_ = os.Remove(link)
	return os.Symlink(target, link)
}

// WriteCPIO emits a newc cpio archive to w containing every entry under
// rootfs. Paths inside the archive are relative to rootfs (no leading "./").
func WriteCPIO(rootfs string, w io.Writer) error {
	cw := cpio.NewWriter(w)
	defer cw.Close()
	walkErr := filepath.WalkDir(rootfs, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if path == rootfs {
			return nil
		}
		rel, err := filepath.Rel(rootfs, path)
		if err != nil {
			return err
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		var link string
		if info.Mode()&os.ModeSymlink != 0 {
			link, err = os.Readlink(path)
			if err != nil {
				return err
			}
		}
		hdr, err := cpio.FileInfoHeader(info, link)
		if err != nil {
			return err
		}
		hdr.Name = filepath.ToSlash(rel)
		if err := cw.WriteHeader(hdr); err != nil {
			return err
		}
		switch {
		case info.Mode()&os.ModeSymlink != 0:
			// cpio stores the symlink target as the file body.
			if _, err := cw.Write([]byte(link)); err != nil {
				return err
			}
		case hdr.Mode.IsRegular():
			f, err := os.Open(path)
			if err != nil {
				return err
			}
			_, copyErr := io.Copy(cw, f)
			f.Close()
			if copyErr != nil {
				return copyErr
			}
		}
		return nil
	})
	if walkErr != nil {
		return fmt.Errorf("initramfs: walk: %w", walkErr)
	}
	return cw.Close()
}
