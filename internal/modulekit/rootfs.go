package modulekit

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
)

// Rootfs is the file-operations API a module sees. It is deliberately
// minimal; anything that escapes the rootfs is a bug in the module.
type Rootfs interface {
	// Path returns an absolute path on the host that points at the rootfs
	// root. Modules should not use this for file ops; it exists for the
	// helpers that need to spawn external processes (e.g. fakeroot wrapping
	// an apt-get inside the chroot) and for the output-stage UKI builder
	// that has to read the systemd stub directly off disk.
	Path() string

	// Stat is os.Stat scoped to the rootfs.
	Stat(name string) (os.FileInfo, error)
	// ReadFile reads the named file's full contents.
	ReadFile(name string) ([]byte, error)
	// WriteFile writes data to name, creating or truncating with the given
	// permissions.
	WriteFile(name string, data []byte, perm os.FileMode) error
	// AppendFile opens (or creates) name and appends data.
	AppendFile(name string, data []byte, perm os.FileMode) error
	// MkdirAll creates name and any missing parents.
	MkdirAll(name string, perm os.FileMode) error
	// Symlink creates a symlink at newname pointing at oldname.
	Symlink(oldname, newname string) error
	// Remove deletes the named file or empty directory.
	Remove(name string) error
	// RemoveAll deletes name and any contents.
	RemoveAll(name string) error
	// Chmod changes mode bits.
	Chmod(name string, mode os.FileMode) error
}

// realRootfs is the host-filesystem-backed Rootfs. It guards against path
// traversal at the API boundary by rejecting cleaned paths that escape the
// root. ".." segments inside otherwise-rooted paths are also refused.
type realRootfs struct {
	root string
}

// NewRootfs returns a Rootfs rooted at root. The returned value is safe for
// concurrent use as long as callers do not race on the same path.
func NewRootfs(root string) Rootfs {
	return &realRootfs{root: root}
}

func (r *realRootfs) Path() string { return r.root }

// resolve joins r.root with name and verifies the result remains inside
// r.root. Returns the resolved absolute path on success.
func (r *realRootfs) resolve(name string) (string, error) {
	if name == "" {
		return "", errors.New("rootfs: empty path")
	}
	// Clean the input as a relative path so leading ".." is preserved (and
	// then rejected). Prepending "/" before cleaning would silently absorb
	// the traversal segments.
	clean := filepath.ToSlash(filepath.Clean(name))
	if clean == ".." || strings.HasPrefix(clean, "../") || strings.HasPrefix(clean, "/") {
		return "", errors.New("rootfs: path escapes root")
	}
	for _, comp := range strings.Split(clean, "/") {
		if comp == ".." {
			return "", errors.New("rootfs: path escapes root")
		}
	}
	return filepath.Join(r.root, clean), nil
}

func (r *realRootfs) Stat(name string) (os.FileInfo, error) {
	p, err := r.resolve(name)
	if err != nil {
		return nil, err
	}
	return os.Lstat(p)
}

func (r *realRootfs) ReadFile(name string) ([]byte, error) {
	p, err := r.resolve(name)
	if err != nil {
		return nil, err
	}
	return os.ReadFile(p)
}

func (r *realRootfs) WriteFile(name string, data []byte, perm os.FileMode) error {
	p, err := r.resolve(name)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		return err
	}
	return os.WriteFile(p, data, perm)
}

func (r *realRootfs) AppendFile(name string, data []byte, perm os.FileMode) error {
	p, err := r.resolve(name)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		return err
	}
	f, err := os.OpenFile(p, os.O_APPEND|os.O_CREATE|os.O_WRONLY, perm)
	if err != nil {
		return err
	}
	defer f.Close()
	_, err = f.Write(data)
	return err
}

func (r *realRootfs) MkdirAll(name string, perm os.FileMode) error {
	p, err := r.resolve(name)
	if err != nil {
		return err
	}
	return os.MkdirAll(p, perm)
}

func (r *realRootfs) Symlink(oldname, newname string) error {
	p, err := r.resolve(newname)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		return err
	}
	_ = os.Remove(p)
	return os.Symlink(oldname, p)
}

func (r *realRootfs) Remove(name string) error {
	p, err := r.resolve(name)
	if err != nil {
		return err
	}
	return os.Remove(p)
}

func (r *realRootfs) RemoveAll(name string) error {
	p, err := r.resolve(name)
	if err != nil {
		return err
	}
	return os.RemoveAll(p)
}

func (r *realRootfs) Chmod(name string, mode os.FileMode) error {
	p, err := r.resolve(name)
	if err != nil {
		return err
	}
	return os.Chmod(p, mode)
}

// CopyFile is a convenience helper that copies src on the host into dst
// inside the rootfs, with the given mode.
func CopyFile(rfs Rootfs, hostSrc, dst string, mode os.FileMode) error {
	in, err := os.Open(hostSrc)
	if err != nil {
		return err
	}
	defer in.Close()
	if err := rfs.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		return err
	}
	tmp := dst + ".tmp"
	defer rfs.Remove(tmp)

	w, err := openWriter(rfs, tmp, mode)
	if err != nil {
		return err
	}
	if _, err := io.Copy(w, in); err != nil {
		w.Close()
		return err
	}
	if err := w.Close(); err != nil {
		return err
	}
	// Atomic rename via the rootfs is not exposed; do it on the host.
	if pr, ok := rfs.(interface{ Path() string }); ok {
		from := filepath.Join(pr.Path(), tmp)
		to := filepath.Join(pr.Path(), dst)
		return os.Rename(from, to)
	}
	// Fallback: read-back-write (used by mock rootfs in tests).
	data, err := rfs.ReadFile(tmp)
	if err != nil {
		return err
	}
	if err := rfs.WriteFile(dst, data, mode); err != nil {
		return err
	}
	return rfs.Remove(tmp)
}

// openWriter is a thin wrapper that gives CopyFile an io.WriteCloser.
type rootfsWriter struct {
	rfs   Rootfs
	name  string
	mode  os.FileMode
	buf   []byte
	flush bool
}

func openWriter(rfs Rootfs, name string, mode os.FileMode) (io.WriteCloser, error) {
	return &rootfsWriter{rfs: rfs, name: name, mode: mode}, nil
}

func (w *rootfsWriter) Write(p []byte) (int, error) {
	w.buf = append(w.buf, p...)
	return len(p), nil
}

func (w *rootfsWriter) Close() error {
	if w.flush {
		return nil
	}
	w.flush = true
	return w.rfs.WriteFile(w.name, w.buf, w.mode)
}
