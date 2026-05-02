// Package tarstore implements cache.LayerStore by storing each layer as a
// zstd-compressed tar of the entire rootfs. The store is intentionally
// stateless beyond what lives on disk: a layer's existence is the existence
// of its blob file; the parent pointer lives in a sibling JSON manifest.
//
// Whole-rootfs tarballs (not diff layers) are used in v1 to keep the
// implementation small and obviously correct. Storage cost is acceptable in
// practice because the heavy-rotation cache backend on btrfs hosts is
// btrfsstore, which uses copy-on-write snapshots and pays no per-layer
// duplication cost.
package tarstore

import (
	"archive/tar"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"atomos/internal/cache"

	"github.com/klauspost/compress/zstd"
)

// Store is the on-disk tar-backed layer store.
type Store struct {
	root string
}

// New creates the store directory layout under root and returns a Store
// pointing at it.
func New(root string) (*Store, error) {
	for _, sub := range []string{"blobs/sha256", "manifests"} {
		if err := os.MkdirAll(filepath.Join(root, sub), 0o755); err != nil {
			return nil, fmt.Errorf("tarstore: mkdir %s: %w", sub, err)
		}
	}
	return &Store{root: root}, nil
}

// Backend implements cache.LayerStore.
func (s *Store) Backend() string { return "tar" }

// NewWorkdir creates a fresh empty scratch directory under parent.
func (s *Store) NewWorkdir(parent string) (string, error) {
	return os.MkdirTemp(parent, "work-")
}

// RemoveWorkdir removes a directory created by NewWorkdir.
func (s *Store) RemoveWorkdir(path string) error {
	return os.RemoveAll(path)
}

func (s *Store) blobPath(d cache.Digest) string {
	return filepath.Join(s.root, "blobs", "sha256", d.Hex()+".tar.zst")
}

func (s *Store) manifestPath(d cache.Digest) string {
	return filepath.Join(s.root, "manifests", d.Hex()+".json")
}

// Has implements cache.LayerStore.
func (s *Store) Has(key cache.Digest) (bool, error) {
	if _, err := os.Stat(s.blobPath(key)); err == nil {
		return true, nil
	} else if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	} else {
		return false, err
	}
}

// Commit captures workdir as a zstd-compressed tarball at the layer key
// blob path, plus a sibling JSON manifest recording parent pointer and step
// metadata. The operation is atomic: a partial blob is written to a .tmp
// path and renamed into place after the manifest write succeeds.
func (s *Store) Commit(parent, key cache.Digest, workdir string, meta cache.LayerMeta) error {
	meta.Parent = parent

	tmp := s.blobPath(key) + ".tmp"
	out, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o644)
	if err != nil {
		return fmt.Errorf("tarstore: create blob: %w", err)
	}
	zw, err := zstd.NewWriter(out, zstd.WithEncoderLevel(zstd.SpeedBetterCompression))
	if err != nil {
		out.Close()
		return fmt.Errorf("tarstore: zstd: %w", err)
	}
	tw := tar.NewWriter(zw)
	if err := writeTarTree(tw, workdir); err != nil {
		_ = tw.Close()
		_ = zw.Close()
		_ = out.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := tw.Close(); err != nil {
		_ = zw.Close()
		_ = out.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := zw.Close(); err != nil {
		_ = out.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := out.Close(); err != nil {
		_ = os.Remove(tmp)
		return err
	}

	mf, err := os.Create(s.manifestPath(key))
	if err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("tarstore: create manifest: %w", err)
	}
	enc := json.NewEncoder(mf)
	enc.SetIndent("", "  ")
	if err := enc.Encode(meta); err != nil {
		_ = mf.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := mf.Close(); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, s.blobPath(key)); err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("tarstore: rename: %w", err)
	}
	return nil
}

// Restore extracts the layer's blob into dst. dst must already exist; any
// pre-existing contents are wiped first.
func (s *Store) Restore(key cache.Digest, dst string) error {
	if exists, err := s.Has(key); err != nil {
		return err
	} else if !exists {
		return cache.ErrNotFound
	}
	if err := os.MkdirAll(dst, 0o755); err != nil {
		return err
	}
	if err := wipeDir(dst); err != nil {
		return err
	}
	in, err := os.Open(s.blobPath(key))
	if err != nil {
		return err
	}
	defer in.Close()
	zr, err := zstd.NewReader(in)
	if err != nil {
		return err
	}
	defer zr.Close()
	return readTarTree(tar.NewReader(zr), dst)
}

// Invalidate removes both the blob and manifest for key. Missing entries
// are silently ignored so callers can use it idempotently.
func (s *Store) Invalidate(key cache.Digest) error {
	for _, p := range []string{s.blobPath(key), s.manifestPath(key)} {
		if err := os.Remove(p); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return fmt.Errorf("tarstore: invalidate %s: %w", p, err)
		}
	}
	return nil
}

// LoadMeta reads the manifest for a layer.
func (s *Store) LoadMeta(key cache.Digest) (cache.LayerMeta, error) {
	var m cache.LayerMeta
	f, err := os.Open(s.manifestPath(key))
	if err != nil {
		return m, err
	}
	defer f.Close()
	if err := json.NewDecoder(f).Decode(&m); err != nil {
		return m, err
	}
	return m, nil
}

// GarbageCollect removes any blob/manifest pair whose key is not reachable
// from the supplied keep set via parent pointers.
func (s *Store) GarbageCollect(keepRefs []cache.Digest) error {
	reachable := make(map[cache.Digest]bool)
	for _, k := range keepRefs {
		if err := s.walkParents(k, reachable); err != nil {
			return err
		}
	}
	dir := filepath.Join(s.root, "manifests")
	entries, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	for _, e := range entries {
		hexName := strings.TrimSuffix(e.Name(), ".json")
		d, err := cache.Parse("sha256:" + hexName)
		if err != nil {
			continue
		}
		if !reachable[d] {
			_ = os.Remove(s.manifestPath(d))
			_ = os.Remove(s.blobPath(d))
		}
	}
	return nil
}

func (s *Store) walkParents(d cache.Digest, into map[cache.Digest]bool) error {
	if d.IsZero() || into[d] {
		return nil
	}
	into[d] = true
	meta, err := s.LoadMeta(d)
	if err != nil {
		// Missing manifest = unreachable parents; ignore.
		return nil
	}
	return s.walkParents(meta.Parent, into)
}

// ----- helpers --------------------------------------------------------------

// writeTarTree emits a tar containing every entry under root, with paths
// relative to root. Symlinks, hardlinks, and regular files are preserved.
func writeTarTree(tw *tar.Writer, root string) error {
	return filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if path == root {
			return nil
		}
		rel, err := filepath.Rel(root, path)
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
		hdr, err := tar.FileInfoHeader(info, link)
		if err != nil {
			return err
		}
		hdr.Name = filepath.ToSlash(rel)
		if d.IsDir() {
			hdr.Name += "/"
		}
		if err := tw.WriteHeader(hdr); err != nil {
			return err
		}
		if hdr.Typeflag == tar.TypeReg {
			f, err := os.Open(path)
			if err != nil {
				return err
			}
			_, err = io.Copy(tw, f)
			f.Close()
			if err != nil {
				return err
			}
		}
		return nil
	})
}

// readTarTree extracts a tar stream into dst.
func readTarTree(tr *tar.Reader, dst string) error {
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
		clean := filepath.ToSlash(filepath.Clean(hdr.Name))
		if clean == ".." || strings.HasPrefix(clean, "../") {
			return fmt.Errorf("tarstore: refused traversal %q", hdr.Name)
		}
		for _, comp := range strings.Split(clean, "/") {
			if comp == ".." {
				return fmt.Errorf("tarstore: refused traversal %q", hdr.Name)
			}
		}
		target := filepath.Join(dst, clean)
		switch hdr.Typeflag {
		case tar.TypeDir:
			if err := os.MkdirAll(target, os.FileMode(hdr.Mode)&os.ModePerm); err != nil {
				return err
			}
		case tar.TypeReg, tar.TypeRegA:
			if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
				return err
			}
			f, err := os.OpenFile(target, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, os.FileMode(hdr.Mode)&os.ModePerm)
			if err != nil {
				return err
			}
			if _, err := io.Copy(f, tr); err != nil {
				f.Close()
				return err
			}
			if err := f.Close(); err != nil {
				return err
			}
		case tar.TypeSymlink:
			_ = os.MkdirAll(filepath.Dir(target), 0o755)
			_ = os.Remove(target)
			if err := os.Symlink(hdr.Linkname, target); err != nil {
				return err
			}
		case tar.TypeLink:
			_ = os.MkdirAll(filepath.Dir(target), 0o755)
			linkTarget := filepath.Join(dst, filepath.Clean("/"+hdr.Linkname))
			_ = os.Remove(target)
			if err := os.Link(linkTarget, target); err != nil {
				return err
			}
		}
	}
}

// wipeDir removes every entry under d but keeps d itself.
func wipeDir(d string) error {
	entries, err := os.ReadDir(d)
	if err != nil {
		return err
	}
	for _, e := range entries {
		if err := os.RemoveAll(filepath.Join(d, e.Name())); err != nil {
			return err
		}
	}
	return nil
}

// Compile-time interface check.
var _ cache.LayerStore = (*Store)(nil)
