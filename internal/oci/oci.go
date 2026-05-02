// Package oci is a thin, focused wrapper over go-containerregistry that
// gives the rest of atomos exactly two operations: resolve a tag to an
// immutable digest, and pull an image into a directory on disk. Other
// concerns of go-containerregistry (signing, mutating, pushing) are
// deliberately not surfaced.
package oci

import (
	"archive/tar"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/google/go-containerregistry/pkg/crane"
	"github.com/google/go-containerregistry/pkg/name"
	"github.com/google/go-containerregistry/pkg/v1/remote"
)

// Resolved is the immutable result of resolving a tag.
type Resolved struct {
	// Reference is the input as supplied by the user, e.g. "debian:stable".
	Reference string
	// Image is the image without the tag suffix, e.g. "docker.io/library/debian".
	Image string
	// Digest is the manifest digest in "sha256:..." form.
	Digest string
}

// PinnedReference returns "<image>@<digest>" form, suitable for both lockfile
// storage and re-resolution that bypasses the tag.
func (r Resolved) PinnedReference() string {
	return r.Image + "@" + r.Digest
}

// Resolve looks up the manifest digest for ref. ref must be a tag-form
// reference like "debian:stable" or "registry.example.com/foo/bar:1.2".
func Resolve(ctx context.Context, ref string) (Resolved, error) {
	parsed, err := name.ParseReference(ref)
	if err != nil {
		return Resolved{}, fmt.Errorf("oci: parse reference %q: %w", ref, err)
	}
	desc, err := remote.Get(parsed,
		remote.WithContext(ctx),
		remote.WithTransport(http.DefaultTransport),
	)
	if err != nil {
		return Resolved{}, fmt.Errorf("oci: resolve %q: %w", ref, err)
	}
	repo := parsed.Context().String() // "registry/repo" without the tag
	return Resolved{
		Reference: ref,
		Image:     repo,
		Digest:    desc.Digest.String(),
	}, nil
}

// Pull downloads the image referenced by r into dst as an extracted root
// filesystem. The function flattens layered tarballs, applies whiteouts and
// opaque-dir markers, and removes parent metadata so the result resembles
// what `crane export` produces.
func Pull(ctx context.Context, r Resolved, dst string) error {
	if err := os.MkdirAll(dst, 0o755); err != nil {
		return fmt.Errorf("oci: mkdir %s: %w", dst, err)
	}

	parsed, err := name.ParseReference(r.PinnedReference())
	if err != nil {
		return fmt.Errorf("oci: parse pinned %q: %w", r.PinnedReference(), err)
	}
	img, err := remote.Image(parsed,
		remote.WithContext(ctx),
		remote.WithTransport(http.DefaultTransport),
	)
	if err != nil {
		return fmt.Errorf("oci: fetch %q: %w", r.PinnedReference(), err)
	}
	pr, pw := io.Pipe()
	go func() {
		defer pw.Close()
		// crane.Export streams a tar of the flattened image FS into pw.
		if err := crane.Export(img, pw); err != nil {
			pw.CloseWithError(err)
		}
	}()
	return extractTar(pr, dst)
}

// PullByRef is a convenience helper for tests and one-shot CLI users that
// just want to pull a tag-form ref without an explicit Resolve step.
func PullByRef(ctx context.Context, ref string, dst string) error {
	r, err := Resolve(ctx, ref)
	if err != nil {
		return err
	}
	return Pull(ctx, r, dst)
}

// extractTar reads a streaming tar from r and writes its contents under
// dst. Permissions and ownership in the archive are honored modulo the
// process umask. Symlinks and hardlinks are restored. Whiteout entries
// produced by crane's flattening (already applied) do not occur here.
func extractTar(r io.Reader, dst string) error {
	tr := tar.NewReader(r)
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return fmt.Errorf("oci: tar read: %w", err)
		}
		clean := filepath.ToSlash(filepath.Clean(hdr.Name))
		if clean == ".." || strings.HasPrefix(clean, "../") {
			return fmt.Errorf("oci: refused traversal entry %q", hdr.Name)
		}
		for _, comp := range strings.Split(clean, "/") {
			if comp == ".." {
				return fmt.Errorf("oci: refused traversal entry %q", hdr.Name)
			}
		}
		target := filepath.Join(dst, clean)
		switch hdr.Typeflag {
		case tar.TypeDir:
			if err := os.MkdirAll(target, os.FileMode(hdr.Mode)&os.ModePerm); err != nil {
				return err
			}
			// Preserve setuid/setgid/sticky bits, which os.MkdirAll drops.
			_ = syscallChmod(target, uint32(hdr.Mode)&07777)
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
			_ = syscallChmod(target, uint32(hdr.Mode)&07777)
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
		case tar.TypeChar, tar.TypeBlock, tar.TypeFifo:
			// Special device files cannot be created without privileges; skip them.
			// The Debian OCI image does not include /dev nodes anyway.
			continue
		default:
			// Anything else (XGlobalHeader, sparse, etc.) is ignored.
		}
		// Best-effort timestamp restore (ignored on failure).
		if !hdr.ModTime.IsZero() {
			_ = os.Chtimes(target, time.Now(), hdr.ModTime)
		}
	}
}

// syscallChmod sets the full 12-bit Unix mode (perms + setuid/setgid/sticky)
// on path. We cannot use os.Chmod because it strips the special bits when
// converting through os.FileMode on some platforms.
func syscallChmod(path string, mode uint32) error {
	return chmodRaw(path, mode)
}

// EnsureExtractedAt is a tiny helper used by tests asserting Pull's effects.
// It returns nil if dst is a non-empty directory, an error otherwise.
func EnsureExtractedAt(dst string) error {
	entries, err := os.ReadDir(dst)
	if err != nil {
		return err
	}
	if len(entries) == 0 {
		return errors.New("oci: extracted directory is empty")
	}
	return nil
}

