package oci

import (
	"archive/tar"
	"bytes"
	"context"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// makeTar constructs an in-memory tar containing the supplied entries.
// `entries` keys are paths inside the tar; values are file contents (use a
// nil value to mark a directory entry).
func makeTar(t *testing.T, entries map[string]*tarEntry) io.Reader {
	t.Helper()
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	for name, e := range entries {
		hdr := &tar.Header{Name: name, Mode: int64(e.mode)}
		if e.isDir {
			hdr.Typeflag = tar.TypeDir
		} else if e.linkTo != "" {
			hdr.Typeflag = tar.TypeSymlink
			hdr.Linkname = e.linkTo
		} else {
			hdr.Typeflag = tar.TypeReg
			hdr.Size = int64(len(e.body))
		}
		require.NoError(t, tw.WriteHeader(hdr))
		if !e.isDir && e.linkTo == "" {
			_, err := tw.Write([]byte(e.body))
			require.NoError(t, err)
		}
	}
	require.NoError(t, tw.Close())
	return &buf
}

type tarEntry struct {
	body   string
	linkTo string
	mode   uint32
	isDir  bool
}

func TestExtractTar_FilesAndSymlinksAndDirs(t *testing.T) {
	dst := t.TempDir()
	in := makeTar(t, map[string]*tarEntry{
		"etc/":           {isDir: true, mode: 0o755},
		"etc/os-release": {body: "ID=debian\n", mode: 0o644},
		"sbin/":          {isDir: true, mode: 0o755},
		"sbin/init":      {body: "ELFinit", mode: 0o755},
		"init":           {linkTo: "sbin/init", mode: 0o777},
	})
	require.NoError(t, extractTar(in, dst))

	body, err := os.ReadFile(filepath.Join(dst, "etc/os-release"))
	require.NoError(t, err)
	require.Equal(t, "ID=debian\n", string(body))

	target, err := os.Readlink(filepath.Join(dst, "init"))
	require.NoError(t, err)
	require.Equal(t, "sbin/init", target)

	st, err := os.Stat(filepath.Join(dst, "sbin/init"))
	require.NoError(t, err)
	require.Equal(t, os.FileMode(0o755), st.Mode().Perm())
}

func TestExtractTar_RejectsTraversal(t *testing.T) {
	in := makeTar(t, map[string]*tarEntry{
		"../escape": {body: "x", mode: 0o644},
	})
	err := extractTar(in, t.TempDir())
	require.Error(t, err)
	require.Contains(t, err.Error(), "traversal")
}

func TestResolved_PinnedReference(t *testing.T) {
	r := Resolved{
		Reference: "debian:stable",
		Image:     "index.docker.io/library/debian",
		Digest:    "sha256:abc",
	}
	require.Equal(t, "index.docker.io/library/debian@sha256:abc", r.PinnedReference())
}

func TestEnsureExtractedAt(t *testing.T) {
	empty := t.TempDir()
	require.Error(t, EnsureExtractedAt(empty))

	full := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(full, "f"), []byte("x"), 0o644))
	require.NoError(t, EnsureExtractedAt(full))
}

// TestResolve_ParsesReferenceFormat exercises the input parsing without
// hitting a network. Resolve will fail because no registry is reachable on
// the bogus host, so we check we get the expected error wrapping.
func TestResolve_ParsesReferenceFormat(t *testing.T) {
	_, err := Resolve(context.Background(), "this is not a valid reference")
	require.Error(t, err)
	require.True(t,
		strings.Contains(err.Error(), "parse reference") ||
			strings.Contains(err.Error(), "could not parse reference"),
		"got: %v", err)
}
