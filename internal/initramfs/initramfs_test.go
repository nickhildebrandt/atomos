package initramfs

import (
	"bytes"
	"io"
	"os"
	"path/filepath"
	"testing"

	"github.com/cavaliergopher/cpio"
	"github.com/klauspost/compress/zstd"
	"github.com/stretchr/testify/require"
)

// makeRootfs writes a tiny tree under root.
func makeRootfs(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	must := func(p string, body []byte, mode os.FileMode) {
		t.Helper()
		full := filepath.Join(root, p)
		require.NoError(t, os.MkdirAll(filepath.Dir(full), 0o755))
		require.NoError(t, os.WriteFile(full, body, mode))
	}
	must("sbin/init", []byte("#!/bin/sh\nexit 0\n"), 0o755)
	must("etc/os-release", []byte("ID=test\n"), 0o644)
	must("usr/share/x", []byte("data"), 0o644)
	return root
}

func TestEnsureInit_PrefersSbinInit(t *testing.T) {
	root := makeRootfs(t)
	require.NoError(t, EnsureInitSymlink(root))
	target, err := os.Readlink(filepath.Join(root, "init"))
	require.NoError(t, err)
	require.Equal(t, "sbin/init", target)
}

func TestEnsureInit_FallsBackToSystemd(t *testing.T) {
	root := t.TempDir()
	require.NoError(t, os.MkdirAll(filepath.Join(root, "lib/systemd"), 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(root, "lib/systemd/systemd"), []byte("ELF"), 0o755))
	require.NoError(t, EnsureInitSymlink(root))
	target, err := os.Readlink(filepath.Join(root, "init"))
	require.NoError(t, err)
	require.Equal(t, "lib/systemd/systemd", target)
}

func TestEnsureInit_ErrorIfNeither(t *testing.T) {
	root := t.TempDir()
	require.Error(t, EnsureInitSymlink(root))
}

func TestEnsureInit_Idempotent(t *testing.T) {
	root := makeRootfs(t)
	require.NoError(t, EnsureInitSymlink(root))
	require.NoError(t, EnsureInitSymlink(root))
	target, _ := os.Readlink(filepath.Join(root, "init"))
	require.Equal(t, "sbin/init", target)
}

func TestBuild_E2E_RoundTrip(t *testing.T) {
	root := makeRootfs(t)
	dst := filepath.Join(t.TempDir(), "initramfs.zst")
	require.NoError(t, Build(root, dst, 3))

	in, err := os.Open(dst)
	require.NoError(t, err)
	defer in.Close()
	zr, err := zstd.NewReader(in)
	require.NoError(t, err)
	defer zr.Close()

	cr := cpio.NewReader(zr)
	found := map[string]bool{}
	for {
		hdr, err := cr.Next()
		if err == io.EOF {
			break
		}
		require.NoError(t, err)
		found[hdr.Name] = true
		if hdr.Name == "etc/os-release" {
			body, err := io.ReadAll(cr)
			require.NoError(t, err)
			require.Equal(t, "ID=test\n", string(body))
		}
	}
	require.True(t, found["sbin/init"], "sbin/init missing from initramfs: %v", keys(found))
	require.True(t, found["init"], "/init symlink missing")
	require.True(t, found["etc/os-release"])
	require.True(t, found["usr/share/x"])
}

func TestWriteCPIO_ToBuffer(t *testing.T) {
	root := makeRootfs(t)
	require.NoError(t, EnsureInitSymlink(root))
	var buf bytes.Buffer
	require.NoError(t, WriteCPIO(root, &buf))
	require.Greater(t, buf.Len(), 0)
}

func keys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	return out
}
