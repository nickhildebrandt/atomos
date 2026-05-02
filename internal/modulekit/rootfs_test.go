package modulekit

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestRootfs_WriteRead(t *testing.T) {
	dir := t.TempDir()
	r := NewRootfs(dir)
	require.NoError(t, r.WriteFile("etc/hostname", []byte("x\n"), 0o644))
	body, err := r.ReadFile("etc/hostname")
	require.NoError(t, err)
	require.Equal(t, "x\n", string(body))
}

func TestRootfs_RejectsTraversal(t *testing.T) {
	dir := t.TempDir()
	require.NoError(t, os.MkdirAll(filepath.Join(dir, "rootfs"), 0o755))
	r := NewRootfs(filepath.Join(dir, "rootfs"))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "secret"), []byte("nope"), 0o600))

	err := r.WriteFile("../secret", []byte("hi"), 0o644)
	require.Error(t, err)
	require.Contains(t, err.Error(), "escapes root")

	_, err = r.ReadFile("../secret")
	require.Error(t, err)
}

func TestRootfs_AppendCreates(t *testing.T) {
	r := NewRootfs(t.TempDir())
	require.NoError(t, r.AppendFile("etc/hosts", []byte("127.0.0.1 a\n"), 0o644))
	require.NoError(t, r.AppendFile("etc/hosts", []byte("127.0.0.1 b\n"), 0o644))
	body, err := r.ReadFile("etc/hosts")
	require.NoError(t, err)
	require.Equal(t, "127.0.0.1 a\n127.0.0.1 b\n", string(body))
}

func TestRootfs_SymlinkAndStat(t *testing.T) {
	r := NewRootfs(t.TempDir())
	require.NoError(t, r.WriteFile("sbin/init", []byte("#"), 0o755))
	require.NoError(t, r.Symlink("sbin/init", "init"))
	st, err := r.Stat("init")
	require.NoError(t, err)
	require.NotZero(t, st.Mode()&os.ModeSymlink)
}

func TestRootfs_MkdirAllAndChmod(t *testing.T) {
	r := NewRootfs(t.TempDir())
	require.NoError(t, r.MkdirAll("etc/skel", 0o755))
	require.NoError(t, r.Chmod("etc/skel", 0o700))
	st, err := r.Stat("etc/skel")
	require.NoError(t, err)
	require.Equal(t, os.FileMode(0o700), st.Mode().Perm())
}

func TestRootfs_RejectsEmpty(t *testing.T) {
	r := NewRootfs(t.TempDir())
	_, err := r.ReadFile("")
	require.Error(t, err)
}
