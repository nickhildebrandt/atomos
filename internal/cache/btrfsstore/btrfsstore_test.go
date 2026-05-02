package btrfsstore

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"atomos/internal/cache"

	"github.com/stretchr/testify/require"
)

// canBtrfs reports whether the test environment supports running the btrfs
// suite end-to-end (root path is btrfs and `btrfs` is on PATH).
func canBtrfs(t *testing.T) (bool, string) {
	t.Helper()
	if _, err := exec.LookPath("btrfs"); err != nil {
		return false, "btrfs binary not on PATH"
	}
	dir := t.TempDir()
	if err := requireBtrfs(dir); err != nil {
		return false, "tmpdir not on btrfs"
	}
	return true, ""
}

func TestNew_NotBtrfs_ReturnsErrNotBtrfs(t *testing.T) {
	// /dev/shm is tmpfs on most distros; this confirms the negative path.
	if st, err := os.Stat("/dev/shm"); err != nil || !st.IsDir() {
		t.Skip("/dev/shm not present")
	}
	dir, err := os.MkdirTemp("/dev/shm", "btrfsstore-test-")
	if err != nil {
		t.Skipf("cannot create tmpdir on tmpfs: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })

	_, err = New(dir)
	require.True(t, errors.Is(err, ErrNotBtrfs), "got: %v", err)
}

func TestRoundTrip(t *testing.T) {
	ok, why := canBtrfs(t)
	if !ok {
		t.Skipf("btrfs unavailable: %s", why)
	}

	root := t.TempDir()
	store, err := New(root)
	require.NoError(t, err)
	require.Equal(t, "btrfs", store.Backend())

	// We need workdir to itself be a subvolume so btrfs can snapshot it.
	work := filepath.Join(t.TempDir(), "work")
	require.NoError(t, runBtrfs("subvolume", "create", work))
	t.Cleanup(func() { _ = runBtrfs("subvolume", "delete", work) })
	require.NoError(t, os.WriteFile(filepath.Join(work, "f"), []byte("x"), 0o644))

	k := cache.New([]byte("L1"))
	require.NoError(t, store.Commit(cache.Digest{}, k, work, cache.LayerMeta{
		StepID: "kernel", ModuleID: "kernel-install", CreatedAt: time.Now(),
	}))
	t.Cleanup(func() { _ = store.Delete(k) })

	has, err := store.Has(k)
	require.NoError(t, err)
	require.True(t, has)

	out := filepath.Join(t.TempDir(), "restored")
	require.NoError(t, store.Restore(k, out))
	t.Cleanup(func() { _ = runBtrfs("subvolume", "delete", out) })

	body, err := os.ReadFile(filepath.Join(out, "f"))
	require.NoError(t, err)
	require.Equal(t, "x", string(body))
}
