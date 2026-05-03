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
// suite end-to-end (root path is btrfs and `btrfs` is on PATH). It picks
// a working directory under $HOME/.cache/atomos-test rather than
// t.TempDir() because tmpfs at /tmp would skip the suite even on hosts
// whose home filesystem is btrfs.
func canBtrfs(t *testing.T) (string, bool, string) {
	t.Helper()
	if _, err := exec.LookPath("btrfs"); err != nil {
		return "", false, "btrfs binary not on PATH"
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", false, "no home dir"
	}
	base := filepath.Join(home, ".cache", "atomos-test")
	if err := os.MkdirAll(base, 0o755); err != nil {
		return "", false, "mkdir test base: " + err.Error()
	}
	dir, err := os.MkdirTemp(base, "btrfs-")
	if err != nil {
		return "", false, "mktempdir: " + err.Error()
	}
	if err := requireBtrfs(dir); err != nil {
		_ = os.RemoveAll(dir)
		return "", false, "test base not on btrfs"
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	return dir, true, ""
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

func TestBackend_Identifier(t *testing.T) {
	require.Equal(t, "btrfs", (&Store{}).Backend())
}

func TestRunBtrfs_BadInvocation(t *testing.T) {
	if _, err := exec.LookPath("btrfs"); err != nil {
		t.Skip("btrfs binary not on PATH")
	}
	err := runBtrfs("definitely-not-a-subcommand")
	require.Error(t, err)
	require.Contains(t, err.Error(), "btrfsstore:")
}

func TestRoundTrip(t *testing.T) {
	dir, ok, why := canBtrfs(t)
	if !ok {
		t.Skipf("btrfs unavailable: %s", why)
	}

	store, err := New(dir)
	require.NoError(t, err)
	require.Equal(t, "btrfs", store.Backend())

	// The store's NewWorkdir creates a subvolume we can write to.
	work, err := store.NewWorkdir(dir)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(filepath.Join(work, "f"), []byte("x"), 0o644))

	k := cache.New([]byte("L1"))
	require.NoError(t, store.Commit(cache.Digest{}, k, work, cache.LayerMeta{
		StepID: "kernel", ModuleID: "kernel-install", CreatedAt: time.Now(),
	}))
	t.Cleanup(func() { _ = store.Delete(k) })

	has, err := store.Has(k)
	require.NoError(t, err)
	require.True(t, has)

	// LoadMeta returns the manifest we wrote at Commit time.
	meta, err := store.LoadMeta(k)
	require.NoError(t, err)
	require.Equal(t, "kernel", meta.StepID)
	require.Equal(t, "kernel-install", meta.ModuleID)

	out := filepath.Join(dir, "restored")
	require.NoError(t, store.Restore(k, out))
	t.Cleanup(func() { _ = store.RemoveWorkdir(out) })

	body, err := os.ReadFile(filepath.Join(out, "f"))
	require.NoError(t, err)
	require.Equal(t, "x", string(body))
}

func TestInvalidate(t *testing.T) {
	dir, ok, why := canBtrfs(t)
	if !ok {
		t.Skipf("btrfs unavailable: %s", why)
	}
	store, err := New(dir)
	require.NoError(t, err)

	// Invalidate is a no-op when nothing is committed at the key.
	require.NoError(t, store.Invalidate(cache.New([]byte("never-committed"))))

	// Commit a layer, then invalidate it.
	work, err := store.NewWorkdir(dir)
	require.NoError(t, err)
	k := cache.New([]byte("inv-test"))
	require.NoError(t, store.Commit(cache.Digest{}, k, work, cache.LayerMeta{CreatedAt: time.Now()}))

	require.NoError(t, store.Invalidate(k))
	has, err := store.Has(k)
	require.NoError(t, err)
	require.False(t, has, "Has must report false after Invalidate")
}

func TestGarbageCollect(t *testing.T) {
	dir, ok, why := canBtrfs(t)
	if !ok {
		t.Skipf("btrfs unavailable: %s", why)
	}
	store, err := New(dir)
	require.NoError(t, err)

	// Two layers; keep only the second.
	w1, err := store.NewWorkdir(dir)
	require.NoError(t, err)
	w2, err := store.NewWorkdir(dir)
	require.NoError(t, err)
	k1 := cache.New([]byte("gc-1"))
	k2 := cache.New([]byte("gc-2"))
	require.NoError(t, store.Commit(cache.Digest{}, k1, w1, cache.LayerMeta{CreatedAt: time.Now()}))
	require.NoError(t, store.Commit(k1, k2, w2, cache.LayerMeta{CreatedAt: time.Now()}))

	require.NoError(t, store.GarbageCollect([]cache.Digest{k2}))

	// k2 must remain; k1 stays too because k2's parent points at it.
	has1, _ := store.Has(k1)
	has2, _ := store.Has(k2)
	require.True(t, has2)
	require.True(t, has1, "k1 must remain — reachable as parent of k2")

	// Now keep only an unrelated key — both should go.
	require.NoError(t, store.GarbageCollect([]cache.Digest{cache.New([]byte("unrelated"))}))
	has1, _ = store.Has(k1)
	has2, _ = store.Has(k2)
	require.False(t, has1)
	require.False(t, has2)
}
