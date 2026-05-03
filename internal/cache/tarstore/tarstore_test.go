package tarstore

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"atomos/internal/cache"

	"github.com/stretchr/testify/require"
)

func newStore(t *testing.T) *Store {
	t.Helper()
	s, err := New(t.TempDir())
	require.NoError(t, err)
	return s
}

// makeTree populates dst with a small but representative file tree.
func makeTree(t *testing.T, dst string, entries map[string]string) {
	t.Helper()
	for path, content := range entries {
		full := filepath.Join(dst, path)
		require.NoError(t, os.MkdirAll(filepath.Dir(full), 0o755))
		require.NoError(t, os.WriteFile(full, []byte(content), 0o644))
	}
}

func TestNew_CreatesLayout(t *testing.T) {
	dir := t.TempDir()
	_, err := New(dir)
	require.NoError(t, err)
	for _, sub := range []string{"blobs/sha256", "manifests"} {
		st, err := os.Stat(filepath.Join(dir, sub))
		require.NoError(t, err)
		require.True(t, st.IsDir())
	}
}

func TestHas_FalseForMissing(t *testing.T) {
	s := newStore(t)
	got, err := s.Has(cache.New([]byte("nope")))
	require.NoError(t, err)
	require.False(t, got)
}

func TestCommitAndRestore_RoundTrip(t *testing.T) {
	s := newStore(t)
	work := t.TempDir()
	makeTree(t, work, map[string]string{
		"etc/hostname":          "example\n",
		"sbin/init":             "#!/bin/sh\n",
		"usr/share/doc/README":  "hello world\n",
	})
	require.NoError(t, os.Symlink("sbin/init", filepath.Join(work, "init")))

	key := cache.New([]byte("L1"))
	require.NoError(t, s.Commit(cache.Digest{}, key, work, cache.LayerMeta{
		StepID:    "kernel",
		ModuleID:  "kernel-install",
		CreatedAt: time.Now(),
	}))

	has, err := s.Has(key)
	require.NoError(t, err)
	require.True(t, has)

	out := t.TempDir()
	require.NoError(t, s.Restore(key, out))

	body, err := os.ReadFile(filepath.Join(out, "etc/hostname"))
	require.NoError(t, err)
	require.Equal(t, "example\n", string(body))

	target, err := os.Readlink(filepath.Join(out, "init"))
	require.NoError(t, err)
	require.Equal(t, "sbin/init", target)
}

func TestRestore_ErrorsOnMissing(t *testing.T) {
	s := newStore(t)
	err := s.Restore(cache.New([]byte("nope")), t.TempDir())
	require.ErrorIs(t, err, cache.ErrNotFound)
}

func TestGarbageCollect_RemovesUnreachable(t *testing.T) {
	s := newStore(t)
	work := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(work, "f"), []byte("x"), 0o644))

	k1 := cache.New([]byte("L1"))
	k2 := cache.New([]byte("L2"))
	k3 := cache.New([]byte("L3"))
	now := time.Now()
	require.NoError(t, s.Commit(cache.Digest{}, k1, work, cache.LayerMeta{CreatedAt: now}))
	require.NoError(t, s.Commit(k1, k2, work, cache.LayerMeta{CreatedAt: now}))
	require.NoError(t, s.Commit(cache.Digest{}, k3, work, cache.LayerMeta{CreatedAt: now}))

	require.NoError(t, s.GarbageCollect([]cache.Digest{k2}))

	has, err := s.Has(k1)
	require.NoError(t, err)
	require.True(t, has, "L1 must remain — reachable as parent of L2")

	has, err = s.Has(k2)
	require.NoError(t, err)
	require.True(t, has)

	has, err = s.Has(k3)
	require.NoError(t, err)
	require.False(t, has, "L3 must be removed — unreachable")
}

func TestBackend_Identifier(t *testing.T) {
	require.Equal(t, "tar", newStore(t).Backend())
}

func TestInvalidate_RemovesBlobAndManifest(t *testing.T) {
	s := newStore(t)
	work := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(work, "f"), []byte("x"), 0o644))

	k := cache.New([]byte("L"))
	require.NoError(t, s.Commit(cache.Digest{}, k, work, cache.LayerMeta{CreatedAt: time.Now()}))

	require.NoError(t, s.Invalidate(k))
	has, err := s.Has(k)
	require.NoError(t, err)
	require.False(t, has, "blob must be gone after Invalidate")
}

func TestInvalidate_IdempotentOnMissing(t *testing.T) {
	s := newStore(t)
	require.NoError(t, s.Invalidate(cache.New([]byte("never-existed"))))
}

func TestNewWorkdir_AndRemove(t *testing.T) {
	s := newStore(t)
	parent := t.TempDir()
	workdir, err := s.NewWorkdir(parent)
	require.NoError(t, err)
	st, err := os.Stat(workdir)
	require.NoError(t, err)
	require.True(t, st.IsDir())

	require.NoError(t, s.RemoveWorkdir(workdir))
	_, err = os.Stat(workdir)
	require.Error(t, err, "workdir must be removed")
}

func TestRemoveWorkdir_MissingIsNoOp(t *testing.T) {
	s := newStore(t)
	// RemoveAll on a missing path returns nil.
	require.NoError(t, s.RemoveWorkdir(t.TempDir()+"/never-existed"))
}
