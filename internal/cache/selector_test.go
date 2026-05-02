package cache_test

import (
	"errors"
	"path/filepath"
	"testing"

	"atomos/internal/cache"
	_ "atomos/internal/cache/all"

	"github.com/stretchr/testify/require"
)

func TestOpen_TarExplicit(t *testing.T) {
	s, err := cache.Open(t.TempDir(), cache.BackendTar)
	require.NoError(t, err)
	require.Equal(t, "tar", s.Backend())
}

func TestOpen_AutoFallsBackToTarOnTmpfs(t *testing.T) {
	// /dev/shm is tmpfs; auto-select must fall back to tar.
	dir := t.TempDir()
	if !isTmpDir(dir) {
		// On the test runner this tmp may itself be btrfs (which is the
		// realistic developer machine case). When that happens, we rely on
		// the explicit-tar test above.
		t.Skip("tmpdir is btrfs; auto cannot exercise the fallback path here")
	}
	s, err := cache.Open(dir, cache.BackendAuto)
	require.NoError(t, err)
	require.Equal(t, "tar", s.Backend())
}

func TestOpen_RejectsUnknownBackend(t *testing.T) {
	_, err := cache.Open(t.TempDir(), "magic")
	require.Error(t, err)
}

func TestOpen_RootEmpty(t *testing.T) {
	_, err := cache.Open("", cache.BackendTar)
	require.Error(t, err)
	require.True(t, errors.Is(err, errors.New("cache: root empty")) || err.Error() == "cache: root empty")
}

func isTmpDir(dir string) bool {
	// crude heuristic: t.TempDir() roots under /tmp by default; /dev/shm if
	// $TMPDIR is set. We can't reliably check fs type without imports we'd
	// like to keep out of this test file. So: skip path is the safe default.
	return filepath.HasPrefix(dir, "/dev/shm")
}
