package config

import (
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestLockfile_RoundTrip(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "atomos.lock")

	in := &Lockfile{
		Schema: LockfileSchemaVersion,
		Bootstrap: ResolvedBootstrap{
			ResolvedImage: "docker.io/library/debian@sha256:abcdef",
			ResolvedAt:    time.Date(2026, 5, 2, 10, 14, 0, 0, time.UTC),
		},
		Atomos: ResolvedAtomosBuild{Version: "0.1.0"},
	}
	require.NoError(t, in.Save(path))

	got, err := LoadLockfile(path)
	require.NoError(t, err)
	require.Equal(t, in, got)
}

func TestLockfile_MissingReturnsNilNil(t *testing.T) {
	got, err := LoadLockfile(filepath.Join(t.TempDir(), "missing.lock"))
	require.NoError(t, err)
	require.Nil(t, got)
}
