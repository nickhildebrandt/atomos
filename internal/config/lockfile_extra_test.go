package config

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestLockfile_WriteTo(t *testing.T) {
	l := &Lockfile{
		Schema: LockfileSchemaVersion,
		Bootstrap: ResolvedBootstrap{
			ResolvedImage: "debian@sha256:abc",
			ResolvedAt:    time.Now(),
		},
	}
	var buf bytes.Buffer
	n, err := l.WriteTo(&buf)
	require.NoError(t, err)
	require.Greater(t, n, int64(0))
	require.Contains(t, buf.String(), "debian@sha256:abc")
}

func TestLoadLockfile_ParseError(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "bad.lock")
	require.NoError(t, os.WriteFile(path, []byte(":\nnot:: yaml::"), 0o644))
	_, err := LoadLockfile(path)
	require.Error(t, err)
}

func TestLoadFile(t *testing.T) {
	dir := t.TempDir()
	yaml := `
schema: 1
name: from-file
`
	path := filepath.Join(dir, "atomos.yaml")
	require.NoError(t, os.WriteFile(path, []byte(yaml), 0o644))

	c, err := LoadFile(path)
	require.NoError(t, err)
	require.Equal(t, "from-file", c.Name)
}

func TestLoadFile_Missing(t *testing.T) {
	_, err := LoadFile(filepath.Join(t.TempDir(), "missing.yaml"))
	require.Error(t, err)
}
