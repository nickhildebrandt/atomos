package helpers

import (
	"testing"

	"atomos/internal/modulekit/mockctx"

	"github.com/stretchr/testify/require"
)

func TestWriteIfChanged_NoOpOnEqual(t *testing.T) {
	c := mockctx.New(t)
	require.NoError(t, c.Rfs.WriteFile("etc/hostname", []byte("x\n"), 0o644))
	require.NoError(t, WriteIfChanged(c.Rfs, "etc/hostname", []byte("x\n"), 0o644))
	body, err := c.Rfs.ReadFile("etc/hostname")
	require.NoError(t, err)
	require.Equal(t, "x\n", string(body))
}

func TestWriteIfChanged_OverwritesOnDifferent(t *testing.T) {
	c := mockctx.New(t)
	require.NoError(t, c.Rfs.WriteFile("etc/hostname", []byte("a\n"), 0o644))
	require.NoError(t, WriteIfChanged(c.Rfs, "etc/hostname", []byte("b\n"), 0o644))
	body, err := c.Rfs.ReadFile("etc/hostname")
	require.NoError(t, err)
	require.Equal(t, "b\n", string(body))
}

func TestEnsureLine_AppendsWhenMissing(t *testing.T) {
	c := mockctx.New(t)
	require.NoError(t, EnsureLine(c.Rfs, "etc/hosts", "127.0.0.1 host", 0o644))
	require.NoError(t, EnsureLine(c.Rfs, "etc/hosts", "127.0.0.1 host", 0o644))
	body, err := c.Rfs.ReadFile("etc/hosts")
	require.NoError(t, err)
	require.Equal(t, "127.0.0.1 host\n", string(body))
}

func TestEnsureLine_AppendsAfterExistingFileMissingNewline(t *testing.T) {
	c := mockctx.New(t)
	require.NoError(t, c.Rfs.WriteFile("etc/hosts", []byte("first"), 0o644))
	require.NoError(t, EnsureLine(c.Rfs, "etc/hosts", "second", 0o644))
	body, err := c.Rfs.ReadFile("etc/hosts")
	require.NoError(t, err)
	require.Equal(t, "first\nsecond\n", string(body))
}
