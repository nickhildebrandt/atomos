package executor

import (
	"log/slog"
	"testing"

	"atomos/internal/modulekit"

	"github.com/stretchr/testify/require"
)

func TestNew_StoresRootfs(t *testing.T) {
	e := New("/tmp/x", slog.Default())
	require.Equal(t, "/tmp/x", e.Rootfs())
}

func TestRun_RejectsEmptyArgv(t *testing.T) {
	e := New(t.TempDir(), slog.Default())
	err := e.Run(nil, modulekit.RunOptions{})
	require.Error(t, err)
	require.Contains(t, err.Error(), "empty argv")
}

func TestBuildArgv_NoFakeroot(t *testing.T) {
	got, err := buildArgv([]string{"echo", "hi"}, false)
	require.NoError(t, err)
	require.Equal(t, []string{"echo", "hi"}, got)
}

func TestBuildArgv_WithFakeroot(t *testing.T) {
	got, err := buildArgv([]string{"apt-get", "install", "vim"}, true)
	require.NoError(t, err)
	require.Equal(t, []string{"fakeroot", "--", "apt-get", "install", "vim"}, got)
}

func TestBuildArgv_Empty(t *testing.T) {
	_, err := buildArgv(nil, false)
	require.Error(t, err)
	_, err = buildArgv(nil, true)
	require.Error(t, err)
}
