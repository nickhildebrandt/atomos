package executor

import (
	"log/slog"
	"os"
	"path/filepath"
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

func TestReadSubIDFile_MatchesByUsername(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "subuid")
	body := "# comment line\n\nroot:0:65536\nalice:100000:65536\nbob:200000:1000\n"
	require.NoError(t, os.WriteFile(p, []byte(body), 0o644))

	got, err := readSubIDFile(p, "alice", "1234")
	require.NoError(t, err)
	require.Equal(t, uint32(100000), got.Start)
	require.Equal(t, uint32(65536), got.Count)
}

func TestReadSubIDFile_MatchesByNumericID(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "subuid")
	require.NoError(t, os.WriteFile(p, []byte("1234:300000:1000\n"), 0o644))

	got, err := readSubIDFile(p, "no-such-user", "1234")
	require.NoError(t, err)
	require.Equal(t, uint32(300000), got.Start)
	require.Equal(t, uint32(1000), got.Count)
}

func TestReadSubIDFile_NoEntry(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "subuid")
	require.NoError(t, os.WriteFile(p, []byte("other:100000:65536\n"), 0o644))

	_, err := readSubIDFile(p, "alice", "1234")
	require.Error(t, err)
	require.Contains(t, err.Error(), "no entry")
}

func TestReadSubIDFile_TolerantOfMalformedLines(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "subuid")
	body := "garbage\nalice:notanumber:65536\nalice:100000:also-bad\nalice:100000:65536\n"
	require.NoError(t, os.WriteFile(p, []byte(body), 0o644))

	got, err := readSubIDFile(p, "alice", "1234")
	require.NoError(t, err)
	require.Equal(t, uint32(100000), got.Start)
	require.Equal(t, uint32(65536), got.Count)
}

func TestReadSubIDFile_MissingFile(t *testing.T) {
	_, err := readSubIDFile(filepath.Join(t.TempDir(), "nope"), "alice", "1234")
	require.Error(t, err)
}
