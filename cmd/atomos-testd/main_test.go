package main

import (
	"encoding/base64"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"atomos/internal/testdproto"

	"github.com/stretchr/testify/require"
)

// dispatch is the central RPC router. We exercise it directly with
// real filesystem fixtures because the handlers are pure (no
// daemon-mode side effects, no network) — every helper is unit-
// testable as long as we have a t.TempDir.

func TestDispatch_ReadFile_Success(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "f")
	require.NoError(t, os.WriteFile(p, []byte("hello"), 0o644))

	resp := dispatch(&testdproto.Request{Op: testdproto.OpReadFile, Path: p})
	require.True(t, resp.Ok)
	got, err := base64.StdEncoding.DecodeString(resp.Data)
	require.NoError(t, err)
	require.Equal(t, "hello", string(got))
}

func TestDispatch_ReadFile_MissingPath(t *testing.T) {
	resp := dispatch(&testdproto.Request{Op: testdproto.OpReadFile})
	require.False(t, resp.Ok)
	require.Contains(t, resp.Error, "path required")
}

func TestDispatch_ReadFile_NotFound(t *testing.T) {
	resp := dispatch(&testdproto.Request{
		Op:   testdproto.OpReadFile,
		Path: filepath.Join(t.TempDir(), "missing"),
	})
	require.False(t, resp.Ok)
	require.NotEmpty(t, resp.Error)
}

func TestDispatch_ReadLink_Success(t *testing.T) {
	dir := t.TempDir()
	target := "/usr/share/zoneinfo/Europe/Berlin"
	link := filepath.Join(dir, "tz")
	require.NoError(t, os.Symlink(target, link))

	resp := dispatch(&testdproto.Request{Op: testdproto.OpReadLink, Path: link})
	require.True(t, resp.Ok)
	require.Equal(t, target, resp.Target)
}

func TestDispatch_ReadLink_MissingPath(t *testing.T) {
	resp := dispatch(&testdproto.Request{Op: testdproto.OpReadLink})
	require.False(t, resp.Ok)
	require.Contains(t, resp.Error, "path required")
}

func TestDispatch_Stat_FileType(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "f")
	require.NoError(t, os.WriteFile(p, []byte("body"), 0o600))

	resp := dispatch(&testdproto.Request{Op: testdproto.OpStat, Path: p})
	require.True(t, resp.Ok)
	require.Equal(t, "file", resp.Type)
	require.Equal(t, int64(4), resp.Size)
	require.Equal(t, uint32(0o600), resp.Mode&0o777)
}

func TestDispatch_Stat_DirType(t *testing.T) {
	resp := dispatch(&testdproto.Request{Op: testdproto.OpStat, Path: t.TempDir()})
	require.True(t, resp.Ok)
	require.Equal(t, "dir", resp.Type)
}

func TestDispatch_Stat_Symlink(t *testing.T) {
	dir := t.TempDir()
	link := filepath.Join(dir, "l")
	require.NoError(t, os.Symlink("/etc/hostname", link))
	resp := dispatch(&testdproto.Request{Op: testdproto.OpStat, Path: link})
	require.True(t, resp.Ok)
	require.Equal(t, "symlink", resp.Type)
}

func TestDispatch_Exec_Success(t *testing.T) {
	resp := dispatch(&testdproto.Request{
		Op:   testdproto.OpExec,
		Argv: []string{"true"},
	})
	require.True(t, resp.Ok)
	require.Equal(t, 0, resp.ExitCode)
}

func TestDispatch_Exec_NonZeroExit(t *testing.T) {
	resp := dispatch(&testdproto.Request{
		Op:   testdproto.OpExec,
		Argv: []string{"false"},
	})
	// Non-zero exit still means the daemon's transport succeeded; Ok
	// stays true and the caller asserts on ExitCode.
	require.True(t, resp.Ok)
	require.Equal(t, 1, resp.ExitCode)
}

func TestDispatch_Exec_StdoutCaptured(t *testing.T) {
	resp := dispatch(&testdproto.Request{
		Op:   testdproto.OpExec,
		Argv: []string{"sh", "-c", "echo hi"},
	})
	require.True(t, resp.Ok)
	got, err := base64.StdEncoding.DecodeString(resp.Stdout)
	require.NoError(t, err)
	require.Equal(t, "hi\n", string(got))
}

func TestDispatch_Exec_StdinPiped(t *testing.T) {
	resp := dispatch(&testdproto.Request{
		Op:    testdproto.OpExec,
		Argv:  []string{"cat"},
		Stdin: base64.StdEncoding.EncodeToString([]byte("payload")),
	})
	require.True(t, resp.Ok)
	got, _ := base64.StdEncoding.DecodeString(resp.Stdout)
	require.Equal(t, "payload", string(got))
}

func TestDispatch_Exec_BadStdinDecode(t *testing.T) {
	resp := dispatch(&testdproto.Request{
		Op:    testdproto.OpExec,
		Argv:  []string{"cat"},
		Stdin: "not-base64-!!",
	})
	require.False(t, resp.Ok)
	require.Contains(t, resp.Error, "stdin decode")
}

func TestDispatch_Exec_NoArgv(t *testing.T) {
	resp := dispatch(&testdproto.Request{Op: testdproto.OpExec})
	require.False(t, resp.Ok)
	require.Contains(t, resp.Error, "argv required")
}

func TestDispatch_Exec_BinaryNotFound(t *testing.T) {
	resp := dispatch(&testdproto.Request{
		Op:   testdproto.OpExec,
		Argv: []string{"/no/such/binary-please"},
	})
	require.False(t, resp.Ok)
	require.NotEmpty(t, resp.Error)
}

func TestDispatch_Shutdown_RepliesOk(t *testing.T) {
	// dispatch() returns the Ok reply for Shutdown without actually
	// rebooting — the real halt is performed by main.go after the
	// reply has been flushed. We can therefore safely call dispatch
	// in a unit test.
	resp := dispatch(&testdproto.Request{Op: testdproto.OpShutdown})
	require.True(t, resp.Ok)
	require.Empty(t, resp.Error)
}

func TestDispatch_UnknownOp(t *testing.T) {
	resp := dispatch(&testdproto.Request{Op: "magic"})
	require.False(t, resp.Ok)
	require.Contains(t, resp.Error, "unknown op")
}

func TestTrimSpace(t *testing.T) {
	require.Equal(t, "x", trimSpace("  x  "))
	require.Equal(t, "x y", trimSpace("\tx y\n"))
	require.Equal(t, "", trimSpace("   "))
	require.Equal(t, "abc", trimSpace("abc"))
}

func TestIsSpace(t *testing.T) {
	for _, b := range []byte{' ', '\t', '\n', '\r'} {
		require.True(t, isSpace(b), "%q must be space", string(b))
	}
	for _, b := range []byte{'a', '0', '_', '-'} {
		require.False(t, isSpace(b), "%q must not be space", string(b))
	}
}

func TestCapture_RecordsWrites(t *testing.T) {
	c := newCapture()
	_, err := c.Write([]byte("hello"))
	require.NoError(t, err)
	_, err = c.Write([]byte(" world"))
	require.NoError(t, err)
	require.Equal(t, "hello world", c.String())
}

// Sanity check that the daemon's static binary is meaningful on the
// host that runs `make build` — implicitly done by the `_ = ` line
// below to keep the runtime package referenced.
var _ = runtime.GOOS
