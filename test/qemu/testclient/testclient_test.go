package testclient

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"atomos/internal/testdproto"
	"atomos/internal/testkit"

	"github.com/stretchr/testify/require"
)

// startFakeDaemon returns a Client connected to an in-process fake of
// atomos-testd. The fake answers a deterministic set of canned
// responses keyed on op + path, so the host-side decoding paths are
// exercised without spinning a VM.
func startFakeDaemon(t *testing.T, handler func(req *testdproto.Request) testdproto.Response) *Client {
	t.Helper()
	dir := t.TempDir()
	sock := filepath.Join(dir, "testd.sock")
	l, err := net.Listen("unix", sock)
	require.NoError(t, err)

	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		conn, err := l.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		// Send banner the real daemon would send.
		if _, err := conn.Write([]byte(`{"hello":"atomos-testd"}` + "\n")); err != nil {
			return
		}
		dec := json.NewDecoder(conn)
		enc := json.NewEncoder(conn)
		for {
			var req testdproto.Request
			if err := dec.Decode(&req); err != nil {
				if !errors.Is(err, io.EOF) {
					t.Logf("fake daemon: decode: %v", err)
				}
				return
			}
			if err := enc.Encode(handler(&req)); err != nil {
				t.Logf("fake daemon: encode: %v", err)
				return
			}
		}
	}()

	c, err := Dial(sock, 2*time.Second)
	require.NoError(t, err)
	t.Cleanup(func() {
		_ = c.Close()
		_ = l.Close()
		wg.Wait()
	})
	return c
}

func b64(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }

func TestReadFile_ReturnsDecodedBytes(t *testing.T) {
	c := startFakeDaemon(t, func(req *testdproto.Request) testdproto.Response {
		require.Equal(t, testdproto.OpReadFile, req.Op)
		require.Equal(t, "/etc/timezone", req.Path)
		return testdproto.Response{Ok: true, Data: b64("Europe/Berlin\n")}
	})
	got, err := c.ReadFile("/etc/timezone")
	require.NoError(t, err)
	require.Equal(t, "Europe/Berlin\n", string(got))
}

func TestReadFile_PropagatesGuestError(t *testing.T) {
	c := startFakeDaemon(t, func(*testdproto.Request) testdproto.Response {
		return testdproto.Response{Ok: false, Error: "open: no such file"}
	})
	_, err := c.ReadFile("/nope")
	require.Error(t, err)
	require.Contains(t, err.Error(), "no such file")
}

func TestReadLink(t *testing.T) {
	c := startFakeDaemon(t, func(req *testdproto.Request) testdproto.Response {
		require.Equal(t, testdproto.OpReadLink, req.Op)
		return testdproto.Response{Ok: true, Target: "/usr/share/zoneinfo/Europe/Berlin"}
	})
	target, err := c.ReadLink("/etc/localtime")
	require.NoError(t, err)
	require.Equal(t, "/usr/share/zoneinfo/Europe/Berlin", target)
}

func TestStat(t *testing.T) {
	c := startFakeDaemon(t, func(req *testdproto.Request) testdproto.Response {
		require.Equal(t, testdproto.OpStat, req.Op)
		return testdproto.Response{Ok: true, Mode: 0o600, UID: 0, GID: 0, Size: 42, Type: "file"}
	})
	fi, err := c.Stat("/etc/atomos-marker")
	require.NoError(t, err)
	require.Equal(t, uint32(0o600), fi.Mode)
	require.Equal(t, "file", fi.Type)
	require.Equal(t, int64(42), fi.Size)
}

func TestExec_DecodesStdoutStderr(t *testing.T) {
	c := startFakeDaemon(t, func(req *testdproto.Request) testdproto.Response {
		require.Equal(t, []string{"echo", "hi"}, req.Argv)
		return testdproto.Response{Ok: true, ExitCode: 0, Stdout: b64("hi\n"), Stderr: b64("")}
	})
	r, err := c.Exec([]string{"echo", "hi"}, testkit.ExecOptions{})
	require.NoError(t, err)
	require.Equal(t, 0, r.ExitCode)
	require.Equal(t, "hi\n", string(r.Stdout))
}

func TestExec_NonZeroExitIsNotError(t *testing.T) {
	c := startFakeDaemon(t, func(req *testdproto.Request) testdproto.Response {
		return testdproto.Response{Ok: true, ExitCode: 1, Stdout: b64(""), Stderr: b64("nope\n")}
	})
	r, err := c.Exec([]string{"false"}, testkit.ExecOptions{})
	require.NoError(t, err, "non-zero exit must not be a transport error")
	require.Equal(t, 1, r.ExitCode)
	require.Equal(t, "nope\n", string(r.Stderr))
}

func TestExec_TransportErrorBubblesUp(t *testing.T) {
	c := startFakeDaemon(t, func(req *testdproto.Request) testdproto.Response {
		return testdproto.Response{Ok: false, Error: "exec: no such file"}
	})
	_, err := c.Exec([]string{"/no/such/binary"}, testkit.ExecOptions{})
	require.Error(t, err)
}

func TestExec_PassesStdinAndEnvAndDir(t *testing.T) {
	var got testdproto.Request
	c := startFakeDaemon(t, func(req *testdproto.Request) testdproto.Response {
		got = *req
		return testdproto.Response{Ok: true, Stdout: b64(""), Stderr: b64("")}
	})
	_, err := c.Exec(
		[]string{"jq", "-r", ".k"},
		testkit.ExecOptions{
			Stdin: []byte(`{"k":"v"}`),
			Env:   map[string]string{"FOO": "bar"},
			Dir:   "/tmp",
		},
	)
	require.NoError(t, err)
	require.Equal(t, b64(`{"k":"v"}`), got.Stdin)
	require.Equal(t, "bar", got.Env["FOO"])
	require.Equal(t, "/tmp", got.Dir)
}

func TestShutdown(t *testing.T) {
	c := startFakeDaemon(t, func(req *testdproto.Request) testdproto.Response {
		require.Equal(t, testdproto.OpShutdown, req.Op)
		return testdproto.Response{Ok: true}
	})
	require.NoError(t, c.Shutdown())
}

func TestClose_IsIdempotent(t *testing.T) {
	c := startFakeDaemon(t, func(*testdproto.Request) testdproto.Response {
		return testdproto.Response{Ok: true, Data: b64("")}
	})
	require.NoError(t, c.Close())
	require.NoError(t, c.Close())
	_, err := c.ReadFile("/x")
	require.Error(t, err, "after Close, calls must error")
}

func TestDial_TimesOutWhenNoListener(t *testing.T) {
	dir := t.TempDir()
	missing := filepath.Join(dir, "nope.sock")
	_, err := Dial(missing, 200*time.Millisecond)
	require.Error(t, err)
}

// TestStat_ResultMatchesHostStat is a sanity check against host-side
// os.Lstat to make sure our FileInfo translation is non-trivial.
func TestStat_ResultMatchesHostStat(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "f")
	require.NoError(t, os.WriteFile(p, []byte("hello"), 0o600))

	c := startFakeDaemon(t, func(req *testdproto.Request) testdproto.Response {
		require.Equal(t, p, req.Path)
		// Mirror what the real daemon would compute.
		st, err := os.Lstat(p)
		require.NoError(t, err)
		return testdproto.Response{
			Ok:   true,
			Mode: uint32(st.Mode().Perm()),
			Size: st.Size(),
			Type: "file",
		}
	})
	fi, err := c.Stat(p)
	require.NoError(t, err)
	require.Equal(t, int64(5), fi.Size)
	require.Equal(t, uint32(0o600), fi.Mode)
}

// silence unused import warnings in trimmed builds.
var _ = bytes.Equal
