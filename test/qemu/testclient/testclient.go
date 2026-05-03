// Package testclient is the host-side counterpart to the in-VM
// atomos-testd daemon. Tests dial the unix socket QEMU exposes for the
// virtio-serial port and call typed methods that translate to the
// daemon's RPC verbs.
//
// The client is intentionally synchronous: one request, wait for the
// response, return. The daemon does not pipeline; nor does the test
// flow benefit from concurrency. Methods come in two flavours: a plain
// version that returns (result, error) for tests that handle failures,
// and a `Must…` helper that takes *testing.T and fails the subtest
// directly so per-check call sites stay one line.
package testclient

import (
	"bufio"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"sync"
	"testing"
	"time"

	"atomos/internal/testdproto"
)

// Client is one connection to atomos-testd. Construct via Dial and
// close with Close. Calls are serialised by an internal mutex so a
// single Client is safe to share across goroutines, but typical use
// is one Client per test image.
type Client struct {
	mu   sync.Mutex
	conn net.Conn
	r    *bufio.Reader
	enc  *json.Encoder
}

// Dial opens a connection to the unix-domain socket QEMU created for
// the testd virtio-serial port and waits for the daemon's startup
// banner so subsequent calls have a known-ready peer.
//
// The socket itself comes up immediately (QEMU listens with
// server=on,wait=off), so the connect step rarely retries. The longer
// wait is for the in-VM daemon: it only becomes ready once systemd
// has reached multi-user.target — typically 10–20 s on a cold cache,
// 5–10 s on a warm one. The banner is a single JSON line written by
// the daemon as soon as its port is open; reading it past Dial gives
// the test a guarantee that bytes flow in both directions.
func Dial(socketPath string, timeout time.Duration) (*Client, error) {
	deadline := time.Now().Add(timeout)
	conn, err := dialSocket(socketPath, deadline)
	if err != nil {
		return nil, err
	}
	c := &Client{
		conn: conn,
		r:    bufio.NewReader(conn),
		enc:  json.NewEncoder(conn),
	}
	// Wait for banner. It looks like {"hello":"atomos-testd"}\n.
	if err := conn.SetReadDeadline(deadline); err != nil {
		_ = conn.Close()
		return nil, err
	}
	if _, err := c.r.ReadBytes('\n'); err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("testclient: read banner: %w", err)
	}
	if err := conn.SetReadDeadline(time.Time{}); err != nil {
		_ = conn.Close()
		return nil, err
	}
	return c, nil
}

func dialSocket(socketPath string, deadline time.Time) (net.Conn, error) {
	delay := 50 * time.Millisecond
	for {
		conn, err := net.Dial("unix", socketPath)
		if err == nil {
			return conn, nil
		}
		if time.Now().After(deadline) {
			return nil, fmt.Errorf("testclient: dial %s: %w", socketPath, err)
		}
		time.Sleep(delay)
		if delay < 500*time.Millisecond {
			delay *= 2
		}
	}
}

// Close shuts down the connection. After Close, every call returns an
// error.
func (c *Client) Close() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.conn == nil {
		return nil
	}
	err := c.conn.Close()
	c.conn = nil
	return err
}

// call sends one request and reads one response. It is the only
// method that touches the wire; everything else is a thin wrapper.
func (c *Client) call(req *testdproto.Request) (*testdproto.Response, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.conn == nil {
		return nil, errors.New("testclient: connection closed")
	}
	if err := c.enc.Encode(req); err != nil {
		return nil, fmt.Errorf("testclient: encode: %w", err)
	}
	line, err := c.r.ReadBytes('\n')
	if err != nil {
		return nil, fmt.Errorf("testclient: read: %w", err)
	}
	var resp testdproto.Response
	if err := json.Unmarshal(line, &resp); err != nil {
		return nil, fmt.Errorf("testclient: decode response %q: %w", string(line), err)
	}
	if !resp.Ok {
		return &resp, fmt.Errorf("testclient: %s: %s", req.Op, resp.Error)
	}
	return &resp, nil
}

// ReadFile returns the bytes of path inside the guest.
func (c *Client) ReadFile(path string) ([]byte, error) {
	resp, err := c.call(&testdproto.Request{Op: testdproto.OpReadFile, Path: path})
	if err != nil {
		return nil, err
	}
	return base64.StdEncoding.DecodeString(resp.Data)
}

// ReadLink returns the symlink target stored at path inside the guest.
func (c *Client) ReadLink(path string) (string, error) {
	resp, err := c.call(&testdproto.Request{Op: testdproto.OpReadLink, Path: path})
	if err != nil {
		return "", err
	}
	return resp.Target, nil
}

// FileInfo is the host-side projection of a Stat response.
type FileInfo struct {
	Mode uint32 // Unix permission + setuid/setgid/sticky bits
	UID  uint32
	GID  uint32
	Size int64
	Type string // "file" | "dir" | "symlink" | "other"
}

// Stat returns metadata for path inside the guest. Symlinks are not
// followed; use ReadLink to dereference.
func (c *Client) Stat(path string) (FileInfo, error) {
	resp, err := c.call(&testdproto.Request{Op: testdproto.OpStat, Path: path})
	if err != nil {
		return FileInfo{}, err
	}
	return FileInfo{
		Mode: resp.Mode,
		UID:  resp.UID,
		GID:  resp.GID,
		Size: resp.Size,
		Type: resp.Type,
	}, nil
}

// ExecResult captures one exec call.
type ExecResult struct {
	ExitCode int
	Stdout   []byte
	Stderr   []byte
}

// Exec runs argv inside the guest and returns the result. A non-zero
// exit is not an error; it is reported in the returned ExecResult so
// tests can assert on the code directly.
func (c *Client) Exec(argv []string, opts ...ExecOption) (ExecResult, error) {
	req := &testdproto.Request{Op: testdproto.OpExec, Argv: argv}
	for _, o := range opts {
		o(req)
	}
	resp, err := c.call(req)
	if err != nil {
		return ExecResult{}, err
	}
	stdout, _ := base64.StdEncoding.DecodeString(resp.Stdout)
	stderr, _ := base64.StdEncoding.DecodeString(resp.Stderr)
	return ExecResult{
		ExitCode: resp.ExitCode,
		Stdout:   stdout,
		Stderr:   stderr,
	}, nil
}

// ExecOption tweaks an exec call. Options compose; later options
// override earlier ones.
type ExecOption func(*testdproto.Request)

// WithStdin pipes b into argv's stdin.
func WithStdin(b []byte) ExecOption {
	return func(r *testdproto.Request) {
		r.Stdin = base64.StdEncoding.EncodeToString(b)
	}
}

// WithEnv extends the daemon's environment with extra=value pairs.
func WithEnv(env map[string]string) ExecOption {
	return func(r *testdproto.Request) { r.Env = env }
}

// WithDir sets argv's working directory.
func WithDir(dir string) ExecOption {
	return func(r *testdproto.Request) { r.Dir = dir }
}

// Shutdown asks the daemon to halt the VM. The daemon replies first,
// then issues the reboot syscall; QEMU exits a fraction of a second
// later (under -no-reboot it returns rather than reboots).
func (c *Client) Shutdown() error {
	_, err := c.call(&testdproto.Request{Op: testdproto.OpShutdown})
	return err
}

// MustReadFile is the testing.T-friendly version of ReadFile.
func (c *Client) MustReadFile(t *testing.T, path string) []byte {
	t.Helper()
	b, err := c.ReadFile(path)
	if err != nil {
		t.Fatalf("ReadFile(%s): %v", path, err)
	}
	return b
}

// MustReadLink is the testing.T-friendly version of ReadLink.
func (c *Client) MustReadLink(t *testing.T, path string) string {
	t.Helper()
	s, err := c.ReadLink(path)
	if err != nil {
		t.Fatalf("ReadLink(%s): %v", path, err)
	}
	return s
}

// MustStat is the testing.T-friendly version of Stat.
func (c *Client) MustStat(t *testing.T, path string) FileInfo {
	t.Helper()
	fi, err := c.Stat(path)
	if err != nil {
		t.Fatalf("Stat(%s): %v", path, err)
	}
	return fi
}

// MustExec runs argv and fails the test on transport-level errors. A
// non-zero exit is not a transport error; the caller asserts on it.
func (c *Client) MustExec(t *testing.T, argv []string, opts ...ExecOption) ExecResult {
	t.Helper()
	r, err := c.Exec(argv, opts...)
	if err != nil {
		t.Fatalf("Exec(%v): %v", argv, err)
	}
	return r
}
