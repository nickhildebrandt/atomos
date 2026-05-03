// Command atomos-testd is the in-VM test daemon. It is started by
// systemd inside an atomos test image, opens its virtio-serial port,
// and answers RPC requests from the host-side testclient.
//
// The daemon is intentionally minimal: a small set of low-level verbs
// (read a file, read a symlink, stat a path, exec a command, shutdown)
// that the host translates into typed assertions in Go. Higher-level
// concepts like "is package X installed" or "is service Y enabled"
// are composed by the host as exec calls (`dpkg -s X`, `systemctl
// is-enabled Y`); the daemon stays domain-agnostic.
//
// Wire format: newline-delimited JSON. One Request per line in,
// exactly one Response per line out. Strictly serial.
package main

import (
	"bufio"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"syscall"
	"time"

	"atomos/internal/testdproto"
)

// portFriendlyName is the symbolic name configured on the QEMU
// virtserialport device. We resolve it to a raw /dev/vportXpY at
// startup by walking /sys/class/virtio-ports because Debian does not
// ship a udev rule that creates the friendly /dev/virtio-ports/<name>
// symlink (only qemu-guest-agent's package installs that rule, and we
// do not want to drag QGA into a minimal test image).
var portFriendlyName = testdproto.VirtioSerialName

// resolvePort walks /sys/class/virtio-ports/<entry>/name looking for
// the one matching portFriendlyName, then returns /dev/<entry>. The
// loop polls until the kernel has populated sysfs (cold-boot race) or
// the deadline is reached.
func resolvePort(name string, timeout time.Duration) (string, error) {
	deadline := time.Now().Add(timeout)
	for {
		entries, err := os.ReadDir("/sys/class/virtio-ports")
		if err == nil {
			for _, e := range entries {
				body, err := os.ReadFile("/sys/class/virtio-ports/" + e.Name() + "/name")
				if err != nil {
					continue
				}
				if trimSpace(string(body)) == name {
					return "/dev/" + e.Name(), nil
				}
			}
		}
		if time.Now().After(deadline) {
			return "", fmt.Errorf("no virtio-port named %q after %s", name, timeout)
		}
		time.Sleep(100 * time.Millisecond)
	}
}

// trimSpace removes leading/trailing ASCII whitespace. Inlined to keep
// the daemon's import set minimal (no strings dependency).
func trimSpace(s string) string {
	i, j := 0, len(s)
	for i < j && isSpace(s[i]) {
		i++
	}
	for j > i && isSpace(s[j-1]) {
		j--
	}
	return s[i:j]
}

func isSpace(b byte) bool {
	return b == ' ' || b == '\t' || b == '\n' || b == '\r'
}

func main() {
	portPath, err := resolvePort(portFriendlyName, 30*time.Second)
	if err != nil {
		fatal("resolve port: %v", err)
	}
	port, err := openWithRetry(portPath, 5*time.Second)
	if err != nil {
		fatal("open port: %v", err)
	}
	defer port.Close()

	in := bufio.NewReader(port)
	enc := json.NewEncoder(port)

	// Send a small banner so the host knows the daemon is alive and
	// the channel actually carries bytes in our direction. The host
	// reads-and-discards it past Dial before its first request.
	if _, err := port.Write([]byte(`{"hello":"atomos-testd"}` + "\n")); err != nil {
		fatal("write banner: %v", err)
	}

	for {
		line, err := in.ReadBytes('\n')
		if err != nil {
			if errors.Is(err, io.EOF) {
				return
			}
			fatal("read: %v", err)
		}
		var req testdproto.Request
		if err := json.Unmarshal(line, &req); err != nil {
			_ = enc.Encode(testdproto.Response{Error: "decode: " + err.Error()})
			continue
		}
		resp := dispatch(&req)
		if err := enc.Encode(resp); err != nil {
			fatal("write: %v", err)
		}
		if req.Op == testdproto.OpShutdown {
			doShutdown()
		}
	}
}

func openWithRetry(path string, timeout time.Duration) (*os.File, error) {
	deadline := time.Now().Add(timeout)
	for {
		f, err := os.OpenFile(path, os.O_RDWR, 0)
		if err == nil {
			return f, nil
		}
		if time.Now().After(deadline) {
			return nil, fmt.Errorf("port %s did not appear in %s: %w", path, timeout, err)
		}
		time.Sleep(100 * time.Millisecond)
	}
}

// dispatch routes a Request to the matching handler. It always returns
// a Response; transport errors (failure to read or write the JSON line)
// are reported by the caller.
func dispatch(req *testdproto.Request) testdproto.Response {
	switch req.Op {
	case testdproto.OpReadFile:
		return handleReadFile(req)
	case testdproto.OpReadLink:
		return handleReadLink(req)
	case testdproto.OpStat:
		return handleStat(req)
	case testdproto.OpExec:
		return handleExec(req)
	case testdproto.OpShutdown:
		// Reply success first; the actual halt happens after the line
		// has been flushed to the host.
		return testdproto.Response{Ok: true}
	default:
		return testdproto.Response{Error: "unknown op: " + string(req.Op)}
	}
}

func handleReadFile(req *testdproto.Request) testdproto.Response {
	if req.Path == "" {
		return testdproto.Response{Error: "read_file: path required"}
	}
	data, err := os.ReadFile(req.Path)
	if err != nil {
		return testdproto.Response{Error: err.Error()}
	}
	return testdproto.Response{
		Ok:   true,
		Data: base64.StdEncoding.EncodeToString(data),
	}
}

func handleReadLink(req *testdproto.Request) testdproto.Response {
	if req.Path == "" {
		return testdproto.Response{Error: "read_link: path required"}
	}
	target, err := os.Readlink(req.Path)
	if err != nil {
		return testdproto.Response{Error: err.Error()}
	}
	return testdproto.Response{Ok: true, Target: target}
}

func handleStat(req *testdproto.Request) testdproto.Response {
	if req.Path == "" {
		return testdproto.Response{Error: "stat: path required"}
	}
	st, err := os.Lstat(req.Path)
	if err != nil {
		return testdproto.Response{Error: err.Error()}
	}
	resp := testdproto.Response{
		Ok:   true,
		Mode: uint32(st.Mode().Perm()) | uint32(st.Mode()&(os.ModeSetuid|os.ModeSetgid|os.ModeSticky)),
		Size: st.Size(),
	}
	switch {
	case st.Mode()&os.ModeSymlink != 0:
		resp.Type = "symlink"
	case st.IsDir():
		resp.Type = "dir"
	case st.Mode().IsRegular():
		resp.Type = "file"
	default:
		resp.Type = "other"
	}
	if sys, ok := st.Sys().(*syscall.Stat_t); ok {
		resp.UID = sys.Uid
		resp.GID = sys.Gid
	}
	return resp
}

func handleExec(req *testdproto.Request) testdproto.Response {
	if len(req.Argv) == 0 {
		return testdproto.Response{Error: "exec: argv required"}
	}
	cmd := exec.Command(req.Argv[0], req.Argv[1:]...)
	if req.Dir != "" {
		cmd.Dir = req.Dir
	}
	if len(req.Env) > 0 {
		// Merge: start from current env, override with caller's keys.
		env := os.Environ()
		for k, v := range req.Env {
			env = append(env, k+"="+v)
		}
		cmd.Env = env
	}
	if req.Stdin != "" {
		raw, err := base64.StdEncoding.DecodeString(req.Stdin)
		if err != nil {
			return testdproto.Response{Error: "stdin decode: " + err.Error()}
		}
		cmd.Stdin = bytesReader(raw)
	}
	stdout, stderr := newCapture(), newCapture()
	cmd.Stdout = stdout
	cmd.Stderr = stderr
	runErr := cmd.Run()

	resp := testdproto.Response{
		Ok:     true,
		Stdout: base64.StdEncoding.EncodeToString(stdout.Bytes()),
		Stderr: base64.StdEncoding.EncodeToString(stderr.Bytes()),
	}
	if runErr != nil {
		var ee *exec.ExitError
		if errors.As(runErr, &ee) {
			resp.ExitCode = ee.ExitCode()
			return resp
		}
		// argv[0] not found / signal / other transport-level failure.
		resp.Ok = false
		resp.Error = runErr.Error()
		return resp
	}
	return resp
}

// doShutdown halts the VM via the reboot syscall with POWER_OFF.
// Calling this from the daemon (which runs as root with CAP_SYS_BOOT)
// avoids systemd's shutdown timeline; the kernel powers down via ACPI
// immediately, which qemu-system reads as a clean halt under -no-reboot.
func doShutdown() {
	syscall.Sync()
	// Kernel ABI: reboot(MAGIC1, MAGIC2, POWER_OFF, NULL).
	_ = syscall.Reboot(syscall.LINUX_REBOOT_CMD_POWER_OFF)
	// If the syscall returned (it shouldn't), exit non-zero so systemd
	// at least notices the daemon died.
	os.Exit(1)
}

func fatal(format string, args ...any) {
	fmt.Fprintf(os.Stderr, "atomos-testd: "+format+"\n", args...)
	os.Exit(1)
}

