// Package testdproto defines the wire format spoken by atomos-testd
// (the in-VM daemon) and atomos' host-side testclient. Both sides
// import this package so the request and response shapes cannot drift.
//
// The protocol is newline-delimited JSON over a single virtio-serial
// port. Each line is exactly one Request from the host and the daemon
// replies with exactly one Response on the same port. Requests are
// strictly serial; the daemon does not pipeline.
//
// Binary fields (Data, Stdin, Stdout, Stderr) are always base64-encoded
// so that a JSON line can carry arbitrary bytes safely.
package testdproto

// VirtioSerialName is the symbolic name used for the virtio-serial
// port that carries the test channel. QEMU exposes it on the host as
// a unix socket; inside the guest it appears as
// /dev/virtio-ports/<VirtioSerialName>.
const VirtioSerialName = "org.atomos.testd"

// Op is the discriminator on Request. One verb per RPC.
type Op string

const (
	OpReadFile Op = "read_file"
	OpReadLink Op = "read_link"
	OpStat     Op = "stat"
	OpExec     Op = "exec"
	OpShutdown Op = "shutdown"
)

// Request is one host → guest message. Only the fields relevant to the
// chosen Op are populated; unused fields are omitted via omitempty so
// the wire form stays compact.
type Request struct {
	Op Op `json:"op"`

	// Path is the target of read_file / read_link / stat.
	Path string `json:"path,omitempty"`

	// Argv is the command of exec.
	Argv []string `json:"argv,omitempty"`
	// Stdin is base64-encoded bytes for exec.
	Stdin string `json:"stdin,omitempty"`
	// Env extends the daemon's process environment for exec. Empty
	// means inherit the daemon's environment unchanged.
	Env map[string]string `json:"env,omitempty"`
	// Dir is the working directory for exec.
	Dir string `json:"dir,omitempty"`
}

// Response is one guest → host message. Ok=true means the RPC
// succeeded; Error carries a human-readable description otherwise.
type Response struct {
	Ok    bool   `json:"ok"`
	Error string `json:"error,omitempty"`

	// read_file / exec stdout / exec stderr
	Data   string `json:"data,omitempty"`   // base64
	Stdout string `json:"stdout,omitempty"` // base64
	Stderr string `json:"stderr,omitempty"` // base64

	// read_link
	Target string `json:"target,omitempty"`

	// stat
	Mode uint32 `json:"mode,omitempty"`
	UID  uint32 `json:"uid,omitempty"`
	GID  uint32 `json:"gid,omitempty"`
	Size int64  `json:"size,omitempty"`
	Type string `json:"type,omitempty"` // "file" | "dir" | "symlink" | "other"

	// exec
	ExitCode int `json:"exit,omitempty"`
}
