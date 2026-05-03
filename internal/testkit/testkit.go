// Package testkit defines the contract between modules' auto-inferred
// tests and whatever runtime asserts them. The contract has two
// halves: Client (the connection to the in-VM daemon, used at test
// time) and Test (a single assertion, produced by a module from its
// config and consumed by the runner).
//
// Modules import this package to return testkit.Test values from
// their TestProducer.Tests method. The QEMU testclient (and any
// future driver) implements Client.
package testkit

// Client is the runtime contract a Test asserts against. It is a
// minimal subset of test/qemu/testclient.Client so modules can
// produce tests without depending on the QEMU harness.
type Client interface {
	// ReadFile returns the bytes of path inside the guest.
	ReadFile(path string) ([]byte, error)

	// ReadLink returns the symlink target stored at path.
	ReadLink(path string) (string, error)

	// Stat returns metadata for path. Symlinks are not followed.
	Stat(path string) (FileInfo, error)

	// Exec runs argv inside the guest and returns the result. A
	// non-zero exit is reported via the result's ExitCode and is NOT
	// a transport error.
	Exec(argv []string, opts ExecOptions) (ExecResult, error)
}

// FileInfo is the host-side projection of a Stat response.
type FileInfo struct {
	// Mode is the Unix permission bits + setuid/setgid/sticky.
	Mode uint32
	UID  uint32
	GID  uint32
	Size int64
	// Type is one of "file", "dir", "symlink", "other".
	Type string
}

// ExecOptions tunes one Exec call. The zero value runs argv with the
// daemon's environment and no stdin.
type ExecOptions struct {
	Stdin []byte
	Env   map[string]string
	Dir   string
}

// ExecResult captures one finished Exec call.
type ExecResult struct {
	ExitCode int
	Stdout   []byte
	Stderr   []byte
}

// Test is one auto-inferred or user-authored assertion. Run is called
// against a Client; Name uniquely identifies the test for skipping
// and result reporting.
type Test interface {
	// Name returns a stable, human-readable test id. It is used by
	// the --skip flag and appears in pass/fail output. Names should
	// be of the form "<module>:<facet>" so they group naturally,
	// e.g. "timezone:/etc/timezone" or "apt-install:dpkg-s/jq".
	Name() string

	// Run executes the assertion. Returns nil on success; a non-nil
	// error describes what differed from the expectation.
	Run(c Client) error
}

// Failing returns a Test whose Run always returns err. Modules use this
// to defer host-side problems detected at plan time (e.g. an unreadable
// source file referenced by file-copy) into a clean test failure at
// run time, instead of panicking during plan walk.
func Failing(name string, err error) Test {
	return failingTest{name: name, err: err}
}

type failingTest struct {
	name string
	err  error
}

func (f failingTest) Name() string     { return f.name }
func (f failingTest) Run(Client) error { return f.err }
