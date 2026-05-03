package testkit

import (
	"errors"
	"testing"

	"github.com/stretchr/testify/require"
)

// fakeClient is an in-process Client used by the predicate tests so we
// can assert on the predicates without standing up a full daemon.
type fakeClient struct {
	files     map[string][]byte
	links     map[string]string
	stats     map[string]FileInfo
	execCalls map[string]ExecResult
	execErr   map[string]error
}

func (f *fakeClient) ReadFile(p string) ([]byte, error) {
	if b, ok := f.files[p]; ok {
		return b, nil
	}
	return nil, errors.New("no such file")
}

func (f *fakeClient) ReadLink(p string) (string, error) {
	if t, ok := f.links[p]; ok {
		return t, nil
	}
	return "", errors.New("not a symlink")
}

func (f *fakeClient) Stat(p string) (FileInfo, error) {
	if s, ok := f.stats[p]; ok {
		return s, nil
	}
	return FileInfo{}, errors.New("not found")
}

func (f *fakeClient) Exec(argv []string, _ ExecOptions) (ExecResult, error) {
	key := argvKey(argv)
	if err, ok := f.execErr[key]; ok && err != nil {
		return ExecResult{}, err
	}
	if r, ok := f.execCalls[key]; ok {
		return r, nil
	}
	return ExecResult{}, errors.New("no canned response for " + key)
}

func argvKey(argv []string) string {
	out := ""
	for i, s := range argv {
		if i > 0 {
			out += " "
		}
		out += s
	}
	return out
}

// ---- File ----

func TestFile_Equals_Pass(t *testing.T) {
	c := &fakeClient{files: map[string][]byte{"/etc/hostname": []byte("alpha\n")}}
	require.NoError(t, File{Path: "/etc/hostname", Equals: []byte("alpha\n")}.Run(c))
}

func TestFile_Equals_Fail(t *testing.T) {
	c := &fakeClient{files: map[string][]byte{"/etc/hostname": []byte("alpha\n")}}
	err := File{Path: "/etc/hostname", Equals: []byte("beta\n")}.Run(c)
	require.Error(t, err)
	require.Contains(t, err.Error(), "content mismatch")
}

func TestFile_Contains(t *testing.T) {
	c := &fakeClient{files: map[string][]byte{"/etc/hosts": []byte("127.0.0.1 localhost\n127.0.1.1 alpha\n")}}
	require.NoError(t, File{Path: "/etc/hosts", Contains: "127.0.1.1 alpha"}.Run(c))
	require.Error(t, File{Path: "/etc/hosts", Contains: "missing"}.Run(c))
}

func TestFile_Matches(t *testing.T) {
	c := &fakeClient{files: map[string][]byte{"/x": []byte("v=42\n")}}
	require.NoError(t, File{Path: "/x", Matches: `v=\d+`}.Run(c))
	require.Error(t, File{Path: "/x", Matches: `v=[a-z]+`}.Run(c))
}

func TestFile_Matches_BadRegexIsError(t *testing.T) {
	c := &fakeClient{files: map[string][]byte{"/x": []byte("hi")}}
	require.Error(t, File{Path: "/x", Matches: `(`}.Run(c))
}

func TestFile_ModeAndType(t *testing.T) {
	c := &fakeClient{
		stats: map[string]FileInfo{"/m": {Mode: 0o600, Type: "file"}},
	}
	require.NoError(t, File{Path: "/m", Mode: 0o600, Type: "file"}.Run(c))
	require.Error(t, File{Path: "/m", Mode: 0o644}.Run(c))
	require.Error(t, File{Path: "/m", Type: "dir"}.Run(c))
}

func TestFile_ReadError(t *testing.T) {
	c := &fakeClient{}
	require.Error(t, File{Path: "/missing", Equals: []byte("x")}.Run(c))
}

// ---- Link ----

func TestLink_Pass(t *testing.T) {
	c := &fakeClient{links: map[string]string{"/etc/localtime": "/usr/share/zoneinfo/Europe/Berlin"}}
	require.NoError(t, Link{Path: "/etc/localtime", Target: "/usr/share/zoneinfo/Europe/Berlin"}.Run(c))
}

func TestLink_WrongTarget(t *testing.T) {
	c := &fakeClient{links: map[string]string{"/etc/localtime": "/usr/share/zoneinfo/UTC"}}
	err := Link{Path: "/etc/localtime", Target: "/usr/share/zoneinfo/Europe/Berlin"}.Run(c)
	require.Error(t, err)
	require.Contains(t, err.Error(), "target")
}

func TestLink_NotASymlink(t *testing.T) {
	c := &fakeClient{}
	require.Error(t, Link{Path: "/foo", Target: "/bar"}.Run(c))
}

// ---- Command ----

func TestCommand_ExitZeroByDefault(t *testing.T) {
	c := &fakeClient{execCalls: map[string]ExecResult{
		"/bin/true": {ExitCode: 0},
	}}
	require.NoError(t, Command{Argv: []string{"/bin/true"}}.Run(c))
}

func TestCommand_NonZeroExitFails(t *testing.T) {
	c := &fakeClient{execCalls: map[string]ExecResult{
		"/bin/false": {ExitCode: 1, Stderr: []byte("nope")},
	}}
	err := Command{Argv: []string{"/bin/false"}}.Run(c)
	require.Error(t, err)
	require.Contains(t, err.Error(), "exit 1")
}

func TestCommand_ExpectNonZeroExit(t *testing.T) {
	c := &fakeClient{execCalls: map[string]ExecResult{
		"systemctl is-active foo.service": {ExitCode: 3, Stdout: []byte("inactive\n")},
	}}
	require.NoError(t, Command{
		Argv:       []string{"systemctl", "is-active", "foo.service"},
		ExpectExit: 3,
	}.Run(c))
}

func TestCommand_IgnoreExit(t *testing.T) {
	c := &fakeClient{execCalls: map[string]ExecResult{
		"sh -c something": {ExitCode: 42},
	}}
	require.NoError(t, Command{Argv: []string{"sh", "-c", "something"}, IgnoreExit: true}.Run(c))
}

func TestCommand_StdoutEquals_TrimsNewline(t *testing.T) {
	c := &fakeClient{execCalls: map[string]ExecResult{
		"hostname": {Stdout: []byte("alpha\n")},
	}}
	require.NoError(t, Command{Argv: []string{"hostname"}, StdoutEquals: "alpha"}.Run(c))
}

func TestCommand_StdoutContains(t *testing.T) {
	c := &fakeClient{execCalls: map[string]ExecResult{
		"dpkg -s jq": {Stdout: []byte("Package: jq\nStatus: install ok installed\n")},
	}}
	require.NoError(t, Command{
		Argv:           []string{"dpkg", "-s", "jq"},
		StdoutContains: "Status: install ok installed",
	}.Run(c))
	require.Error(t, Command{
		Argv:           []string{"dpkg", "-s", "jq"},
		StdoutContains: "missing-substring",
	}.Run(c))
}

func TestCommand_StderrContains(t *testing.T) {
	c := &fakeClient{execCalls: map[string]ExecResult{
		"foo": {ExitCode: 1, Stderr: []byte("E: explicit\n")},
	}}
	require.NoError(t, Command{
		Argv:           []string{"foo"},
		ExpectExit:     1,
		StderrContains: "explicit",
	}.Run(c))
}

func TestCommand_StdoutMatches(t *testing.T) {
	c := &fakeClient{execCalls: map[string]ExecResult{
		"date +%Z": {Stdout: []byte("CEST\n")},
	}}
	require.NoError(t, Command{
		Argv:          []string{"date", "+%Z"},
		StdoutMatches: `^(CET|CEST)$`,
	}.Run(c))
	require.Error(t, Command{
		Argv:          []string{"date", "+%Z"},
		StdoutMatches: `^UTC$`,
	}.Run(c))
}

func TestCommand_TransportError(t *testing.T) {
	c := &fakeClient{execErr: map[string]error{"foo": errors.New("connection lost")}}
	require.Error(t, Command{Argv: []string{"foo"}}.Run(c))
}

// ---- Test interface contract ----

func TestName_FromTestName(t *testing.T) {
	require.Equal(t, "x", File{TestName: "x"}.Name())
	require.Equal(t, "y", Link{TestName: "y"}.Name())
	require.Equal(t, "z", Command{TestName: "z"}.Name())
}

func TestFailing(t *testing.T) {
	want := errors.New("boom")
	tt := Failing("mod:bad", want)
	require.Equal(t, "mod:bad", tt.Name())
	require.Same(t, want, tt.Run(nil))
}
