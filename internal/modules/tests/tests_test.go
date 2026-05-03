package tests

import (
	"errors"
	"testing"

	"atomos/internal/testkit"

	"github.com/stretchr/testify/require"
)

// fakeClient is reused from the testkit's predicate tests' style.
type fakeClient struct {
	files map[string][]byte
	links map[string]string
	exec  map[string]testkit.ExecResult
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
func (f *fakeClient) Stat(string) (testkit.FileInfo, error) {
	return testkit.FileInfo{Type: "file", Mode: 0o644}, nil
}
func (f *fakeClient) Exec(argv []string, _ testkit.ExecOptions) (testkit.ExecResult, error) {
	key := argv[0]
	for _, s := range argv[1:] {
		key += " " + s
	}
	if r, ok := f.exec[key]; ok {
		return r, nil
	}
	return testkit.ExecResult{}, errors.New("no canned response for " + key)
}

func TestValidate_RejectsEmptyChecks(t *testing.T) {
	require.Error(t, (&Config{}).Validate())
}

func TestValidate_RequiresName(t *testing.T) {
	c := &Config{Checks: []Check{{Kind: "file", Path: "/x"}}}
	require.Error(t, c.Validate())
}

func TestValidate_RequiresKind(t *testing.T) {
	c := &Config{Checks: []Check{{Name: "x"}}}
	err := c.Validate()
	require.Error(t, err)
	require.Contains(t, err.Error(), "check field required")
}

func TestValidate_RejectsUnknownKind(t *testing.T) {
	c := &Config{Checks: []Check{{Name: "x", Kind: "magic"}}}
	err := c.Validate()
	require.Error(t, err)
	require.Contains(t, err.Error(), "magic")
}

func TestValidate_FileRequiresPath(t *testing.T) {
	c := &Config{Checks: []Check{{Name: "x", Kind: "file"}}}
	require.Error(t, c.Validate())
}

func TestValidate_LinkRequiresPathAndTarget(t *testing.T) {
	require.Error(t, (&Config{Checks: []Check{{Name: "x", Kind: "link"}}}).Validate())
	require.Error(t, (&Config{Checks: []Check{{Name: "x", Kind: "link", Path: "/p"}}}).Validate())
	require.Error(t, (&Config{Checks: []Check{{Name: "x", Kind: "link", Target: "/t"}}}).Validate())
}

func TestValidate_CommandRequiresArgv(t *testing.T) {
	require.Error(t, (&Config{Checks: []Check{{Name: "x", Kind: "command"}}}).Validate())
}

func TestValidate_RejectsDuplicateNames(t *testing.T) {
	c := &Config{Checks: []Check{
		{Name: "dup", Kind: "command", Argv: []string{"true"}},
		{Name: "dup", Kind: "command", Argv: []string{"true"}},
	}}
	require.Error(t, c.Validate())
}

func TestValidate_AcceptsAllValidKinds(t *testing.T) {
	c := &Config{Checks: []Check{
		{Name: "f", Kind: "file", Path: "/x"},
		{Name: "l", Kind: "link", Path: "/p", Target: "/t"},
		{Name: "c", Kind: "command", Argv: []string{"true"}},
	}}
	require.NoError(t, c.Validate())
}

func TestTests_FileMapping(t *testing.T) {
	cfg := &Config{Checks: []Check{{
		Name:     "hosts",
		Kind:     "file",
		Path:     "/etc/hosts",
		Contains: "127.0.0.1",
	}}}
	got := Module{}.Tests(cfg)
	require.Len(t, got, 1)
	require.Equal(t, "tests:hosts", got[0].Name())

	c := &fakeClient{files: map[string][]byte{
		"/etc/hosts": []byte("127.0.0.1 localhost\n"),
	}}
	require.NoError(t, got[0].Run(c))
}

func TestTests_FileEqualsAcceptsString(t *testing.T) {
	cfg := &Config{Checks: []Check{{
		Name:   "hostname",
		Kind:   "file",
		Path:   "/etc/hostname",
		Equals: "alpha\n",
	}}}
	got := Module{}.Tests(cfg)
	c := &fakeClient{files: map[string][]byte{"/etc/hostname": []byte("alpha\n")}}
	require.NoError(t, got[0].Run(c))
}

func TestTests_LinkMapping(t *testing.T) {
	cfg := &Config{Checks: []Check{{
		Name: "tz", Kind: "link",
		Path: "/etc/localtime", Target: "/usr/share/zoneinfo/Europe/Berlin",
	}}}
	got := Module{}.Tests(cfg)
	c := &fakeClient{links: map[string]string{
		"/etc/localtime": "/usr/share/zoneinfo/Europe/Berlin",
	}}
	require.NoError(t, got[0].Run(c))
}

func TestTests_CommandMapping(t *testing.T) {
	cfg := &Config{Checks: []Check{{
		Name:         "service-active",
		Kind:         "command",
		Argv:         []string{"systemctl", "is-active", "nginx.service"},
		StdoutEquals: "active",
	}}}
	got := Module{}.Tests(cfg)
	c := &fakeClient{exec: map[string]testkit.ExecResult{
		"systemctl is-active nginx.service": {Stdout: []byte("active\n")},
	}}
	require.NoError(t, got[0].Run(c))
}

func TestTests_CommandStdinForwarded(t *testing.T) {
	cfg := &Config{Checks: []Check{{
		Name:         "jq-runs",
		Kind:         "command",
		Argv:         []string{"jq", "-r", ".k"},
		Stdin:        `{"k":"v"}`,
		StdoutEquals: "v",
	}}}
	got := Module{}.Tests(cfg)
	cmd := got[0].(testkit.Command)
	require.Equal(t, []byte(`{"k":"v"}`), cmd.Stdin)
}

func TestModule_Identity(t *testing.T) {
	require.Equal(t, "tests", Module{}.ID())
	require.IsType(t, &Config{}, Module{}.NewConfig())
}

func TestRun_IsNoOp(t *testing.T) {
	require.NoError(t, Module{}.Run(nil, &Config{}))
}
