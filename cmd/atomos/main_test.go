package main

import (
	"bytes"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// TestVersionFlag verifies that `atomos --version` prints the
// build-time version string. Cobra wires this up automatically from
// the root command's Version field.
func TestVersionFlag(t *testing.T) {
	root := NewRoot()
	out := &bytes.Buffer{}
	root.SetOut(out)
	root.SetErr(out)
	root.SetArgs([]string{"--version"})

	require.NoError(t, root.Execute())
	require.Contains(t, out.String(), version,
		"--version output must include the build-time version")
}

// TestVersionSubcommand verifies that `atomos version` prints the
// richer output (Go runtime + GOOS/GOARCH).
func TestVersionSubcommand(t *testing.T) {
	root := NewRoot()
	out := &bytes.Buffer{}
	root.SetOut(out)
	root.SetErr(out)
	root.SetArgs([]string{"version"})

	require.NoError(t, root.Execute())
	got := out.String()
	require.Contains(t, got, "atomos")
	require.Contains(t, got, version)
	require.Contains(t, got, "go")    // go runtime version, e.g. "go1.25.7"
	require.Contains(t, got, "linux") // GOOS for the test host
}

// TestRoot_HasExpectedSubcommands fences the user-visible CLI
// surface. Adding a subcommand should be a deliberate API change,
// not a slip.
func TestRoot_HasExpectedSubcommands(t *testing.T) {
	root := NewRoot()
	got := map[string]bool{}
	for _, c := range root.Commands() {
		got[c.Name()] = true
	}
	for _, want := range []string{"version", "build", "validate", "cache"} {
		require.True(t, got[want],
			"root command missing %q subcommand", want)
	}
}

// TestRoot_PersistentFlags verifies the global flag set has not
// drifted. These flags are documented in the README and CONTRIBUTING.
func TestRoot_PersistentFlags(t *testing.T) {
	root := NewRoot()
	for _, want := range []string{"log-level", "cache-dir", "no-color"} {
		flag := root.PersistentFlags().Lookup(want)
		require.NotNil(t, flag, "missing persistent flag %q", want)
	}
}

// TestBuild_RejectsSkipWithoutTest verifies the cmd/atomos/build.go
// guard that --skip / --keep-artifacts are only valid alongside
// --test. Without the guard, a typo like `atomos build x.yaml --skip
// foo` would silently swallow the flag.
func TestBuild_RejectsSkipWithoutTest(t *testing.T) {
	root := NewRoot()
	out := &bytes.Buffer{}
	root.SetOut(out)
	root.SetErr(out)
	root.SetArgs([]string{"build", "nonexistent.yaml", "--skip", "anything"})

	err := root.Execute()
	require.Error(t, err)
	require.Contains(t, err.Error(), "--skip")
	require.Contains(t, err.Error(), "--test")
}

// TestBuild_RejectsKeepArtifactsWithoutTest is the symmetrical guard
// for --keep-artifacts. The flag would have no effect outside test
// mode (no augmented YAML, no test UKI to keep), so we surface the
// misuse explicitly rather than silently ignoring it.
func TestBuild_RejectsKeepArtifactsWithoutTest(t *testing.T) {
	root := NewRoot()
	out := &bytes.Buffer{}
	root.SetOut(out)
	root.SetErr(out)
	root.SetArgs([]string{"build", "nonexistent.yaml", "--keep-artifacts"})

	err := root.Execute()
	require.Error(t, err)
	require.Contains(t, err.Error(), "--keep-artifacts")
	require.Contains(t, err.Error(), "--test")
}

// TestBuild_RequiresOneArg verifies cobra's ExactArgs(1) wiring on
// the build subcommand. A missing config path is a common mistake;
// the error message must be helpful.
func TestBuild_RequiresOneArg(t *testing.T) {
	root := NewRoot()
	out := &bytes.Buffer{}
	root.SetOut(out)
	root.SetErr(out)
	root.SetArgs([]string{"build"})

	err := root.Execute()
	require.Error(t, err)
	require.True(t,
		strings.Contains(err.Error(), "argument") ||
			strings.Contains(err.Error(), "arg"),
		"missing-arg error should mention 'argument', got: %v", err)
}

// TestValidate_RequiresOneArg mirrors the build-arg test for the
// validate subcommand.
func TestValidate_RequiresOneArg(t *testing.T) {
	root := NewRoot()
	out := &bytes.Buffer{}
	root.SetOut(out)
	root.SetErr(out)
	root.SetArgs([]string{"validate"})

	err := root.Execute()
	require.Error(t, err)
}

// TestVersion_DefaultIsDev confirms the default value baked into the
// binary when no -ldflags injection happened (e.g. `go install`
// users). This catches the regression class where someone makes the
// default empty and `--version` prints whitespace.
func TestVersion_DefaultIsDev(t *testing.T) {
	// `version` is overwritten at link time; in `go test` we see the
	// source default. If someone changes the default to "" they
	// break this test, which is the point.
	require.NotEmpty(t, version, "the source-level version default must not be empty")
}
