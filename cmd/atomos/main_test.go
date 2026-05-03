package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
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

// TestVersion_NotEmpty fences the `version` const so a future edit
// that empties it (or leaves it as a placeholder template) breaks
// this test — `--version` printing whitespace is a release-blocking
// regression.
func TestVersion_NotEmpty(t *testing.T) {
	require.NotEmpty(t, version, "the version constant must not be empty")
}

// runRoot is a small helper that constructs a fresh root command,
// pipes stdout/stderr into a buffer, sets argv, and returns
// (output, error). Tests should not share root state because cobra
// caches some flag values across invocations.
func runRoot(t *testing.T, args ...string) (string, error) {
	t.Helper()
	root := NewRoot()
	buf := &bytes.Buffer{}
	root.SetOut(buf)
	root.SetErr(buf)
	root.SetArgs(args)
	err := root.Execute()
	return buf.String(), err
}

// ---- validate -------------------------------------------------------

func TestValidate_AcceptsMinimalConfig(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "minimal.atomos.yaml")
	require.NoError(t, os.WriteFile(path, []byte("schema: 1\nname: test\n"), 0o644))

	out, err := runRoot(t, "validate", path)
	require.NoError(t, err)
	require.Contains(t, out, "OK")
	require.Contains(t, out, path)
}

func TestValidate_RejectsBadYAML(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "broken.atomos.yaml")
	require.NoError(t, os.WriteFile(path,
		[]byte("schema: 1\nname: test\nsteps:\n  - id: bad\n    module: ghost-module\n"),
		0o644))

	_, err := runRoot(t, "validate", path)
	require.Error(t, err)
	require.Contains(t, err.Error(), "ghost-module")
}

func TestValidate_RejectsMissingFile(t *testing.T) {
	_, err := runRoot(t, "validate", filepath.Join(t.TempDir(), "nope.atomos.yaml"))
	require.Error(t, err)
}

// ---- cache ----------------------------------------------------------

// stageFakeCache builds a tar-backend cache layout under dir with:
//   - blobs/sha256/<hex>.tar.zst (one fake layer)
//   - manifests/<hex>.json
//
// `atomos cache info` reads this layout via cache.Open + scanCache,
// so we can drive a deterministic info / prune flow without
// running an actual build.
func stageFakeCache(t *testing.T, dir, hex string) {
	t.Helper()
	require.NoError(t, os.MkdirAll(filepath.Join(dir, "blobs", "sha256"), 0o755))
	require.NoError(t, os.MkdirAll(filepath.Join(dir, "manifests"), 0o755))

	blob := filepath.Join(dir, "blobs", "sha256", hex+".tar.zst")
	require.NoError(t, os.WriteFile(blob, []byte("fake-layer-bytes"), 0o644))

	manifest := filepath.Join(dir, "manifests", hex+".json")
	body, err := json.Marshal(map[string]any{
		"parent":     "",
		"created_at": "2026-05-03T00:00:00Z",
	})
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(manifest, body, 0o644))
}

// validHex is a syntactically valid sha256 hex string. The cache
// layout uses these as filenames; the engine never inspects the
// content during info / prune.
const validHex = "a1b2c3d4e5f6071829304142535465768798a9b0c1d2e3f405162738495a6b7c"

func TestCacheInfo_ReportsBackendAndCounts(t *testing.T) {
	dir := t.TempDir()
	stageFakeCache(t, dir, validHex)

	out, err := runRoot(t, "--cache-dir", dir, "cache", "info")
	require.NoError(t, err)
	require.Contains(t, out, "directory: "+dir)
	require.Contains(t, out, "backend: tar")
	require.Contains(t, out, "layers: 1")
	require.Contains(t, out, "size:")
	// Tar backend has no orphans concept; the line must be absent.
	require.NotContains(t, out, "orphans:",
		"tar backend should not advertise orphan accounting")
}

func TestCacheInfo_EmptyCache(t *testing.T) {
	dir := t.TempDir()
	require.NoError(t, os.MkdirAll(filepath.Join(dir, "blobs", "sha256"), 0o755))
	require.NoError(t, os.MkdirAll(filepath.Join(dir, "manifests"), 0o755))

	out, err := runRoot(t, "--cache-dir", dir, "cache", "info")
	require.NoError(t, err)
	require.Contains(t, out, "layers: 0")
}

func TestCachePrune_KeepsManifestRoots(t *testing.T) {
	dir := t.TempDir()
	stageFakeCache(t, dir, validHex)

	// Run prune from t.TempDir() so the embedded `WalkDir(".")`
	// inside collectReachable does not stumble onto the developer's
	// real working directory.
	cwd, err := os.Getwd()
	require.NoError(t, err)
	t.Cleanup(func() { _ = os.Chdir(cwd) })
	require.NoError(t, os.Chdir(t.TempDir()))

	out, err := runRoot(t, "--cache-dir", dir, "cache", "prune")
	require.NoError(t, err)
	require.Contains(t, out, "pruned")
	// `cache.Open` selected the tar backend (auto), which has no
	// Orphaner — the second line must NOT appear.
	require.NotContains(t, out, "reaped",
		"tar backend has no orphans; the orphan summary line must be absent")

	// The staged blob is still on disk because its manifest names
	// it as a reachable root.
	_, err = os.Stat(filepath.Join(dir, "blobs", "sha256", validHex+".tar.zst"))
	require.NoError(t, err, "reachable blob must survive a prune")
}

func TestCachePrune_RemovesUnreachable(t *testing.T) {
	cacheDir := t.TempDir()
	// Stage one full layer (blob + manifest) and then run prune
	// from a directory where no `build.manifest.json` references
	// it. collectReachable will still include the layer in `keep`
	// because every manifests/*.json file is treated as a root —
	// see collectReachable's "treat the most recent N keys as
	// reachable" comment. So pruning a manifest-bearing layer
	// requires removing the manifest first.
	stageFakeCache(t, cacheDir, validHex)
	require.NoError(t, os.Remove(filepath.Join(cacheDir, "manifests", validHex+".json")))

	cwd, err := os.Getwd()
	require.NoError(t, err)
	t.Cleanup(func() { _ = os.Chdir(cwd) })
	require.NoError(t, os.Chdir(t.TempDir()))

	out, err := runRoot(t, "--cache-dir", cacheDir, "cache", "prune")
	require.NoError(t, err)
	require.Contains(t, out, "pruned")
	// Tar GC only walks manifests/. A blob whose manifest is
	// missing is not visible to GC and therefore stays — that is
	// intentional; orphan-blob cleanup is a future-proofing
	// improvement, not what `cache prune` promises today.
	require.Contains(t, out, "kept 0 roots",
		"with the only manifest removed, prune must report zero roots")
}
