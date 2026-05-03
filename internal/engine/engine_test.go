package engine

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestExpandTilde(t *testing.T) {
	home, err := os.UserHomeDir()
	require.NoError(t, err)

	cases := map[string]string{
		"~/foo":           filepath.Join(home, "foo"),
		"~/.cache/atomos": filepath.Join(home, ".cache/atomos"),
		"/abs/path":       "/abs/path",
		"relative":        "relative",
		"":                "",
		"~no-slash":       "~no-slash", // only the literal "~/" prefix is expanded
	}
	for in, want := range cases {
		require.Equal(t, want, expandTilde(in), "input=%q", in)
	}
}

func TestImageBaseFromPinned(t *testing.T) {
	require.Equal(t,
		"index.docker.io/library/debian",
		imageBaseFromPinned("index.docker.io/library/debian@sha256:abc"))
	require.Equal(t,
		"plain",
		imageBaseFromPinned("plain"))
}

func TestDigestFromPinned(t *testing.T) {
	require.Equal(t,
		"sha256:abc",
		digestFromPinned("index.docker.io/library/debian@sha256:abc"))
	require.Equal(t,
		"",
		digestFromPinned("no-at-sign"))
}

func TestLockfilePath(t *testing.T) {
	require.Equal(t, "/etc/atomos.lock", lockfilePath("/etc/atomos.yaml"))
	require.Equal(t, filepath.Join(".", "atomos.lock"), lockfilePath("atomos.yaml"))
}

func TestHumaniseBytes(t *testing.T) {
	cases := map[int64]string{
		0:                  "0 B",
		512:                "512 B",
		1024:               "1 KiB",
		2 * 1024:           "2 KiB",
		1024 * 1024:        "1 MiB",
		200 * 1024 * 1024:  "200 MiB",
		1024 * 1024 * 1024: "1.0 GiB",
		1500 * 1024 * 1024: "1.5 GiB",
	}
	for in, want := range cases {
		require.Equal(t, want, humaniseBytes(in), "in=%d", in)
	}
}

func TestCopyFile_RoundTrips(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "src")
	dst := filepath.Join(dir, "dst")
	require.NoError(t, os.WriteFile(src, []byte("payload"), 0o600))

	require.NoError(t, copyFile(src, dst, 0o640))
	got, err := os.ReadFile(dst)
	require.NoError(t, err)
	require.Equal(t, []byte("payload"), got)
	st, err := os.Stat(dst)
	require.NoError(t, err)
	require.Equal(t, os.FileMode(0o640), st.Mode().Perm())
}

func TestCopyFile_MissingSource(t *testing.T) {
	dir := t.TempDir()
	err := copyFile(filepath.Join(dir, "nope"), filepath.Join(dir, "dst"), 0o644)
	require.Error(t, err)
}

func TestSha256OfFile(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "f")
	require.NoError(t, os.WriteFile(p, []byte("hello"), 0o644))

	got, err := sha256OfFile(p)
	require.NoError(t, err)
	// echo -n hello | sha256sum
	require.Equal(t,
		"sha256:2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824",
		got)
}

func TestSha256OfFile_Missing(t *testing.T) {
	_, err := sha256OfFile(filepath.Join(t.TempDir(), "absent"))
	require.Error(t, err)
}

func TestFileSize(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "f")
	require.NoError(t, os.WriteFile(p, []byte("12345"), 0o644))

	n, err := fileSize(p)
	require.NoError(t, err)
	require.EqualValues(t, 5, n)
}

func TestFindKernelModulesDir_PicksHighestVersion(t *testing.T) {
	root := t.TempDir()
	for _, v := range []string{"6.1.0-amd64", "6.5.0-amd64", "5.10.0-amd64"} {
		require.NoError(t, os.MkdirAll(filepath.Join(root, "lib", "modules", v), 0o755))
	}
	got, err := findKernelModulesDir(root)
	require.NoError(t, err)
	require.Equal(t, filepath.Join(root, "lib", "modules", "6.5.0-amd64"), got)
}

func TestFindKernelModulesDir_NoVersions(t *testing.T) {
	root := t.TempDir()
	require.NoError(t, os.MkdirAll(filepath.Join(root, "lib", "modules"), 0o755))
	_, err := findKernelModulesDir(root)
	require.Error(t, err)
	require.Contains(t, err.Error(), "no kernel module")
}

func TestFindKernelModulesDir_MissingTree(t *testing.T) {
	_, err := findKernelModulesDir(t.TempDir())
	require.Error(t, err)
}

func TestFindModuleFile_FindsKoZst(t *testing.T) {
	root := t.TempDir()
	deep := filepath.Join(root, "kernel", "fs", "squashfs")
	require.NoError(t, os.MkdirAll(deep, 0o755))
	target := filepath.Join(deep, "squashfs.ko.zst")
	require.NoError(t, os.WriteFile(target, []byte("x"), 0o644))

	got, err := findModuleFile(root, "squashfs")
	require.NoError(t, err)
	require.Equal(t, target, got)
}

func TestFindModuleFile_PrefersExactMatch(t *testing.T) {
	root := t.TempDir()
	require.NoError(t, os.MkdirAll(root, 0o755))
	// Place a similarly-named module to ensure we match the right one.
	require.NoError(t, os.WriteFile(filepath.Join(root, "overlayfs.ko"), []byte("x"), 0o644))
	require.NoError(t, os.WriteFile(filepath.Join(root, "overlay.ko"), []byte("y"), 0o644))

	got, err := findModuleFile(root, "overlay")
	require.NoError(t, err)
	require.Equal(t, filepath.Join(root, "overlay.ko"), got)
}

func TestFindModuleFile_NotFound(t *testing.T) {
	_, err := findModuleFile(t.TempDir(), "missing")
	require.Error(t, err)
	require.Contains(t, err.Error(), "missing")
}
