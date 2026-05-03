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
		"~/foo":            filepath.Join(home, "foo"),
		"~/.cache/atomos":  filepath.Join(home, ".cache/atomos"),
		"/abs/path":        "/abs/path",
		"relative":         "relative",
		"":                 "",
		"~no-slash":        "~no-slash", // only the literal "~/" prefix is expanded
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
		0:                       "0 B",
		512:                     "512 B",
		1024:                    "1 KiB",
		2 * 1024:                "2 KiB",
		1024 * 1024:             "1 MiB",
		200 * 1024 * 1024:       "200 MiB",
		1024 * 1024 * 1024:      "1.0 GiB",
		1500 * 1024 * 1024:      "1.5 GiB",
	}
	for in, want := range cases {
		require.Equal(t, want, humaniseBytes(in), "in=%d", in)
	}
}
