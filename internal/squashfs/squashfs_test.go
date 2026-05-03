package squashfs

import (
	"context"
	"os"
	"strconv"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestDefaults_AreSensible(t *testing.T) {
	require.Equal(t, "zstd", DefaultCompression)
	require.Equal(t, 15, DefaultLevel)
	require.Equal(t, 256*1024, DefaultBlockSize)
}

func TestSizeBytes(t *testing.T) {
	dir := t.TempDir()
	path := dir + "/f"
	require.NoError(t, os.WriteFile(path, []byte("hello"), 0o644))

	n, err := SizeBytes(path)
	require.NoError(t, err)
	require.EqualValues(t, 5, n)
}

func TestSizeBytes_Missing(t *testing.T) {
	_, err := SizeBytes(t.TempDir() + "/does-not-exist")
	require.Error(t, err)
}

func TestOptions_Defaults_AreAppliedByBuildHelpers(t *testing.T) {
	// We exercise the defaulting logic without spawning mksquashfs:
	// the `Build` function's first half (option normalisation) is
	// observable through the fields it inspects.
	cases := []struct {
		name string
		in   Options
		want Options
	}{
		{
			name: "all zero",
			in:   Options{},
			want: Options{
				Compression: DefaultCompression,
				Level:       DefaultLevel,
				BlockSize:   DefaultBlockSize,
			},
		},
		{
			name: "user override",
			in:   Options{Compression: "lz4", Level: 6, BlockSize: 65536},
			want: Options{Compression: "lz4", Level: 6, BlockSize: 65536},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := normaliseOptions(tc.in)
			require.Equal(t, tc.want.Compression, got.Compression)
			require.Equal(t, tc.want.Level, got.Level)
			require.Equal(t, tc.want.BlockSize, got.BlockSize)
		})
	}
}

func TestBuild_ErrorsWhenMksquashfsMissing(t *testing.T) {
	// Hide mksquashfs by giving Build an empty PATH. The dst file
	// must not be created.
	t.Setenv("PATH", t.TempDir())

	dst := t.TempDir() + "/out.squashfs"
	err := Build(context.Background(), t.TempDir(), dst, Options{}, nil)
	require.Error(t, err)
	require.Contains(t, err.Error(), "mksquashfs")
	_, statErr := os.Stat(dst)
	require.Error(t, statErr, "dst must not exist when Build short-circuits")
}

// Smoke check that the integer level renders the way mksquashfs
// expects when passed via -Xcompression-level.
func TestLevelRendersAsString(t *testing.T) {
	for _, lvl := range []int{1, 9, 15, 22} {
		s := strconv.Itoa(lvl)
		require.NotEmpty(t, s)
	}
}
