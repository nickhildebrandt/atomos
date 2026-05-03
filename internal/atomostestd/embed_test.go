package atomostestd

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestAvailable_TrueWhenBinaryEmbedded(t *testing.T) {
	// The Makefile compiles cmd/atomos-testd into atomos-testd.bin
	// before this package is built; the binary is therefore embedded
	// and Available must return true. If this ever fails, the build
	// pipeline is broken and `atomos test` cannot inject the daemon.
	require.True(t, Available())
	require.NotEmpty(t, Binary)
}

func TestErrUnavailable_HasHelpfulMessage(t *testing.T) {
	require.Contains(t, ErrUnavailable.Error(), "make build")
}
