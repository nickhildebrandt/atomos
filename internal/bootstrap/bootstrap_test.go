package bootstrap

import (
	"context"
	"testing"

	"atomos/internal/config"

	"github.com/stretchr/testify/require"
)

func TestResolve_RejectsUnknownSource(t *testing.T) {
	_, err := Resolve(context.Background(), config.Bootstrap{Source: "ftp"})
	require.Error(t, err)
	require.Contains(t, err.Error(), "not supported")
}

func TestResolve_RequiresImage(t *testing.T) {
	_, err := Resolve(context.Background(), config.Bootstrap{Source: "oci"})
	require.Error(t, err)
	require.Contains(t, err.Error(), "image required")
}
