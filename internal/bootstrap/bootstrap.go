// Package bootstrap drives the layer-0 step of the atomos pipeline: pulling
// the Debian root filesystem from an OCI registry. The package is
// deliberately a thin shim over internal/oci; everything specific to OCI
// lives there.
package bootstrap

import (
	"context"
	"errors"
	"fmt"

	"atomos/internal/config"
	"atomos/internal/oci"
)

// Resolved aliases the OCI resolution result so callers do not have to
// import internal/oci directly.
type Resolved = oci.Resolved

// Resolve looks up the immutable digest for the configured bootstrap source.
func Resolve(ctx context.Context, src config.Bootstrap) (Resolved, error) {
	if src.Source != "oci" {
		return Resolved{}, fmt.Errorf("bootstrap: source %q not supported (only oci in v1)", src.Source)
	}
	if src.Image == "" {
		return Resolved{}, errors.New("bootstrap: image required")
	}
	return oci.Resolve(ctx, src.Image)
}

// Fetch extracts the resolved image into dst.
func Fetch(ctx context.Context, r Resolved, dst string) error {
	return oci.Pull(ctx, r, dst)
}
