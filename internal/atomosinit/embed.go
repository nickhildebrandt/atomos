// Package atomosinit holds the compiled `atomos-init` binary as an
// embedded byte slice. The Makefile compiles cmd/atomos-init into
// internal/atomosinit/atomos-init.bin before building the main atomos
// binary; that file is then linked into the binary via go:embed. Output
// stage code writes Binary out as /init when assembling an initramfs.
//
// The two-step build is the price we pay for a single-file atomos
// binary: we cannot cross-compile from inside our own package, so we
// rely on the Makefile to build the helper first.
package atomosinit

import (
	_ "embed"
	"errors"
)

//go:embed atomos-init.bin
var Binary []byte

// Available reports whether the embedded helper was built into this
// binary. It is false in the rare case someone built atomos with
// `go build` directly (skipping the Makefile) before atomos-init was
// compiled. Callers should fail with a clear error in that case.
func Available() bool {
	return len(Binary) > 0
}

// ErrUnavailable is returned when callers try to use the embedded
// helper but it was not compiled in.
var ErrUnavailable = errors.New("atomosinit: embedded init binary missing — build with `make build` so cmd/atomos-init is compiled first")
