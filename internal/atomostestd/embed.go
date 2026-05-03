// Package atomostestd holds the compiled `atomos-testd` binary as an
// embedded byte slice, mirroring atomosinit's pattern. The Makefile
// builds cmd/atomos-testd statically into atomos-testd.bin before the
// main atomos binary; that file is then linked in via go:embed.
//
// atomos-testd is the in-VM RPC daemon used by `atomos test` and the
// project's QEMU smoke tests. It is only ever shipped into test image
// variants; production images do not include it.
package atomostestd

import (
	_ "embed"
	"errors"
)

//go:embed atomos-testd.bin
var Binary []byte

// Available reports whether the daemon was built into this binary.
// False only when atomos was built directly via `go build` without
// the Makefile's prebuild step having produced the .bin file.
func Available() bool { return len(Binary) > 0 }

// ErrUnavailable is returned when callers try to use the embedded
// daemon but it was not compiled in.
var ErrUnavailable = errors.New("atomostestd: embedded daemon binary missing — build with `make build` so cmd/atomos-testd is compiled first")
