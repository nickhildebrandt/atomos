package main

import (
	"bytes"
	"io"
)

// bytesReader returns an io.Reader over b. Inlined here so the daemon
// has no transitive dependencies beyond the standard library.
func bytesReader(b []byte) io.Reader { return bytes.NewReader(b) }

// capture is a tiny io.Writer that records everything written to it.
// We do not import any of atomos' progress / forwarding helpers from
// the daemon — the daemon must build statically with no dependency on
// the rest of the project beyond the wire-format types in testdproto.
type capture struct{ bytes.Buffer }

func newCapture() *capture { return &capture{} }
