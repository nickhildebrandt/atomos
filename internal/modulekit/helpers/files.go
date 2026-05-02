// Package helpers gives modules a tested, idempotent surface for the file
// and command operations they perform most often. Every helper accepts the
// concrete modulekit.Rootfs/Executor interfaces and is therefore trivially
// substitutable in tests.
package helpers

import (
	"bytes"
	"io/fs"

	"atomos/internal/modulekit"

	"errors"
	"os"
)

// WriteIfChanged writes data to path inside rfs only if the existing
// content differs (or the file does not exist yet). The mode is applied
// either way so a chmod is never silently skipped.
func WriteIfChanged(rfs modulekit.Rootfs, path string, data []byte, mode os.FileMode) error {
	cur, err := rfs.ReadFile(path)
	switch {
	case err == nil:
		if bytes.Equal(cur, data) {
			return rfs.Chmod(path, mode)
		}
	case errors.Is(err, fs.ErrNotExist):
		// fall through to write
	default:
		return err
	}
	if err := rfs.WriteFile(path, data, mode); err != nil {
		return err
	}
	return rfs.Chmod(path, mode)
}

// EnsureLine guarantees that line is present in the named file. Lines are
// compared in full (after trimming trailing whitespace) so callers do not
// have to worry about idempotency themselves.
func EnsureLine(rfs modulekit.Rootfs, path, line string, mode os.FileMode) error {
	cur, err := rfs.ReadFile(path)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	for _, l := range bytes.Split(cur, []byte("\n")) {
		if string(bytes.TrimRight(l, " \t\r")) == line {
			return nil
		}
	}
	if len(cur) > 0 && !bytes.HasSuffix(cur, []byte("\n")) {
		cur = append(cur, '\n')
	}
	cur = append(cur, []byte(line+"\n")...)
	return rfs.WriteFile(path, cur, mode)
}
