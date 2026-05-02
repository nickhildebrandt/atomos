package config

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"time"

	"sigs.k8s.io/yaml"
)

// LockfileSchemaVersion is bumped on incompatible lockfile changes.
const LockfileSchemaVersion = 1

// Lockfile pins inputs that would otherwise float (currently the resolved
// OCI image digest) so subsequent builds are byte-identical. It is
// regenerated on every successful build and committed by the user for
// reproducibility.
type Lockfile struct {
	Schema    int                 `json:"schema"`
	Bootstrap ResolvedBootstrap   `json:"bootstrap"`
	Atomos    ResolvedAtomosBuild `json:"atomos"`
}

// ResolvedBootstrap records the immutable pin for the bootstrap source.
type ResolvedBootstrap struct {
	ResolvedImage string    `json:"resolvedImage"`
	ResolvedAt    time.Time `json:"resolvedAt"`
}

// ResolvedAtomosBuild records which atomos version produced the lockfile.
type ResolvedAtomosBuild struct {
	Version string `json:"version"`
}

// LoadLockfile reads the lockfile at the given path. A missing file returns
// (nil, nil) so callers can treat first-run and existing-lockfile cases
// uniformly.
func LoadLockfile(path string) (*Lockfile, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, nil
		}
		return nil, fmt.Errorf("lockfile: read %s: %w", path, err)
	}
	var l Lockfile
	if err := yaml.Unmarshal(data, &l); err != nil {
		return nil, fmt.Errorf("lockfile: parse %s: %w", path, err)
	}
	return &l, nil
}

// Save writes the lockfile in YAML form.
func (l *Lockfile) Save(path string) error {
	data, err := yaml.Marshal(l)
	if err != nil {
		return fmt.Errorf("lockfile: marshal: %w", err)
	}
	if err := os.WriteFile(path, data, 0o644); err != nil {
		return fmt.Errorf("lockfile: write %s: %w", path, err)
	}
	return nil
}

// WriteTo lets callers serialise to an arbitrary writer (used by tests).
func (l *Lockfile) WriteTo(w io.Writer) (int64, error) {
	data, err := yaml.Marshal(l)
	if err != nil {
		return 0, err
	}
	n, err := w.Write(data)
	return int64(n), err
}
