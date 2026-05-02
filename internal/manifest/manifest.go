// Package manifest defines the build-result types written alongside every
// produced UKI. The build manifest is the source of truth for cache garbage
// collection (it lists every layer digest reachable from a successful build)
// and for downstream tooling that wants to reason about the image without
// re-reading the YAML config.
package manifest

import (
	"encoding/json"
	"io"
	"time"
)

// SchemaVersion is bumped on incompatible changes to the manifest layout.
// Consumers should refuse manifests with a higher version than they support.
const SchemaVersion = 1

// BuildManifest records everything atomos produced for a single build.
type BuildManifest struct {
	Schema        int             `json:"schema"`
	Name          string          `json:"name"`
	AtomosVersion string          `json:"atomosVersion"`
	Bootstrap     BootstrapRecord `json:"bootstrap"`
	Steps         []StepRecord    `json:"steps"`
	Outputs       OutputsRecord   `json:"outputs"`
	BuiltAt       time.Time       `json:"builtAt"`
}

// BootstrapRecord captures the resolved OCI image used as layer 0.
type BootstrapRecord struct {
	Image string `json:"image"`
}

// StepRecord names a single pipeline step and its committed cache key.
type StepRecord struct {
	ID     string `json:"id"`
	Module string `json:"module"`
	Key    string `json:"key"`
}

// OutputsRecord points at the artifact files written by the output stage.
type OutputsRecord struct {
	Initramfs ArtifactRecord `json:"initramfs"`
	UKI       ArtifactRecord `json:"uki"`
}

// ArtifactRecord points at one artifact file plus its content digest.
type ArtifactRecord struct {
	Path   string `json:"path,omitempty"`
	Digest string `json:"digest"`
}

// Save writes the manifest as pretty-printed JSON.
func (m *BuildManifest) Save(w io.Writer) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(m)
}

// Load reads a JSON-encoded manifest from r.
func Load(r io.Reader) (*BuildManifest, error) {
	var m BuildManifest
	if err := json.NewDecoder(r).Decode(&m); err != nil {
		return nil, err
	}
	return &m, nil
}
