package manifest

import (
	"bytes"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestManifestRoundTrip(t *testing.T) {
	t0 := time.Date(2026, 5, 2, 10, 14, 0, 0, time.UTC)
	in := &BuildManifest{
		Schema:        SchemaVersion,
		Name:          "client-base",
		AtomosVersion: "0.1.0",
		Bootstrap: BootstrapRecord{
			Image: "docker.io/library/debian@sha256:abcdef",
		},
		Steps: []StepRecord{
			{ID: "kernel", Module: "kernel-install", Key: "sha256:11"},
			{ID: "host", Module: "hostname", Key: "sha256:22"},
		},
		Outputs: OutputsRecord{
			Initramfs: ArtifactRecord{Digest: "sha256:33"},
			UKI:       ArtifactRecord{Path: "client-base.efi", Digest: "sha256:44"},
		},
		BuiltAt: t0,
	}

	var buf bytes.Buffer
	require.NoError(t, in.Save(&buf))

	got, err := Load(&buf)
	require.NoError(t, err)
	require.Equal(t, in, got)
}

func TestLoad_RejectsInvalidJSON(t *testing.T) {
	_, err := Load(bytes.NewReader([]byte("not json")))
	require.Error(t, err)
}
