package testharness

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"atomos/internal/config"
	_ "atomos/internal/modules/all"

	"github.com/stretchr/testify/require"
)

func TestAugmentConfig_AppendsTwoSteps(t *testing.T) {
	cfg, err := config.LoadFile(writeYAML(t, `schema: 1
name: example
bootstrap: {source: oci, image: debian:stable}
output: {dir: ./out}
steps:
  - id: utils
    module: apt-install
    with: {packages: [vim]}
`))
	require.NoError(t, err)
	before := len(cfg.Steps)

	out, err := augmentConfig(cfg, "/host/atomos-testd", "/host/atomos-testd.service", "/tmp/test-out")
	require.NoError(t, err)

	require.Equal(t, before+2, len(out.Steps),
		"augmentConfig must append exactly two steps (testd binary + service)")
	require.Equal(t, "_atomos-testd-bin", out.Steps[len(out.Steps)-2].ID)
	require.Equal(t, "file-copy", out.Steps[len(out.Steps)-2].Module)
	require.Equal(t, "_atomos-testd-svc", out.Steps[len(out.Steps)-1].ID)
	require.Equal(t, "systemd-units", out.Steps[len(out.Steps)-1].Module)
}

func TestAugmentConfig_DoesNotMutateInput(t *testing.T) {
	cfg, err := config.LoadFile(writeYAML(t, `schema: 1
name: example
bootstrap: {source: oci, image: debian:stable}
output: {dir: ./out}
`))
	require.NoError(t, err)
	originalLen := len(cfg.Steps)

	_, err = augmentConfig(cfg, "/host/testd", "/host/unit", "/tmp/test-out")
	require.NoError(t, err)
	require.Equal(t, originalLen, len(cfg.Steps),
		"augmentConfig must not mutate the input cfg's Steps slice")
}

func TestAugmentConfig_OverridesCmdline(t *testing.T) {
	cfg, err := config.LoadFile(writeYAML(t, `schema: 1
name: example
bootstrap: {source: oci, image: debian:stable}
output:
  dir: ./out
  uki:
    cmdline: [quiet, splash]
`))
	require.NoError(t, err)

	out, err := augmentConfig(cfg, "/host/testd", "/host/unit", "/tmp/test-out")
	require.NoError(t, err)

	require.NotContains(t, out.Output.UKI.Cmdline, "quiet",
		"production cmdline must not leak into the test variant")
	require.Contains(t, out.Output.UKI.Cmdline, "console=ttyS0")
	require.Contains(t, out.Output.UKI.Cmdline, "systemd.unit=multi-user.target")
}

func TestAugmentConfig_BinStepReferencesHostPath(t *testing.T) {
	cfg, err := config.LoadFile(writeYAML(t, `schema: 1
name: example
bootstrap: {source: oci, image: debian:stable}
output: {dir: ./out}
`))
	require.NoError(t, err)

	out, err := augmentConfig(cfg, "/some/host/path/atomos-testd", "/some/host/path/atomos-testd.service", "/tmp/test-out")
	require.NoError(t, err)

	binStep := stepByID(t, out, "_atomos-testd-bin")
	require.Contains(t, string(binStep.With), "/some/host/path/atomos-testd")
	require.Contains(t, string(binStep.With), "/usr/local/bin/atomos-testd")

	svcStep := stepByID(t, out, "_atomos-testd-svc")
	require.Contains(t, string(svcStep.With), "atomos-testd.service")
	require.Contains(t, string(svcStep.With), `"enable":true`)
}

func TestWriteAugmentedYAML_RoundTripsThroughLoader(t *testing.T) {
	dir := t.TempDir()
	user := writeYAML(t, `schema: 1
name: example
bootstrap: {source: oci, image: debian:stable}
output: {dir: ./out}
steps:
  - id: utils
    module: apt-install
    with: {packages: [vim, htop]}
`)

	outDir := filepath.Join(dir, "out")
	out, err := writeAugmentedYAML(dir, user, outDir, []byte("fake-binary"), "[Unit]\nDescription=t\n")
	require.NoError(t, err)
	require.FileExists(t, out)
	require.FileExists(t, filepath.Join(dir, "atomos-testd"))
	require.FileExists(t, filepath.Join(dir, "atomos-testd.service"))

	// The augmented YAML must be loadable: this is the contract
	// engine.BuildAll relies on.
	cfg, err := config.LoadFile(out)
	require.NoError(t, err)

	// User's apt-install step survives the round-trip.
	utils := stepByID(t, cfg, "utils")
	var with struct {
		Packages []string `json:"packages"`
	}
	require.NoError(t, json.Unmarshal(utils.With, &with))
	require.Equal(t, []string{"vim", "htop"}, with.Packages)
}

// helpers --------------------------------------------------------------

func writeYAML(t *testing.T, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "atomos.yaml")
	require.NoError(t, os.WriteFile(p, []byte(body), 0o644))
	return p
}

func stepByID(t *testing.T, cfg *config.Config, id string) config.Step {
	t.Helper()
	for _, s := range cfg.Steps {
		if s.ID == id {
			return s
		}
	}
	t.Fatalf("step %q not found in config", id)
	return config.Step{}
}
