package engine

import (
	"strings"
	"testing"

	"atomos/internal/config"
	"atomos/internal/modulekit"
	_ "atomos/internal/modules/all"

	"github.com/stretchr/testify/require"
)

const yamlFixture = `
schema: 1
name: x
bootstrap: {source: oci, image: debian:stable}
output: {dir: ./artifacts}
steps:
  - id: kernel
    module: kernel-install
    with: {packages: [linux-image-amd64, systemd, systemd-sysv, systemd-boot-efi, fakeroot]}
  - id: host
    module: hostname
    with: {hostname: test-host}
`

func TestPlan_BuildsChain(t *testing.T) {
	cfg, err := config.Load(strings.NewReader(yamlFixture))
	require.NoError(t, err)
	require.NoError(t, cfg.Validate(modulekit.RegisteredSet()))
	plan, err := Plan("0.1.0", "debian@sha256:abc", cfg)
	require.NoError(t, err)
	require.Len(t, plan, 2)

	require.Equal(t, "kernel", plan[0].StepID)
	require.Equal(t, "host", plan[1].StepID)

	// First step's parent is the layer-0 key.
	expectedL0 := DeriveLayer0Key("0.1.0", "debian@sha256:abc")
	require.Equal(t, expectedL0, plan[0].Parent)

	// Second step's parent is the first step's key.
	require.Equal(t, plan[0].Key, plan[1].Parent)
}

func TestPlan_RejectsUnknownModule(t *testing.T) {
	bad := strings.Replace(yamlFixture, "module: hostname", "module: zzznope", 1)
	cfg, err := config.Load(strings.NewReader(bad))
	require.NoError(t, err)
	_, err = Plan("0.1.0", "x", cfg)
	require.Error(t, err)
}
