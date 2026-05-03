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

	// User listed kernel + host explicitly; defaults inject timezone,
	// keyboard, and locale → five total.
	require.Len(t, plan, 5)
	require.Equal(t, "kernel", plan[0].StepID)
	require.Equal(t, "host", plan[1].StepID)

	// First step's parent is the layer-0 key.
	expectedL0 := DeriveLayer0Key("0.1.0", cfg.Name, "debian@sha256:abc")
	require.Equal(t, expectedL0, plan[0].Parent)

	// Each subsequent step's parent is the previous step's key.
	for i := 1; i < len(plan); i++ {
		require.Equal(t, plan[i-1].Key, plan[i].Parent,
			"step %d (%s) parent must be step %d's key", i, plan[i].StepID, i-1)
	}
}

func TestPlan_RejectsUnknownModule(t *testing.T) {
	bad := strings.Replace(yamlFixture, "module: hostname", "module: zzznope", 1)
	cfg, err := config.Load(strings.NewReader(bad))
	require.NoError(t, err)
	_, err = Plan("0.1.0", "x", cfg)
	require.Error(t, err)
}

// composerStub registers as "test-composer". It always expands into
// two hostname sub-steps, demonstrating recursive plan expansion.
type composerStub struct{}

func (composerStub) ID() string                  { return "test-composer" }
func (composerStub) NewConfig() modulekit.Config { return &composerCfg{} }
func (composerStub) Run(modulekit.Context, modulekit.Config) error {
	return nil
}
func (composerStub) Compose(stepID string, _ modulekit.Config) ([]modulekit.ComposedStep, error) {
	return []modulekit.ComposedStep{
		{ID: "first", Module: "hostname", With: map[string]any{"hostname": stepID + "-a"}},
		{ID: "second", Module: "hostname", With: map[string]any{"hostname": stepID + "-b"}},
	}, nil
}

type composerCfg struct{}

func (*composerCfg) Validate() error { return nil }

func init() { modulekit.Register(composerStub{}) }

func TestPlan_ComposerExpandsIntoSubSteps(t *testing.T) {
	body := `
schema: 1
name: x
bootstrap: {source: oci, image: debian:stable}
output: {dir: ./artifacts}
steps:
  - id: kernel
    module: kernel-install
    with: {packages: [linux-image-amd64, systemd, systemd-sysv, systemd-boot-efi, fakeroot]}
  - id: parent
    module: test-composer
  - id: trailing-host
    module: hostname
    with: {hostname: trailer}
`
	cfg, err := config.Load(strings.NewReader(body))
	require.NoError(t, err)

	plan, err := Plan("0.1.0", "debian@sha256:abc", cfg)
	require.NoError(t, err)

	// Locate the composer's parent step.
	var parentIdx, firstIdx, secondIdx, trailingIdx int
	for i, p := range plan {
		switch p.StepID {
		case "parent":
			parentIdx = i
		case "parent.first":
			firstIdx = i
		case "parent.second":
			secondIdx = i
		case "trailing-host":
			trailingIdx = i
		}
	}
	require.Greater(t, parentIdx, 0, "parent step missing")
	require.Equal(t, parentIdx+1, firstIdx, "first sub-step must follow parent immediately")
	require.Equal(t, firstIdx+1, secondIdx, "second sub-step must follow first")
	require.Equal(t, secondIdx+1, trailingIdx, "trailing step must come after sub-steps")

	// Cache-key chain must thread through the expansion.
	require.Equal(t, plan[parentIdx].Key, plan[firstIdx].Parent,
		"first sub-step's parent must be the composer's key")
	require.Equal(t, plan[firstIdx].Key, plan[secondIdx].Parent,
		"second sub-step's parent must be the first's key")
	require.Equal(t, plan[secondIdx].Key, plan[trailingIdx].Parent,
		"trailing step's parent must be the last sub-step's key")
}

func TestPlan_DifferentNameInvalidatesCache(t *testing.T) {
	cfg1, err := config.Load(strings.NewReader(yamlFixture))
	require.NoError(t, err)
	cfg2, err := config.Load(strings.NewReader(strings.Replace(yamlFixture, "name: x", "name: y", 1)))
	require.NoError(t, err)

	plan1, err := Plan("0.1.0", "debian@sha256:abc", cfg1)
	require.NoError(t, err)
	plan2, err := Plan("0.1.0", "debian@sha256:abc", cfg2)
	require.NoError(t, err)

	require.NotEqual(t, plan1[0].Parent, plan2[0].Parent,
		"renaming the build must change the layer-0 key")
	for i := range plan1 {
		require.NotEqual(t, plan1[i].Key, plan2[i].Key,
			"step %d (%s) must get a different cache key when name changes",
			i, plan1[i].StepID)
	}
}
