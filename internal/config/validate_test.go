package config

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// allRegistered is a fake module registry covering every module id used in
// validation tests. Validate refuses unknown modules, so we always pass in a
// permissive set unless a specific test wants to exercise that check.
var allRegistered = map[string]bool{
	"kernel-install": true,
	"hostname":       true,
	"apt-install":    true,
	"file-copy":      true,
	"btrfs-mount":    true,
	"timezone":       true,
	"keyboard":       true,
	"locale":         true,
}

func loadOK(t *testing.T, body string) *Config {
	t.Helper()
	c, err := Load(strings.NewReader(body))
	require.NoError(t, err)
	return c
}

func TestValidate_HappyPath(t *testing.T) {
	c := loadOK(t, minimalYAML)
	require.NoError(t, c.Validate(allRegistered))
}

func TestValidate_SchemaVersion(t *testing.T) {
	c := loadOK(t, strings.Replace(minimalYAML, "schema: 1", "schema: 99", 1))
	err := c.Validate(allRegistered)
	require.Error(t, err)
	require.Contains(t, err.Error(), "schema: version 99")
}

func TestValidate_NameRequired(t *testing.T) {
	c := loadOK(t, strings.Replace(minimalYAML, "name: minimal", "name: \"\"", 1))
	err := c.Validate(allRegistered)
	require.Error(t, err)
	require.Contains(t, err.Error(), "name: required")
}

func TestValidate_BootstrapSource(t *testing.T) {
	c := loadOK(t, strings.Replace(minimalYAML, "source: oci", "source: ftp", 1))
	err := c.Validate(allRegistered)
	require.Error(t, err)
	require.Contains(t, err.Error(), "bootstrap.source")
}

func TestValidate_StepIDFormat(t *testing.T) {
	c := loadOK(t, strings.Replace(minimalYAML, "id: kernel", "id: Kernel_With_Caps", 1))
	err := c.Validate(allRegistered)
	require.Error(t, err)
	require.Contains(t, err.Error(), "must match")
}

func TestValidate_StepIDAllowsLeadingUnderscore(t *testing.T) {
	// Auto-injected steps use names like "_default-kernel"; the validator
	// must accept them.
	body := strings.Replace(minimalYAML, "id: kernel", "id: _default-kernel", 1)
	c := loadOK(t, body)
	require.NoError(t, c.Validate(allRegistered))
}

func TestValidate_DuplicateStepID(t *testing.T) {
	body := strings.Replace(minimalYAML, "id: host", "id: kernel", 1)
	c := loadOK(t, body)
	err := c.Validate(allRegistered)
	require.Error(t, err)
	require.Contains(t, err.Error(), "duplicated")
}

func TestValidate_UnknownModule(t *testing.T) {
	c := loadOK(t, strings.Replace(minimalYAML, "module: hostname", "module: nonsense", 1))
	err := c.Validate(allRegistered)
	require.Error(t, err)
	require.Contains(t, err.Error(), "not registered")
}

func TestValidate_CacheBackend(t *testing.T) {
	body := minimalYAML + "\ncache:\n  backend: nope\n"
	c := loadOK(t, body)
	err := c.Validate(allRegistered)
	require.Error(t, err)
	require.Contains(t, err.Error(), "cache.backend")
}

// ----- Required modules: now auto-injected, so verify presence. ------------

func TestRequiredModules_AutoInjectedForBareConfig(t *testing.T) {
	body := `
schema: 1
name: bare
`
	c := loadOK(t, body)
	require.NoError(t, c.Validate(allRegistered))

	mods := map[string]int{}
	for _, s := range c.Steps {
		mods[s.Module]++
	}
	for _, req := range RequiredModules() {
		require.Equal(t, 1, mods[req], "%s must be auto-injected exactly once", req)
	}
}

func TestRequiredModules_AutoInjectedAroundUserSteps(t *testing.T) {
	body := `
schema: 1
name: nope
steps:
  - id: utils
    module: apt-install
    with: {packages: [vim]}
`
	c := loadOK(t, body)
	require.NoError(t, c.Validate(allRegistered))

	// kernel-install must come BEFORE apt-install; hostname AFTER.
	idx := map[string]int{}
	for i, s := range c.Steps {
		idx[s.Module] = i
	}
	require.Less(t, idx["kernel-install"], idx["apt-install"])
	require.Greater(t, idx["hostname"], idx["apt-install"])
}

func TestRequiredModules_PublicAccessor(t *testing.T) {
	got := RequiredModules()
	require.Equal(t, []string{"kernel-install", "hostname"}, got)
	got[0] = "evil" // mutating the returned slice must NOT affect internal list
	require.Equal(t, []string{"kernel-install", "hostname"}, RequiredModules())
}
