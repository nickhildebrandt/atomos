package config

import (
	"errors"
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

// ----- Required-modules tests (load-bearing per spec §7.1) -------------------

const noRequiredYAML = `
schema: 1
name: nope
bootstrap:
  source: oci
  image: debian:stable
output:
  dir: ./artifacts
steps:
  - id: utils
    module: apt-install
    with: {packages: [vim]}
`

func TestRequiredModules_AllMissing(t *testing.T) {
	c := loadOK(t, noRequiredYAML)
	err := c.checkRequiredModules()
	require.Error(t, err)
	var miss *MissingRequiredModulesError
	require.True(t, errors.As(err, &miss))
	require.ElementsMatch(t, []string{"kernel-install", "hostname"}, miss.Missing)
	require.Contains(t, err.Error(), "kernel-install")
	require.Contains(t, err.Error(), "hostname")
	require.Contains(t, err.Error(), "must declare its hostname")
}

func TestRequiredModules_OneMissing_Kernel(t *testing.T) {
	body := `
schema: 1
name: nokernel
bootstrap: {source: oci, image: debian:stable}
output: {dir: ./artifacts}
steps:
  - id: host
    module: hostname
    with: {hostname: x}
`
	c := loadOK(t, body)
	err := c.checkRequiredModules()
	require.Error(t, err)
	var miss *MissingRequiredModulesError
	require.True(t, errors.As(err, &miss))
	require.Equal(t, []string{"kernel-install"}, miss.Missing)
}

func TestRequiredModules_OneMissing_Hostname(t *testing.T) {
	body := `
schema: 1
name: nohost
bootstrap: {source: oci, image: debian:stable}
output: {dir: ./artifacts}
steps:
  - id: kernel
    module: kernel-install
    with: {}
`
	c := loadOK(t, body)
	err := c.checkRequiredModules()
	require.Error(t, err)
	var miss *MissingRequiredModulesError
	require.True(t, errors.As(err, &miss))
	require.Equal(t, []string{"hostname"}, miss.Missing)
}

func TestRequiredModules_BothPresent(t *testing.T) {
	c := loadOK(t, minimalYAML)
	require.NoError(t, c.checkRequiredModules())
}

func TestRequiredModules_DuplicateAllowed(t *testing.T) {
	// Listing a required module twice is permitted; each step is independent
	// and steps with the same module id are valid (different step ids).
	body := strings.Replace(minimalYAML,
		"  - id: host\n    module: hostname\n    with:\n      hostname: minimal",
		"  - id: host\n    module: hostname\n    with: {hostname: a}\n  - id: host2\n    module: hostname\n    with: {hostname: b}",
		1)
	c := loadOK(t, body)
	require.NoError(t, c.checkRequiredModules())
}

func TestRequiredModules_RunsAlongsideOtherChecks(t *testing.T) {
	// Even though the schema is wrong, the required-modules error must be
	// included — users should see every problem in one run.
	c := loadOK(t, strings.Replace(noRequiredYAML, "schema: 1", "schema: 99", 1))
	err := c.Validate(allRegistered)
	require.Error(t, err)
	require.Contains(t, err.Error(), "schema: version 99")
	require.Contains(t, err.Error(), "kernel-install")
	require.Contains(t, err.Error(), "hostname")
}

func TestRequiredModules_PublicAccessor(t *testing.T) {
	got := RequiredModules()
	require.Equal(t, []string{"kernel-install", "hostname"}, got)
	got[0] = "evil" // mutating the returned slice must NOT affect internal list
	require.Equal(t, []string{"kernel-install", "hostname"}, RequiredModules())
}
