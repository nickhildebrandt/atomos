package config

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestApplyStepDefaults_AllMissingInjectsAll(t *testing.T) {
	body := `
schema: 1
name: example
bootstrap: {source: oci, image: debian:stable}
output: {dir: ./out}
`
	c, err := Load(strings.NewReader(body))
	require.NoError(t, err)

	// kernel-install prepended, hostname/locale/keyboard/timezone appended.
	mods := []string{}
	for _, s := range c.Steps {
		mods = append(mods, s.Module)
	}
	require.Equal(t, "kernel-install", mods[0],
		"kernel-install must be the first step")
	require.Equal(t, "hostname", mods[len(mods)-1],
		"hostname must be the last step")
	require.Contains(t, mods, "timezone")
	require.Contains(t, mods, "keyboard")
	require.Contains(t, mods, "locale")
}

func TestApplyStepDefaults_PreservesUserSteps(t *testing.T) {
	body := `
schema: 1
name: example
bootstrap: {source: oci, image: debian:stable}
output: {dir: ./out}
steps:
  - id: utils
    module: apt-install
    with: {packages: [vim]}
`
	c, err := Load(strings.NewReader(body))
	require.NoError(t, err)

	// User's apt-install step must appear, sandwiched between the auto
	// kernel-install (first) and the auto identity steps.
	mods := []string{}
	for _, s := range c.Steps {
		mods = append(mods, s.Module)
	}
	require.Equal(t, "kernel-install", mods[0])
	require.Contains(t, mods, "apt-install")
	require.Equal(t, "hostname", mods[len(mods)-1])
}

func TestApplyStepDefaults_RespectsExplicitModules(t *testing.T) {
	body := `
schema: 1
name: example
bootstrap: {source: oci, image: debian:stable}
output: {dir: ./out}
steps:
  - id: kernel
    module: kernel-install
    with: {packages: [linux-image-amd64, systemd, systemd-sysv, systemd-boot-efi]}
  - id: host
    module: hostname
    with: {hostname: explicit-host}
`
	c, err := Load(strings.NewReader(body))
	require.NoError(t, err)

	count := map[string]int{}
	for _, s := range c.Steps {
		count[s.Module]++
	}
	require.Equal(t, 1, count["kernel-install"], "no duplicate kernel-install")
	require.Equal(t, 1, count["hostname"], "no duplicate hostname")
}

func TestApplyStepDefaults_HostnameDerivedFromName(t *testing.T) {
	body := `
schema: 1
name: My_Build.Name
bootstrap: {source: oci, image: debian:stable}
output: {dir: ./out}
`
	c, err := Load(strings.NewReader(body))
	require.NoError(t, err)
	for _, s := range c.Steps {
		if s.Module == "hostname" {
			require.Contains(t, string(s.With), `"hostname":"my-build-name"`)
			return
		}
	}
	t.Fatal("hostname step not injected")
}

func TestSanitizeHostname(t *testing.T) {
	cases := map[string]string{
		"":                      "atomos",
		"foo":                   "foo",
		"FOO":                   "foo",
		"My Build":              "my-build",
		"My_Build.Name":         "my-build-name",
		"---leading":            "leading",
		"trailing---":           "trailing",
		"-only-":                "only",
		"a..b__c--d":            "a-b-c-d",
		"!!@@##":                "atomos",
		strings.Repeat("a", 70): strings.Repeat("a", 63),
	}
	for in, want := range cases {
		require.Equal(t, want, SanitizeHostname(in), "SanitizeHostname(%q)", in)
	}
}

func TestAppliedDefaults_PublicAccessor(t *testing.T) {
	c, err := Load(strings.NewReader(`schema: 1
name: example
`))
	require.NoError(t, err)
	got := c.AppliedDefaults()
	require.NotEmpty(t, got, "should contain auto-injected step summaries")
	// Mutating the returned slice must not affect the underlying state.
	got[0] = "evil"
	require.NotEqual(t, "evil", c.AppliedDefaults()[0],
		"AppliedDefaults must return a defensive copy")
}

func TestApplyDefaults_FillsBootstrapAndOutput(t *testing.T) {
	body := `
schema: 1
name: minimal
`
	c, err := Load(strings.NewReader(body))
	require.NoError(t, err)
	require.Equal(t, "oci", c.Bootstrap.Source)
	require.Equal(t, "debian:stable", c.Bootstrap.Image)
	require.Equal(t, "amd64", c.Bootstrap.Arch)
	require.Equal(t, "./artifacts", c.Output.Dir)
	require.Equal(t, []string{"rw"}, c.Output.UKI.Cmdline)
	require.Equal(t, "zstd", c.Output.Squashfs.Compression)
	require.Equal(t, 15, c.Output.Squashfs.Level)
	require.Equal(t, 256*1024, c.Output.Squashfs.BlockSize)
}
