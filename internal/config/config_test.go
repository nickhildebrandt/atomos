package config

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

const minimalYAML = `
schema: 1
name: minimal
bootstrap:
  source: oci
  image: debian:stable
output:
  dir: ./artifacts
  uki:
    cmdline: [rw, quiet]
steps:
  - id: kernel
    module: kernel-install
    with:
      packages: [linux-image-amd64, systemd, systemd-sysv, systemd-boot-efi]
  - id: host
    module: hostname
    with:
      hostname: minimal
`

func TestLoad_Minimal(t *testing.T) {
	c, err := Load(strings.NewReader(minimalYAML))
	require.NoError(t, err)
	require.Equal(t, 1, c.Schema)
	require.Equal(t, "minimal", c.Name)
	require.Equal(t, "oci", c.Bootstrap.Source)
	require.Equal(t, "debian:stable", c.Bootstrap.Image)
	require.Equal(t, "amd64", c.Bootstrap.Arch, "default arch should be amd64")
	require.Equal(t, "auto", c.Cache.Backend, "default cache.backend should be auto")
	require.Equal(t, "zstd", c.Output.Initramfs.Compression)
	require.Equal(t, 9, c.Output.Initramfs.Level)

	// User listed kernel + host explicitly; defaults inject timezone,
	// keyboard, and locale. Five total.
	require.Len(t, c.Steps, 5)
	require.Equal(t, "kernel", c.Steps[0].ID)
	require.Equal(t, "kernel-install", c.Steps[0].Module)
	require.Equal(t, "host", c.Steps[1].ID,
		"user-supplied hostname step preserves its position")
}

func TestLoad_RejectsInvalidYAML(t *testing.T) {
	_, err := Load(strings.NewReader(":\n  not: valid:: yaml"))
	require.Error(t, err)
}
