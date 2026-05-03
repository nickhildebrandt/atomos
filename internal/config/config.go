// Package config defines the YAML schema for an atomos build, the loader
// that parses it, and the validator that rejects malformed configs before
// any cache lookup or external command runs.
//
// The package is deliberately the only place that interprets YAML: every
// other layer of atomos consumes the typed structs defined here.
package config

import (
	"encoding/json"
	"fmt"
	"io"
	"os"

	"sigs.k8s.io/yaml"
)

// SchemaVersion is the only supported config schema. Bumping is reserved for
// breaking changes; consumers should refuse to load a config that declares a
// higher version than this constant.
const SchemaVersion = 1

// Config is the typed in-memory representation of a parsed atomos.yaml. The
// raw bytes of every step's "with:" block are kept as JSON (sigs.k8s.io/yaml
// transforms YAML to JSON internally) so each module can later unmarshal
// into its own typed config type.
type Config struct {
	Schema    int       `json:"schema"`
	Name      string    `json:"name"`
	Bootstrap Bootstrap `json:"bootstrap"`
	Cache     Cache     `json:"cache,omitempty"`
	Output    Output    `json:"output"`
	Steps     []Step    `json:"steps"`

	// appliedDefaults is the list of module summaries that were
	// auto-injected by applyStepDefaults. Read it via AppliedDefaults().
	appliedDefaults []string `json:"-"`
}

// Bootstrap describes where the layer-0 root filesystem comes from.
type Bootstrap struct {
	Source   string `json:"source"`
	Image    string `json:"image"`
	Registry string `json:"registry,omitempty"`
	Arch     string `json:"arch,omitempty"`
	Digest   string `json:"digest,omitempty"`
}

// Cache configures the layer cache backend.
type Cache struct {
	Dir     string `json:"dir,omitempty"`
	Backend string `json:"backend,omitempty"`
}

// Output configures artifact destinations and UKI assembly.
type Output struct {
	Dir       string    `json:"dir"`
	Initramfs Initramfs `json:"initramfs,omitempty"`
	Squashfs  Squashfs  `json:"squashfs,omitempty"`
	UKI       UKI       `json:"uki,omitempty"`
}

// Initramfs configures the cpio.zst output (the small init image that
// loads kernel modules and pivots into the squashfs).
type Initramfs struct {
	Compression string `json:"compression,omitempty"`
	Level       int    `json:"level,omitempty"`
}

// Squashfs configures the read-only rootfs image embedded in the
// initramfs.
type Squashfs struct {
	// Compression algorithm. Defaults to "zstd"; "lz4", "lzo", "xz",
	// "gzip" also accepted.
	Compression string `json:"compression,omitempty"`
	// Level is the compression level. Range depends on algorithm; for
	// zstd 1–22 with 15 a common balance.
	Level int `json:"level,omitempty"`
	// BlockSize in bytes. Powers of two from 4096 to 1048576.
	// Defaults to 256 KiB.
	BlockSize int `json:"blockSize,omitempty"`
	// Excludes is the list of paths inside the rootfs that should not
	// appear in the squashfs (e.g. /var/cache/apt/archives, /tmp).
	// Atomos always excludes a baseline set; entries here are added.
	Excludes []string `json:"excludes,omitempty"`
}

// UKI configures Unified Kernel Image assembly.
type UKI struct {
	Cmdline []string `json:"cmdline,omitempty"`
}

// Step is one pipeline step. The "With" block is delivered as raw JSON so
// each module can unmarshal it into its own typed config struct.
type Step struct {
	ID     string          `json:"id"`
	Module string          `json:"module"`
	With   json.RawMessage `json:"with,omitempty"`
}

// Load reads and parses a config from r. Defaults are applied (so users can
// omit most fields) and missing standard system-identity steps (timezone,
// keyboard, locale, hostname, kernel-install) are auto-injected with safe
// values. Validate must still be called explicitly.
func Load(r io.Reader) (*Config, error) {
	data, err := io.ReadAll(r)
	if err != nil {
		return nil, fmt.Errorf("config: read: %w", err)
	}
	var c Config
	if err := yaml.Unmarshal(data, &c); err != nil {
		return nil, fmt.Errorf("config: parse: %w", err)
	}
	c.applyDefaults()
	c.applyStepDefaults()
	return &c, nil
}

// LoadFile is a convenience wrapper around Load.
func LoadFile(path string) (*Config, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return Load(f)
}

// applyDefaults fills in fields that may be omitted in the YAML. The
// build name (which becomes the .efi filename) is intentionally NOT
// defaulted: validation later requires it, so users always make a
// deliberate choice about what their image is called.
func (c *Config) applyDefaults() {
	if c.Schema == 0 {
		c.Schema = SchemaVersion
	}
	if c.Bootstrap.Source == "" {
		c.Bootstrap.Source = "oci"
	}
	if c.Bootstrap.Image == "" {
		c.Bootstrap.Image = "debian:stable"
	}
	if c.Bootstrap.Arch == "" {
		c.Bootstrap.Arch = "amd64"
	}
	if c.Bootstrap.Registry == "" {
		c.Bootstrap.Registry = "docker.io/library/debian"
	}
	if c.Cache.Dir == "" {
		c.Cache.Dir = "~/.cache/atomos"
	}
	if c.Cache.Backend == "" {
		c.Cache.Backend = "auto"
	}
	if c.Output.Dir == "" {
		c.Output.Dir = "./artifacts"
	}
	if c.Output.Initramfs.Compression == "" {
		c.Output.Initramfs.Compression = "zstd"
	}
	if c.Output.Initramfs.Level == 0 {
		c.Output.Initramfs.Level = 9
	}
	if c.Output.Squashfs.Compression == "" {
		c.Output.Squashfs.Compression = "zstd"
	}
	if c.Output.Squashfs.Level == 0 {
		c.Output.Squashfs.Level = 15
	}
	if c.Output.Squashfs.BlockSize == 0 {
		c.Output.Squashfs.BlockSize = 256 * 1024
	}
	if len(c.Output.UKI.Cmdline) == 0 {
		// In the squashfs+overlay model the writable tmpfs sits on top
		// of the read-only squashfs and our atomos-init binary sizes
		// it from the `atomos.upper_size=` cmdline parameter (default
		// 80%). The kernel's own initramfs tmpfs is small (just init +
		// kernel modules + the squashfs file), so we do not need
		// rootflags=size=… any more.
		c.Output.UKI.Cmdline = []string{"rw"}
	}
}
