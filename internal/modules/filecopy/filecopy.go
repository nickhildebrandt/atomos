// Package filecopy copies host-side files into the rootfs at user-chosen
// destinations with explicit modes. The module records the content hash of
// every source file via AuxInputs so cache invalidation tracks edits to
// the host files even when the YAML did not change.
package filecopy

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"atomos/internal/modulekit"
	"atomos/internal/testkit"
)

// ID is the registered module name.
const ID = "file-copy"

// Entry describes one host-to-rootfs file copy.
type Entry struct {
	Src   string `json:"src"`
	Dst   string `json:"dst"`
	Mode  uint32 `json:"mode,omitempty"` // octal in YAML (0644); zero means 0644
	Owner string `json:"owner,omitempty"`
	Group string `json:"group,omitempty"`
}

// Config is the typed YAML "with:" block.
type Config struct {
	Entries []Entry `json:"entries"`
}

// Validate implements modulekit.Config.
func (c *Config) Validate() error {
	if len(c.Entries) == 0 {
		return errors.New("file-copy: entries required")
	}
	for i, e := range c.Entries {
		if e.Src == "" {
			return fmt.Errorf("file-copy: entries[%d].src required", i)
		}
		if e.Dst == "" {
			return fmt.Errorf("file-copy: entries[%d].dst required", i)
		}
		if !filepath.IsAbs(e.Dst) && !startsWithSlash(e.Dst) {
			// Relative dst is allowed; it is taken as relative to /.
			continue
		}
	}
	return nil
}

func startsWithSlash(s string) bool { return len(s) > 0 && s[0] == '/' }

// Module implements modulekit.Module.
type Module struct{}

// ID returns the module id.
func (Module) ID() string { return ID }

// NewConfig returns a fresh typed config.
func (Module) NewConfig() modulekit.Config { return &Config{} }

// Run copies each entry's src (a host path) into the rootfs at dst with the
// given mode.
func (Module) Run(ctx modulekit.Context, cfg modulekit.Config) error {
	c := cfg.(*Config)
	rfs := ctx.Rootfs()
	for _, e := range c.Entries {
		mode := os.FileMode(e.Mode)
		if mode == 0 {
			mode = 0o644
		}
		dst := filepath.ToSlash(filepath.Clean(e.Dst))
		if startsWithSlash(dst) {
			dst = dst[1:]
		}
		data, err := os.ReadFile(e.Src)
		if err != nil {
			return fmt.Errorf("file-copy: read %s: %w", e.Src, err)
		}
		if err := rfs.WriteFile(dst, data, mode); err != nil {
			return err
		}
	}
	return nil
}

// AuxInputs hashes the content of every Src file so the cache key changes
// when a copied file's contents change without a corresponding YAML edit.
func (Module) AuxInputs(cfg modulekit.Config) ([]modulekit.InputDigest, error) {
	c := cfg.(*Config)
	out := make([]modulekit.InputDigest, 0, len(c.Entries))
	for _, e := range c.Entries {
		d, err := hashFile(e.Src)
		if err != nil {
			return nil, err
		}
		out = append(out, modulekit.InputDigest{Name: e.Src + "→" + e.Dst, Digest: d})
	}
	return out, nil
}

func hashFile(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return "sha256:" + hex.EncodeToString(h.Sum(nil)), nil
}

// Tests returns assertions that each entry's destination file exists
// inside the guest with the expected content (read back from the
// host-side source) and the configured mode. Sources that fail to
// read here become test errors at runtime; the build phase already
// caught missing files via AuxInputs.
func (Module) Tests(cfg modulekit.Config) []testkit.Test {
	c := cfg.(*Config)
	out := make([]testkit.Test, 0, len(c.Entries))
	for _, e := range c.Entries {
		dst := e.Dst
		if !startsWithSlash(dst) {
			dst = "/" + dst
		}
		body, err := os.ReadFile(e.Src)
		if err != nil {
			// Defer the surfacing: emit a test that always fails
			// with this error so the runner reports it cleanly
			// instead of panicking during plan walk.
			out = append(out, failingTest{
				name: "file-copy:" + dst,
				err:  fmt.Errorf("read source %s: %w", e.Src, err),
			})
			continue
		}
		mode := e.Mode
		if mode == 0 {
			mode = 0o644
		}
		out = append(out, testkit.File{
			TestName: "file-copy:" + dst,
			Path:     dst,
			Equals:   body,
			Mode:     mode,
		})
	}
	return out
}

// failingTest is a small Test that just returns its stored error. Used
// when Tests() needs to defer a host-side problem (unreadable source
// file) into a test failure.
type failingTest struct {
	name string
	err  error
}

func (f failingTest) Name() string             { return f.name }
func (f failingTest) Run(testkit.Client) error { return f.err }

func init() { modulekit.Register(Module{}) }
