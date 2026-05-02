// Package locale generates UTF-8 locales and sets the system default.
package locale

import (
	"errors"
	"fmt"
	"strings"

	"atomos/internal/modulekit"
	"atomos/internal/modulekit/helpers"
)

// ID is the registered module name.
const ID = "locale"

// Config is the typed YAML "with:" block.
type Config struct {
	Generate []string `json:"generate"`
	Default  string   `json:"default"`
}

// Validate implements modulekit.Config.
func (c *Config) Validate() error {
	if len(c.Generate) == 0 {
		return errors.New("locale: generate must list at least one locale")
	}
	if c.Default == "" {
		return errors.New("locale: default required")
	}
	return nil
}

// Module implements modulekit.Module.
type Module struct{}

// ID returns the module id.
func (Module) ID() string { return ID }

// NewConfig returns a fresh typed config.
func (Module) NewConfig() modulekit.Config { return &Config{} }

// Run writes /etc/locale.gen and /etc/default/locale, then runs locale-gen.
func (Module) Run(ctx modulekit.Context, cfg modulekit.Config) error {
	c := cfg.(*Config)
	if err := helpers.AptEnsureInstalled(ctx, "locales"); err != nil {
		return err
	}
	rfs := ctx.Rootfs()
	body := strings.Join(c.Generate, "\n") + "\n"
	if err := helpers.WriteIfChanged(rfs, "etc/locale.gen", []byte(body), 0o644); err != nil {
		return err
	}
	def := fmt.Sprintf("LANG=%s\n", c.Default)
	if err := helpers.WriteIfChanged(rfs, "etc/default/locale", []byte(def), 0o644); err != nil {
		return err
	}
	return ctx.Exec().RunFakeroot([]string{"locale-gen"}, modulekit.RunOptions{})
}

func init() { modulekit.Register(Module{}) }
