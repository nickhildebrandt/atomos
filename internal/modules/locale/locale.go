// Package locale generates UTF-8 locales and sets the system default.
package locale

import (
	"errors"
	"fmt"
	"strings"

	"atomos/internal/modulekit"
	"atomos/internal/modulekit/helpers"
	"atomos/internal/testkit"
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

// Tests returns assertions that the configured default locale is in
// /etc/default/locale and that every generated locale appears in the
// `locale -a` output.
func (Module) Tests(cfg modulekit.Config) []testkit.Test {
	c := cfg.(*Config)
	out := []testkit.Test{
		testkit.File{
			TestName: "locale:/etc/default/locale",
			Path:     "/etc/default/locale",
			Contains: "LANG=" + c.Default,
		},
	}
	for _, gen := range c.Generate {
		// `gen` is "de_DE.UTF-8 UTF-8". libc's locale -a normalises
		// the encoding so de_DE.UTF-8 appears as de_DE.utf8 and
		// "POSIX" lookups also vary. The robust assertion is: the
		// locale name (before the first dot) is present in the
		// output. The line `(?i)^<name>(\.|$)` matches both raw
		// names ("C") and encoded ones ("de_DE.utf8" / "de_DE.UTF-8")
		// without caring about the exact suffix.
		base := strings.SplitN(gen, " ", 2)[0]
		name := strings.SplitN(base, ".", 2)[0]
		out = append(out, testkit.Command{
			TestName:      "locale:locale-a/" + base,
			Argv:          []string{"locale", "-a"},
			StdoutMatches: `(?im)^` + name + `(\.|$)`,
		})
	}
	return out
}

func init() { modulekit.Register(Module{}) }
