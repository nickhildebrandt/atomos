// Package tests is the escape-hatch module for assertions atomos
// cannot infer from a module's config.
//
// Auto-inference covers the overwhelming majority of useful checks:
// each module exposes Tests(cfg) and the runner asserts every
// state-bearing field of the user's YAML. The rare cases where the
// user wants to assert something atomos has no way to know about —
// "after boot, this HTTP endpoint must respond 200" — go in a
// `module: tests` step:
//
//	steps:
//	  - id: site
//	    module: tests
//	    with:
//	      checks:
//	        - name: nginx welcome page
//	          check: command
//	          argv: ["curl", "-fsS", "http://localhost/"]
//	          stdoutContains: "Welcome to nginx"
//
// Run is a no-op: this module makes no rootfs changes. Tests(cfg)
// translates each Check into a testkit primitive — File, Link, or
// Command — keyed on the `check:` discriminator.
package tests

import (
	"errors"
	"fmt"

	"atomos/internal/modulekit"
	"atomos/internal/testkit"
)

// ID is the registered module name.
const ID = "tests"

// Check is one entry in `with.checks[]`. The Kind field discriminates
// which testkit predicate is constructed; only the fields relevant to
// the chosen kind need to be set.
type Check struct {
	// Name is required. It becomes the test's stable id, prefixed
	// with "tests:" so --skip targets it precisely.
	Name string `json:"name"`

	// Kind is one of "file", "link", "command". Required.
	Kind string `json:"check"`

	// Path is the target of file / link checks.
	Path string `json:"path,omitempty"`

	// File-specific.
	Equals   string `json:"equals,omitempty"`
	Contains string `json:"contains,omitempty"`
	Matches  string `json:"matches,omitempty"`
	Mode     uint32 `json:"mode,omitempty"`
	Type     string `json:"type,omitempty"`

	// Link-specific.
	Target string `json:"target,omitempty"`

	// Command-specific.
	Argv           []string          `json:"argv,omitempty"`
	Stdin          string            `json:"stdin,omitempty"`
	Env            map[string]string `json:"env,omitempty"`
	Dir            string            `json:"dir,omitempty"`
	ExpectExit     int               `json:"expectExit,omitempty"`
	IgnoreExit     bool              `json:"ignoreExit,omitempty"`
	StdoutEquals   string            `json:"stdoutEquals,omitempty"`
	StdoutContains string            `json:"stdoutContains,omitempty"`
	StderrContains string            `json:"stderrContains,omitempty"`
	StdoutMatches  string            `json:"stdoutMatches,omitempty"`
}

// Config is the typed YAML "with:" block.
type Config struct {
	Checks []Check `json:"checks"`
}

// Validate implements modulekit.Config.
func (c *Config) Validate() error {
	if len(c.Checks) == 0 {
		return errors.New("tests: checks must be non-empty")
	}
	seen := map[string]bool{}
	for i, ch := range c.Checks {
		if ch.Name == "" {
			return fmt.Errorf("tests: checks[%d].name required", i)
		}
		if seen[ch.Name] {
			return fmt.Errorf("tests: duplicate check name %q", ch.Name)
		}
		seen[ch.Name] = true
		switch ch.Kind {
		case "":
			return fmt.Errorf("tests: checks[%d] (%q): check field required (one of file, link, command)", i, ch.Name)
		case "file":
			if ch.Path == "" {
				return fmt.Errorf("tests: checks[%d] (%q, file): path required", i, ch.Name)
			}
		case "link":
			if ch.Path == "" {
				return fmt.Errorf("tests: checks[%d] (%q, link): path required", i, ch.Name)
			}
			if ch.Target == "" {
				return fmt.Errorf("tests: checks[%d] (%q, link): target required", i, ch.Name)
			}
		case "command":
			if len(ch.Argv) == 0 {
				return fmt.Errorf("tests: checks[%d] (%q, command): argv required", i, ch.Name)
			}
		default:
			return fmt.Errorf("tests: checks[%d] (%q): unknown check %q (one of file, link, command)", i, ch.Name, ch.Kind)
		}
	}
	return nil
}

// Module implements modulekit.Module.
type Module struct{}

// ID returns the module id.
func (Module) ID() string { return ID }

// NewConfig returns a fresh typed config.
func (Module) NewConfig() modulekit.Config { return &Config{} }

// Run is a no-op. The tests module does not touch the rootfs; its
// only job is to emit assertions through Tests().
func (Module) Run(modulekit.Context, modulekit.Config) error { return nil }

// Tests translates each user-authored Check into the matching testkit
// primitive. Names are prefixed with "tests:" so the runner can
// distinguish user assertions from module-derived ones in the result
// listing and in --skip targeting.
func (Module) Tests(cfg modulekit.Config) []testkit.Test {
	c := cfg.(*Config)
	out := make([]testkit.Test, 0, len(c.Checks))
	for _, ch := range c.Checks {
		out = append(out, toTest(ch))
	}
	return out
}

func toTest(ch Check) testkit.Test {
	name := "tests:" + ch.Name
	switch ch.Kind {
	case "file":
		f := testkit.File{
			TestName: name,
			Path:     ch.Path,
			Contains: ch.Contains,
			Matches:  ch.Matches,
			Mode:     ch.Mode,
			Type:     ch.Type,
		}
		if ch.Equals != "" {
			f.Equals = []byte(ch.Equals)
		}
		return f
	case "link":
		return testkit.Link{
			TestName: name,
			Path:     ch.Path,
			Target:   ch.Target,
		}
	case "command":
		cm := testkit.Command{
			TestName:       name,
			Argv:           ch.Argv,
			Env:            ch.Env,
			Dir:            ch.Dir,
			ExpectExit:     ch.ExpectExit,
			IgnoreExit:     ch.IgnoreExit,
			StdoutEquals:   ch.StdoutEquals,
			StdoutContains: ch.StdoutContains,
			StderrContains: ch.StderrContains,
			StdoutMatches:  ch.StdoutMatches,
		}
		if ch.Stdin != "" {
			cm.Stdin = []byte(ch.Stdin)
		}
		return cm
	}
	// Validate guards against unknown kinds; reaching this branch is
	// a bug in the caller's flow rather than a YAML problem.
	panic(fmt.Sprintf("tests: unreachable: kind %q for check %q", ch.Kind, ch.Name))
}

func init() { modulekit.Register(Module{}) }
