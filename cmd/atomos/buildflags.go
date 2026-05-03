package main

import (
	"log/slog"
	"os"

	"atomos/internal/logr"
	"atomos/internal/progress"

	"github.com/spf13/cobra"
)

// buildFlags is the shared flag set for every subcommand that builds
// an image. `atomos build` and `atomos test` MUST expose identical
// flags so users do not have to learn two flag sets for what is
// fundamentally the same operation. Future build-related subcommands
// follow the same rule.
//
// The pattern is: subcommands declare a *buildFlags via newBuildFlags,
// register the flags on their cobra.Command via Bind, and consult
// the populated values during RunE. Resolve() returns a UI + logger
// pair matching the user's choices.
type buildFlags struct {
	Refresh bool
	NoCache bool
	Plain   bool
	Verbose bool
}

// newBuildFlags returns a fresh, zero-valued flag set.
func newBuildFlags() *buildFlags { return &buildFlags{} }

// Bind registers the build flags on cmd. Call once per subcommand.
func (f *buildFlags) Bind(cmd *cobra.Command) {
	cmd.Flags().BoolVar(&f.Refresh, "refresh", false,
		"re-resolve bootstrap.image instead of consulting atomos.lock")
	cmd.Flags().BoolVar(&f.NoCache, "no-cache", false,
		"ignore cached layers and re-execute every step (existing layers at the same key are replaced)")
	cmd.Flags().BoolVar(&f.Plain, "plain", false,
		"force plain log output instead of the spinner UI")
	cmd.Flags().BoolVarP(&f.Verbose, "verbose", "v", false,
		"stream every command's stdout/stderr verbatim to the console; implies --plain and --log-level=debug")
}

// Resolved bundles the runtime values derived from the flag set: the
// effective log level, a configured *slog.Logger, and the UI a
// subcommand should hand to engine.BuildAll. Both subcommands share
// the same UI-selection logic (Pretty when stdout is a TTY and the
// user has not asked for plain/verbose, otherwise Plain).
type Resolved struct {
	Level slog.Level
	Log   *slog.Logger
	UI    progress.UI
}

// Resolve translates the flag set into the concrete Logger / UI pair
// every build-related subcommand uses. The resolution rules are
// identical to what `atomos build` did before this helper existed —
// the helper exists so `atomos test` (and any future build-adjacent
// subcommand) inherits the same behaviour for free.
func (f *buildFlags) Resolve() (*Resolved, error) {
	levelString := flagLogLevel
	if f.Verbose {
		levelString = "debug"
	}
	level, err := logr.ParseLevel(levelString)
	if err != nil {
		return nil, err
	}

	usePlain := f.Plain || f.Verbose || levelString == "debug" || !progress.IsTerminal(os.Stdout)

	var (
		log *slog.Logger
		ui  progress.UI
	)
	if usePlain {
		log = logr.New(level)
		p := progress.NewPlain(log, os.Stderr)
		p.Verbose = f.Verbose
		ui = p
	} else {
		pretty := progress.NewPretty(os.Stdout)
		ui = pretty
		log = slog.New(progress.NewLogHandler(pretty, level))
	}
	return &Resolved{Level: level, Log: log, UI: ui}, nil
}
