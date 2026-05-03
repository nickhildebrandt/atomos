package main

import (
	"context"
	"log/slog"
	"os"
	"os/signal"
	"syscall"

	"atomos/internal/engine"
	"atomos/internal/logr"
	"atomos/internal/progress"

	"github.com/spf13/cobra"
)

func newBuildCmd() *cobra.Command {
	var refresh, plain, noCache, verbose bool
	cmd := &cobra.Command{
		Use:   "build <config.yaml>",
		Short: "Run the build pipeline and emit a UKI",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			// Verbose forces debug-level logging and raw command output;
			// it implies --plain because the spinner would clobber the
			// stream of apt/dpkg output that --verbose is meant to show.
			levelString := flagLogLevel
			if verbose {
				levelString = "debug"
			}
			level, err := logr.ParseLevel(levelString)
			if err != nil {
				return err
			}

			var ui progress.UI
			var log *slog.Logger
			usePlain := plain || verbose || levelString == "debug" || !progress.IsTerminal(os.Stdout)
			if usePlain {
				// Plain UI is itself a stderr renderer; the engine's logger
				// can share that text-handler destination without conflict.
				log = logr.New(level)
				p := progress.NewPlain(log, os.Stderr)
				p.Verbose = verbose
				ui = p
			} else {
				// Pretty UI owns the terminal. Route the engine's slog
				// records through the UI so they integrate with the
				// spinner instead of clobbering it from os.Stderr.
				pretty := progress.NewPretty(os.Stdout)
				ui = pretty
				log = slog.New(progress.NewLogHandler(pretty, level))
			}

			ctx, cancel := signal.NotifyContext(context.Background(),
				syscall.SIGINT, syscall.SIGTERM)
			defer cancel()

			_, _, err = engine.BuildAll(ctx, engine.Opts{
				ConfigPath:    args[0],
				Refresh:       refresh,
				NoCache:       noCache,
				AtomosVersion: version,
				CacheDir:      flagCacheDir,
				Log:           log,
				UI:            ui,
			})
			return err
		},
	}
	cmd.Flags().BoolVar(&refresh, "refresh", false,
		"re-resolve bootstrap.image instead of consulting atomos.lock")
	cmd.Flags().BoolVar(&plain, "plain", false,
		"force plain log output instead of the spinner UI")
	cmd.Flags().BoolVar(&noCache, "no-cache", false,
		"ignore cached layers and re-execute every step (existing layers at the same key are replaced)")
	cmd.Flags().BoolVarP(&verbose, "verbose", "v", false,
		"stream every command's stdout/stderr verbatim to the console; implies --plain and --log-level=debug")
	return cmd
}
