package main

import (
	"context"
	"os"
	"os/signal"
	"syscall"

	"atomos/internal/engine"
	"atomos/internal/logr"
	"atomos/internal/progress"

	"github.com/spf13/cobra"
)

func newBuildCmd() *cobra.Command {
	var refresh, plain, noCache bool
	cmd := &cobra.Command{
		Use:   "build <config.yaml>",
		Short: "Run the build pipeline and emit a UKI",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			level, err := logr.ParseLevel(flagLogLevel)
			if err != nil {
				return err
			}
			log := logr.New(level)

			// UI selection: pretty when stdout is a TTY and the user did
			// not opt into plain logging or a non-info log level.
			var ui progress.UI
			usePlain := plain || flagLogLevel == "debug" || !progress.IsTerminal(os.Stdout)
			if usePlain {
				ui = progress.NewPlain(log, os.Stderr)
			} else {
				ui = progress.NewPretty(os.Stdout)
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
	return cmd
}
