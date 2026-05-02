package main

import (
	"context"
	"fmt"
	"log/slog"
	"os/signal"
	"syscall"
	"time"

	"atomos/internal/engine"
	"atomos/internal/logr"

	"github.com/spf13/cobra"
)

func newBuildCmd() *cobra.Command {
	var refresh bool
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

			ctx, cancel := signal.NotifyContext(context.Background(),
				syscall.SIGINT, syscall.SIGTERM)
			defer cancel()

			start := time.Now()
			mfst, counters, err := engine.BuildAll(ctx, engine.Opts{
				ConfigPath:    args[0],
				Refresh:       refresh,
				AtomosVersion: version,
				CacheDir:      flagCacheDir,
				Log:           log,
			})
			if err != nil {
				return err
			}
			fmt.Fprintf(cmd.OutOrStdout(),
				"\nBuilt %s in %s (%d cache hits, %d misses)\n",
				mfst.Outputs.UKI.Path, time.Since(start).Round(time.Millisecond),
				counters.Hits, counters.Misses)
			fmt.Fprintf(cmd.OutOrStdout(),
				"  digest: %s\n  manifest: build.manifest.json\n",
				mfst.Outputs.UKI.Digest)
			_ = slog.Default
			return nil
		},
	}
	cmd.Flags().BoolVar(&refresh, "refresh", false,
		"re-resolve bootstrap.image instead of consulting atomos.lock")
	return cmd
}
