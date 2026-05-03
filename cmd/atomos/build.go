package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/signal"
	"syscall"

	"atomos/internal/engine"
	"atomos/internal/testharness"
	"atomos/internal/testrunner"

	"github.com/spf13/cobra"
)

func newBuildCmd() *cobra.Command {
	flags := newBuildFlags()
	var (
		runTests      bool
		skipTests     []string
		keepArtifacts bool
	)
	cmd := &cobra.Command{
		Use:   "build <config.yaml>",
		Short: "Build the image; with --test, also boot it and run every module's auto-derived tests",
		Long: `build runs the atomos pipeline and writes the resulting UKI to
output.dir. With --test, it instead builds a test variant of the image
(with the in-VM atomos-testd daemon injected), boots it under QEMU
with a virtio-serial channel wired to the daemon, and asserts every
module's auto-derived test against the live system.

All build flags work identically with or without --test: the test
variant goes through exactly the same pipeline as a production build,
so --refresh, --no-cache, --plain, and --verbose behave the same way.
Use --test as a CI gate before shipping a production image.`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			r, err := flags.Resolve()
			if err != nil {
				return err
			}
			ctx, cancel := signal.NotifyContext(context.Background(),
				syscall.SIGINT, syscall.SIGTERM)
			defer cancel()

			if runTests {
				return runWithTests(ctx, args[0], r, flags, skipTests, keepArtifacts, cmd)
			}
			// Non-test path: plain build.
			if len(skipTests) > 0 {
				return errors.New("--skip is only valid with --test")
			}
			if keepArtifacts {
				return errors.New("--keep-artifacts is only valid with --test")
			}
			_, _, err = engine.BuildAll(ctx, engine.Opts{
				ConfigPath:    args[0],
				Refresh:       flags.Refresh,
				NoCache:       flags.NoCache,
				AtomosVersion: version,
				CacheDir:      flagCacheDir,
				Log:           r.Log,
				UI:            r.UI,
			})
			return err
		},
	}
	flags.Bind(cmd)
	cmd.Flags().BoolVar(&runTests, "test", false,
		"after building, boot the image under QEMU and run every module's auto-derived assertions; non-zero exit on any failure")
	cmd.Flags().StringSliceVar(&skipTests, "skip", nil,
		"test name to skip (repeatable). Only valid with --test. Names look like '<module>:<facet>'; --skip on an unknown name is an error.")
	cmd.Flags().BoolVar(&keepArtifacts, "keep-artifacts", false,
		"do not delete the augmented YAML and built UKI; useful for debugging a failing test image. Only valid with --test.")
	return cmd
}

// runWithTests is the --test branch: build via testharness, run the
// auto-inferred runner, print the summary, exit 1 on any failure.
func runWithTests(ctx context.Context, cfgPath string, r *Resolved, flags *buildFlags, skip []string, keepArtifacts bool, cmd *cobra.Command) error {
	summary, err := testharness.Run(ctx, testharness.Opts{
		ConfigPath:    cfgPath,
		AtomosVersion: version,
		Skip:          skip,
		Refresh:       flags.Refresh,
		NoCache:       flags.NoCache,
		CacheDir:      flagCacheDir,
		Log:           r.Log,
		UI:            r.UI,
		KeepArtifacts: keepArtifacts,
		Stdout:        cmd.OutOrStderr(),
	})

	fmt.Fprintln(cmd.OutOrStdout())
	fmt.Fprint(cmd.OutOrStdout(), testrunner.FormatSummary(summary))

	if err != nil {
		if errors.Is(err, testrunner.ErrTestsFailed) {
			os.Exit(1)
		}
		return err
	}
	return nil
}
