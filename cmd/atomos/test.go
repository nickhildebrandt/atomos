package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/signal"
	"syscall"

	"atomos/internal/testharness"
	"atomos/internal/testrunner"

	"github.com/spf13/cobra"
)

func newTestCmd() *cobra.Command {
	var skip []string
	var keepArtifacts bool
	cmd := &cobra.Command{
		Use:   "test <config.yaml>",
		Short: "Build a test variant of the image and verify auto-derived assertions",
		Long: `test builds the user's image with the in-VM atomos-testd daemon
injected, boots it under QEMU with a virtio-serial channel wired to the
daemon, and asserts every module's auto-derived test against the live
system.

Each module that has runtime-observable behaviour exposes its own
assertions (timezone files match, packages installed, services enabled,
…); test runs them all. The exit code is non-zero when any test fails,
making `+"`atomos test`"+` suitable as a CI gate before `+"`atomos build`"+`.`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx, cancel := signal.NotifyContext(context.Background(),
				syscall.SIGINT, syscall.SIGTERM)
			defer cancel()

			summary, err := testharness.Run(ctx, testharness.Opts{
				ConfigPath:    args[0],
				AtomosVersion: version,
				Skip:          skip,
				CacheDir:      flagCacheDir,
				KeepArtifacts: keepArtifacts,
				Stdout:        cmd.OutOrStderr(),
			})

			// Print the per-test result table whether or not we passed.
			fmt.Fprintln(cmd.OutOrStdout())
			fmt.Fprint(cmd.OutOrStdout(), testrunner.FormatSummary(summary))

			if err != nil {
				if errors.Is(err, testrunner.ErrTestsFailed) {
					// Tests ran but some failed: exit 1 silently
					// (the table above carries the detail).
					os.Exit(1)
				}
				return err
			}
			return nil
		},
	}
	cmd.Flags().StringSliceVar(&skip, "skip", nil,
		"test name to skip (repeatable). Names look like '<module>:<facet>'; --skip on an unknown name is an error.")
	cmd.Flags().BoolVar(&keepArtifacts, "keep-artifacts", false,
		"do not delete the augmented YAML and built UKI; useful for debugging a failing test image.")
	return cmd
}
