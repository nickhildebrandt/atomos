package main

import (
	"fmt"
	"runtime"

	"github.com/spf13/cobra"
)

// newVersionCmd returns the `atomos version` subcommand. Its richer
// output (Go runtime + target platform) is what distinguishes it
// from `atomos --version`, which Cobra wires up automatically from
// the root command's Version field.
func newVersionCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "version",
		Short: "Print atomos version, Go runtime, and target platform",
		RunE: func(cmd *cobra.Command, _ []string) error {
			fmt.Fprintf(cmd.OutOrStdout(),
				"atomos %s · %s/%s · %s\n",
				version, runtime.GOOS, runtime.GOARCH, runtime.Version())
			return nil
		},
	}
}
