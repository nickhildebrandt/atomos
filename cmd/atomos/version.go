package main

import (
	"fmt"
	"runtime"

	"github.com/spf13/cobra"
)

func newVersionCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "version",
		Short: "Print atomos version, commit, and Go runtime",
		RunE: func(cmd *cobra.Command, args []string) error {
			fmt.Fprintf(cmd.OutOrStdout(),
				"atomos %s (commit %s) %s/%s %s\n",
				version, commitHash,
				runtime.GOOS, runtime.GOARCH, runtime.Version())
			return nil
		},
	}
}
