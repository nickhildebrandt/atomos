package main

import (
	"github.com/spf13/cobra"
)

// Build-time variables, populated via -ldflags '-X main.version=...'.
var (
	version    = "0.1.0-dev"
	commitHash = "unknown"
)

// Global flags accessible to every subcommand.
var (
	flagLogLevel string
	flagCacheDir string
	flagNoColor  bool
)

// NewRoot returns the top-level cobra command. It is exported via package
// scope only because tests construct it to assert flag wiring; users of the
// binary never see it.
func NewRoot() *cobra.Command {
	root := &cobra.Command{
		Use:           "atomos",
		Short:         "Build embedded OS images from a YAML config",
		SilenceUsage:  true,
		SilenceErrors: true,
	}

	root.PersistentFlags().StringVar(&flagLogLevel, "log-level", "info",
		"log level: debug, info, warn, error")
	root.PersistentFlags().StringVar(&flagCacheDir, "cache-dir", "",
		"override cache directory (default ~/.cache/atomos)")
	root.PersistentFlags().BoolVar(&flagNoColor, "no-color", false,
		"disable ANSI colour escapes in output")

	root.AddCommand(newVersionCmd(), newBuildCmd(), newValidateCmd(), newCacheCmd(), newTestCmd())
	return root
}
