package main

import (
	"github.com/spf13/cobra"
)

// version is the build identifier shown by `atomos --version` and
// `atomos version`. It is bumped manually with each release; the
// repo state is captured in git tags rather than baked into the
// binary so that `go install` users see the same string as Makefile
// builds.
const version = "0.0.1"

// Persistent flags on the root command. Subcommands read these
// directly rather than receiving them as parameters.
var (
	flagLogLevel string
	flagCacheDir string
	flagNoColor  bool
)

// NewRoot returns the top-level cobra command. Exported because
// tests construct it to assert the flag wiring; users only see it
// indirectly via the binary.
func NewRoot() *cobra.Command {
	root := &cobra.Command{
		Use:           "atomos",
		Short:         "Build embedded OS images from a YAML config",
		Version:       version,
		SilenceUsage:  true,
		SilenceErrors: true,
	}

	root.PersistentFlags().StringVar(&flagLogLevel, "log-level", "info",
		"log level: debug, info, warn, error")
	root.PersistentFlags().StringVar(&flagCacheDir, "cache-dir", "",
		"override cache directory (default ~/.cache/atomos)")
	root.PersistentFlags().BoolVar(&flagNoColor, "no-color", false,
		"disable ANSI colour escapes in output")

	root.AddCommand(newVersionCmd(), newBuildCmd(), newValidateCmd(), newCacheCmd())
	return root
}
