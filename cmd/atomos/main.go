// Command atomos builds embedded operating system images from a YAML
// configuration. The binary's only entry point is in this file; subcommands
// are wired up through the cobra command tree rooted at NewRoot().
//
// Before any cobra wiring, main inspects argv for the executor's namespace
// helper sentinel and, if present, hands control to RunNamespaceHelper. This
// keeps the helper free of cobra and any other userspace state that has not
// finished initialising yet.
package main

import (
	"fmt"
	"os"

	_ "atomos/internal/modules/all" // register all built-in modules

	"atomos/internal/executor"
)

func main() {
	if len(os.Args) >= 2 && os.Args[1] == executor.HelperSentinel {
		executor.RunNamespaceHelper(os.Args[2:])
		return
	}
	if err := NewRoot().Execute(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
