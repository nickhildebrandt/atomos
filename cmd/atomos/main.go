// Command atomos builds embedded operating system images from a YAML
// configuration. The binary's only entry point is in this file; subcommands
// are wired up through the cobra command tree rooted at NewRoot().
package main

import (
	"fmt"
	"os"
)

func main() {
	if err := NewRoot().Execute(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
