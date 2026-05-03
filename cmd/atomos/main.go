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
	"strconv"

	_ "atomos/internal/modules/all" // register all built-in modules

	"atomos/internal/executor"
	"atomos/internal/initramfs"
)

func main() {
	if len(os.Args) >= 2 {
		switch os.Args[1] {
		case executor.HelperSentinel:
			executor.RunNamespaceHelper(os.Args[2:])
			return
		case executor.PackInitramfsSentinel:
			runPackInitramfs(os.Args[2:])
			return
		}
	}
	if err := NewRoot().Execute(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

// runPackInitramfs is dispatched inside a user namespace by the engine's
// output stage so it can read every file in the rootfs regardless of
// sub-uid ownership. Args: <rootfs> <dst> <level>.
func runPackInitramfs(args []string) {
	if len(args) != 3 {
		fmt.Fprintf(os.Stderr, "atomos pack-initramfs: usage: <rootfs> <dst> <level>\n")
		os.Exit(2)
	}
	level, err := strconv.Atoi(args[2])
	if err != nil {
		fmt.Fprintf(os.Stderr, "atomos pack-initramfs: bad level %q: %v\n", args[2], err)
		os.Exit(2)
	}
	if err := initramfs.Build(args[0], args[1], level); err != nil {
		fmt.Fprintln(os.Stderr, "atomos pack-initramfs:", err)
		os.Exit(1)
	}
}
