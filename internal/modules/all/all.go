// Package all is imported for its side effects: each blank import below
// triggers the corresponding module package's init() which registers the
// module into the modulekit registry. cmd/atomos blank-imports this package
// so every built-in module is available without further wiring.
package all

import (
	_ "atomos/internal/modules/aptinstall"
	_ "atomos/internal/modules/btrfsmount"
	_ "atomos/internal/modules/filecopy"
	_ "atomos/internal/modules/hostname"
	_ "atomos/internal/modules/kernelinstall"
	_ "atomos/internal/modules/keyboard"
	_ "atomos/internal/modules/locale"
	_ "atomos/internal/modules/systemdservice"
	_ "atomos/internal/modules/systemdtimer"
	_ "atomos/internal/modules/systemdunits"
	_ "atomos/internal/modules/tests"
	_ "atomos/internal/modules/timezone"
	_ "atomos/internal/modules/users"
)
