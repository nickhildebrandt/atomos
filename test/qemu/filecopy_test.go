//go:build qemu

package qemu

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

// TestFilecopyModule asserts the file-copy module places a host file at
// the requested rootfs path with the requested mode, and that the
// content survives both the build and the boot.
func TestFilecopyModule(t *testing.T) {
	const payload = "atomos-filecopy-marker:" +
		"thequickbrownfoxjumpsoverthelazydog\n"

	runModuleTest(t, moduleTest{
		Name: "file-copy",
		BuildSteps: func(t *testing.T, dir string) []moduleStep {
			src := filepath.Join(dir, "marker.txt")
			require.NoError(t, os.WriteFile(src, []byte(payload), 0o644))
			return []moduleStep{{
				ID:     "drop",
				Module: "file-copy",
				With: map[string]any{
					"entries": []map[string]any{{
						"src":  src,
						"dst":  "/etc/atomos-marker",
						"mode": 0o600,
					}},
				},
			}}
		},
		Verify: `
[ -f /etc/atomos-marker ] || fail "/etc/atomos-marker does not exist"

GOT=$(cat /etc/atomos-marker 2>/dev/null)
WANT='atomos-filecopy-marker:thequickbrownfoxjumpsoverthelazydog'
[ "$GOT" = "$WANT" ] || fail "/etc/atomos-marker content mismatch (got '$GOT')"

# Mode must be 0600 (owner-only read/write, since the YAML asked for it).
MODE=$(stat -c '%a' /etc/atomos-marker 2>/dev/null)
[ "$MODE" = "600" ] || fail "/etc/atomos-marker mode is '$MODE', expected 600"

pass
`,
	})
}
