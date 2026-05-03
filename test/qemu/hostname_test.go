//go:build qemu

package qemu

import "testing"

// TestHostnameModule asserts the hostname module writes /etc/hostname
// and the corresponding /etc/hosts entries, and that systemd actually
// adopts the hostname at boot.
func TestHostnameModule(t *testing.T) {
	runModuleTest(t, moduleTest{
		Name: "hostname",
		ExtraSteps: []moduleStep{{
			ID:     "host",
			Module: "hostname",
			With:   map[string]any{"hostname": "atomostest"},
		}},
		Verify: `
[ "$(cat /etc/hostname 2>/dev/null)" = "atomostest" ] || fail "/etc/hostname not 'atomostest'"

CUR=$(hostname 2>/dev/null)
[ "$CUR" = "atomostest" ] || fail "running hostname is '$CUR', expected 'atomostest'"

grep -q '^127\.0\.0\.1[[:space:]]\+localhost' /etc/hosts || fail "/etc/hosts missing localhost entry"
grep -q '^127\.0\.1\.1[[:space:]]\+atomostest$' /etc/hosts || fail "/etc/hosts missing 127.0.1.1 atomostest entry"

pass
`,
	})
}
