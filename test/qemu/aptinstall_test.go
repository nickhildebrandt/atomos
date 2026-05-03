//go:build qemu

package qemu

import "testing"

// TestAptInstallModule asserts the apt-install module installed the
// requested package list. We pick `jq` because it is small (~1 MB),
// has no recommends worth disabling, and brings a usable executable
// onto $PATH so we can also verify it runs.
func TestAptInstallModule(t *testing.T) {
	runModuleTest(t, moduleTest{
		Name: "apt-install",
		ExtraSteps: []moduleStep{{
			ID:     "extras",
			Module: "apt-install",
			With:   map[string]any{"packages": []string{"jq"}},
		}},
		Verify: `
dpkg -s jq >/dev/null 2>&1 || fail "package 'jq' is not installed"

# jq must run end-to-end: parsing a literal JSON value should print it back.
GOT=$(echo '{"k":"v"}' | jq -r .k 2>/dev/null)
[ "$GOT" = "v" ] || fail "jq did not run as expected (got '$GOT')"

pass
`,
	})
}
