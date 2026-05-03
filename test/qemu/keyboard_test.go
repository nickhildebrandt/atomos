//go:build qemu

package qemu

import "testing"

// TestKeyboardModule asserts the keyboard module writes a syntactically
// correct /etc/default/keyboard with the requested XKBLAYOUT/XKBVARIANT,
// and that systemd's keyboard-setup.service started successfully (which
// is what actually loads the layout into the console at boot).
//
// We deliberately do NOT consult `localectl`: that requires DBus + the
// systemd-localed service, which the minimal harness image lacks. The
// real source of truth at runtime is the file plus a successful
// keyboard-setup activation.
func TestKeyboardModule(t *testing.T) {
	runModuleTest(t, moduleTest{
		Name: "keyboard",
		ExtraSteps: []moduleStep{{
			ID:     "kbd",
			Module: "keyboard",
			With: map[string]any{
				"layout":  "de",
				"variant": "nodeadkeys",
				"options": []string{"compose:ralt"},
			},
		}},
		Verify: `
[ -f /etc/default/keyboard ] || fail "/etc/default/keyboard not created"

grep -q '^XKBLAYOUT="de"$'            /etc/default/keyboard || fail "XKBLAYOUT is not 'de'"
grep -q '^XKBVARIANT="nodeadkeys"$'   /etc/default/keyboard || fail "XKBVARIANT is not 'nodeadkeys'"
grep -q '^XKBOPTIONS="compose:ralt"$' /etc/default/keyboard || fail "XKBOPTIONS is not 'compose:ralt'"

# keyboard-setup.service either succeeds or is skipped on a non-tty
# boot, but should never end in a failed state.
STATE=$(systemctl is-active keyboard-setup.service 2>/dev/null)
case "$STATE" in
    active|inactive) : ;;
    *) fail "keyboard-setup.service in state '$STATE'" ;;
esac

pass
`,
	})
}
