//go:build qemu

package qemu

import "testing"

// TestLocaleModule asserts the locale module:
//
//  1. generates the requested UTF-8 locale,
//  2. configures it as the system default so a fresh login shell sees
//     LANG / LC_* set to it.
//
// We deliberately do not log into a getty for the language check —
// instead we run `bash -lc 'locale'` from the verifier, which sources
// /etc/profile (and therefore /etc/default/locale on Debian) the same
// way an interactive login would.
func TestLocaleModule(t *testing.T) {
	runModuleTest(t, moduleTest{
		Name: "locale",
		ExtraSteps: []moduleStep{{
			ID:     "lang",
			Module: "locale",
			With: map[string]any{
				"generate": []string{"de_DE.UTF-8 UTF-8"},
				"default":  "de_DE.UTF-8",
			},
		}},
		Verify: `
# 1. The locale must be present in 'locale -a'.
locale -a 2>/dev/null | grep -qi '^de_DE\.utf-\?8$' || fail "de_DE.UTF-8 not in 'locale -a'"

# 2. /etc/default/locale must declare LANG=de_DE.UTF-8.
grep -q '^LANG=de_DE\.UTF-8$' /etc/default/locale 2>/dev/null || fail "/etc/default/locale missing LANG=de_DE.UTF-8"

# 3. A fresh login shell must inherit LANG=de_DE.UTF-8. Debian's
#    /etc/profile.d/locale.sh sources /etc/default/locale; that is the
#    invariant we are checking.
GOT_LANG=$(bash -lc 'echo "$LANG"' 2>/dev/null)
[ "$GOT_LANG" = "de_DE.UTF-8" ] || fail "login shell LANG is \"$GOT_LANG\", expected de_DE.UTF-8"

pass
`,
	})
}
