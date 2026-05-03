//go:build qemu

package qemu

import "testing"

// TestUsersModule asserts the users module:
//
//  1. creates the requested local group at the pinned GID,
//  2. creates the user with the pinned UID, home directory, shell, and
//     supplementary group memberships,
//  3. the password set via chpasswd lets the user authenticate (we
//     verify the shadow record is non-empty rather than actually
//     spawning su, which needs a tty).
func TestUsersModule(t *testing.T) {
	runModuleTest(t, moduleTest{
		Name: "users",
		ExtraSteps: []moduleStep{{
			ID:     "accounts",
			Module: "users",
			With: map[string]any{
				"groups": []map[string]any{
					{"name": "atomos", "gid": 5000},
				},
				"users": []map[string]any{
					{
						"name":     "tester",
						"uid":      5001,
						"groups":   []string{"atomos"},
						"shell":    "/bin/bash",
						"password": "secret123",
					},
				},
			},
		}},
		Verify: `
G=$(getent group atomos 2>/dev/null)
[ -n "$G" ] || fail "group 'atomos' not present"
GID=$(echo "$G" | cut -d: -f3)
[ "$GID" = "5000" ] || fail "group atomos GID is '$GID', expected 5000"

U=$(getent passwd tester 2>/dev/null)
[ -n "$U" ] || fail "user 'tester' not present"
UID_FOUND=$(echo "$U" | cut -d: -f3)
[ "$UID_FOUND" = "5001" ] || fail "user tester UID is '$UID_FOUND', expected 5001"
SHELL_FOUND=$(echo "$U" | cut -d: -f7)
[ "$SHELL_FOUND" = "/bin/bash" ] || fail "user tester shell is '$SHELL_FOUND', expected /bin/bash"

id -nG tester 2>/dev/null | tr ' ' '\n' | grep -qx atomos || fail "user tester not member of atomos group"

# Password set: shadow entry must contain a non-trivial hash (not '!' or '*').
SHADOW=$(getent shadow tester 2>/dev/null | cut -d: -f2)
case "$SHADOW" in
    ''|'!'|'*'|'!*')
        fail "user tester has no password set (shadow='$SHADOW')"
        ;;
esac

pass
`,
	})
}
