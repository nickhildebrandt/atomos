//go:build qemu

package qemu

import "testing"

// TestTimezoneModule asserts the timezone module:
//
//  1. writes /etc/timezone with the requested zone,
//  2. links /etc/localtime to the matching zoneinfo file,
//  3. the live `date` command honours the zone (`%Z` returns CET/CEST,
//     not UTC).
//
// We deliberately do NOT use timedatectl: that needs DBus + the
// systemd-timedated service, neither of which is in the minimal harness
// image. Whether the live system "knows" the timezone is what `date`
// reports — anything that reads /etc/localtime via libc tzset() will
// agree with it.
func TestTimezoneModule(t *testing.T) {
	runModuleTest(t, moduleTest{
		Name: "timezone",
		ExtraSteps: []moduleStep{{
			ID:     "tz",
			Module: "timezone",
			With:   map[string]any{"timezone": "Europe/Berlin"},
		}},
		Verify: `
[ "$(cat /etc/timezone 2>/dev/null)" = "Europe/Berlin" ] || fail "/etc/timezone is not Europe/Berlin"

LINK=$(readlink /etc/localtime 2>/dev/null)
case "$LINK" in
    */zoneinfo/Europe/Berlin) : ;;
    *) fail "/etc/localtime not symlinked to zoneinfo/Europe/Berlin (got '$LINK')" ;;
esac

# date's tzset() honours /etc/localtime. Europe/Berlin yields CET (winter)
# or CEST (summer); UTC means the zone was not picked up.
TZNAME=$(date +%Z 2>/dev/null)
case "$TZNAME" in
    CET|CEST) : ;;
    *) fail "live timezone is '$TZNAME', expected CET or CEST" ;;
esac

pass
`,
	})
}
