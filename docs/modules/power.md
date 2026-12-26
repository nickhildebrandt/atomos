# power

## Summary

The power service, on every machine whatever its image
([decision 0202](../decisions/0202-atomos-s-own-power-service.md), roadmap
M12.104). Power is managed by what the hardware has, never by a machine's
role ([Q-631](../QUESTIONS.md#settled)): whether a machine is a server, a
desktop or a kiosk cannot be known (D-20261223-0828), and a laptop runs
whatever image its owner chose. So `atomos-power` runs on a kiosk, a router,
a server and a desktop session's machine alike, laid by this module and by
no other:

- **the power profiles** -- power-saver, balanced and performance --
  written to the processors' and the firmware's settings, each a profile
  the hardware offers;
- **the low battery's hold** of power-saver at 20 % or less, undone on
  mains;
- **the empty battery's power-off** at 2 % on battery (roadmap M22.73), the
  one guard a machine on battery has, whether anyone is logged in or not.

**The hardware decides what it does**, not the image: the program is the
same on every image and its units are the same bytes. A machine without a
battery on which nobody chose or holds a profile -- a server, a virtual
machine, a desktop never switched -- writes nothing, and its state says
`defaults`; a machine without a setting to write offers no profile at all.

It answers `de.ts13.atomos.Power` over Varlink on a socket systemd holds for
it. A desktop session's Settings and settings daemon ask it -- they name it
among their needs in the table of programs, which takes it from the base of
every image, never a second time with the desktop -- and anybody may read it.

## Parameters

None, and there will not be one
([§11b](../../CONTRIBUTING.md#11b-the-surface-is-curated-not-configurable)):
a machine whose battery empties with nothing to power it off loses what it
was doing, and what the service writes is the hardware's to decide.

| Target | What it writes |
| --- | --- |
| any | `/etc/systemd/system/atomos-power.socket`, enabled for `sockets.target`; `/etc/systemd/system/atomos-power.service`, enabled for `multi-user.target`; the program, `/usr/lib/atomos/atomos-power`, laid beside the system as every program of atomos's a module runs |

## Prerequisites

[`systemd-unit`](systemd-unit.md) writes both units, under the baseline
every unit of atomos's carries, and the links that enable them.

## Declared ports

None. Its socket is a Unix stream socket,
`/run/atomos-power/de.ts13.atomos.Power`, and no network reaches it.

## Hardening

Both units are the unit module's own types (`power::power`, `Root::Power`):

- **In the agent's layer** (`Slice=base-agent.slice`, [decision
  0152](../decisions/0152-layer-isolation.md)): the empty battery's guard
  looks after the machine, as the health watchers do, so it stands under the
  base's floor of memory and ahead of a busy workload -- never in the
  workload a kiosk's browser or k3s fills, which is throttled and reclaimed
  first.

- **Its socket is systemd's.** `atomos-power.socket` listens at
  `/run/atomos-power/de.ts13.atomos.Power` (`SOCK_STREAM`, Varlink's, mode
  0666) from `sockets.target` on, and hands it to the service as its
  standard input; a connection made while the service is not running waits
  in the socket's queue and starts it, so that no caller waits and asks
  again (the owner, D-20261223-0720-2: no makeshift). The service judges
  each caller by the user the kernel names: anybody reads, root and the user
  in front of the first seat change the profile.
- **Its unit**, `atomos-power.service`, starts at boot all the same -- the
  row of the boot is written before it says it is ready, and the empty
  battery's guard runs whether anyone asks or not --, `Type=notify`,
  watched (`WatchdogSec=120s`, killed at once when hung) and started again
  on a failure within systemd's start limit, past which the socket fails
  and its callers say the service is not there.
- **As root, without a capability**: the knobs are root's files under
  `/sys`, and systemd's manager takes a power-off from root alone. In a PID
  namespace of its own -- `SIGTERM`, read from a descriptor of its own,
  ends it with status 0 --, local sockets and netlink alone (the kernel's
  announcements of a power supply), no device, and of `/sys` the
  processors' directory and the platform profile alone writable
  (`crates/atomos-power/data/writable`, the program's own list).
- **Its kept profile** under `/var/lib/atomos-power` (`StateDirectory=`),
  a gap of the state model, lost at a start until a place on a pool keeps
  it: the machine is then balanced on battery, and as it found itself on
  mains.

`systemd-analyze security` scores the unit 1.0, held under 1.3 on every
running machine (`hardening:confined/atomos-power.service`).

## Tests

| Claim | Level | What is asked | What it proves |
| --- | --- | --- | --- |
| `power:answers` | L3 | `varlinkctl call /run/atomos-power/de.ts13.atomos.Power de.ts13.atomos.Power.GetState {}` says the state's `profile` | The power service answers on the socket systemd holds for it from `sockets.target` on, on every machine: a caller's first call is answered whenever it comes, and nobody asks again. The breaker stops the socket and the service, and the call is refused |
| `hardening:confined/atomos-power.service` | L3 | `systemd-analyze security --threshold=13 atomos-power.service` | The unit is held under its ceiling on every image. The breaker lays a drop-in that lifts its confinement |
| `hardening:running/atomos-power.service` | L3 | `systemctl` says the unit active | The service runs from boot on, whether anyone asks or not. The breaker stops it, and the mend starts it again |

All three are made about every image, from no field: `power:answers` "from
power (default)", the two others from the hardening's list of the daemons
every image runs.

**Mechanism (L1).** `tests/power.rs`: the two units read directive by
directive from a machine of no declaration; the same bytes on the kiosk
example, the office's gateway and a desktop session's machine, written by
this module alone, with the program among what each carries; a desktop's
session ordered after the service; and the programs every image carries
held to what the modules run on a machine of no declaration. The golden
cases `tests/golden/power/every-image.txt`, `office-gateway.txt` and
`cluster-member.txt` hold every file and link it writes.

**Oracle.** `systemd_verifies_the_power_service_s_units` (systemd's own
verifier of both units) and
`systemd_analyze_scores_the_power_service_s_unit_under_its_ceiling`.

**Scenario (L4).** On a kiosk,
`a_kiosk_s_power_service_answers_on_systemd_s_socket_and_says_the_machine_s_defaults`
(`crates/atomos-cli/tests/qemu/power.rs`): the claim held at boot, the
service running since boot as the first of its own PID namespace, `nobody`
answered on the socket; a stop ends it at once with status 0, said, the
socket keeps listening, and the next call starts it again; the virtual
machine, with no battery and nobody's choice, says `defaults`, held by
nobody, no low battery and no power-off under way. On a desktop session's
machine,
`a_desktop_session_s_power_service_answers_on_systemd_s_socket_and_is_started_by_it`
asks the same, with the session's person as the caller.

**Faults.** The stop above, and the breaking run of
`the_flagship_bound_by_atomos_test_holds_every_claim`, which stops the
socket and the service and asks the claim back.

## Pitfalls

**There is no block to turn it off**, and writing one is an unknown field:

```yaml refused syntax
# gw01.atomos.yaml
power: false
```

**A server's processor is left as it is** until somebody chooses or holds a
profile on it: no power caps, no BMC setpoints and no budgets (Q-631). The
service is there all the same, and its state says `defaults`.

**The profile a person chose is lost at a start** until the state model
keeps it on a pool (a gap of decision 0094): the machine starts balanced on
battery, and as it found itself on mains.

## Example

Every image, including the smallest:

```yaml
# gw01.atomos.yaml
```

## See also

- [desktop](desktop.md) -- the Settings and the settings daemon, which ask
  it; the session, which starts after it
- [sleep](sleep.md) -- whether the machine may sleep at all
- [health](health.md) -- the machine watching its own hardware
- [what every image has](../build/what-every-image-has.md)
