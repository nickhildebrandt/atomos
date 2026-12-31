# sleep

## Summary

How a machine's power is managed: the power service on every machine, and
whether the machine may sleep.

### The power service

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

### Whether the machine may sleep

A machine that must keep working while nobody
uses it -- one that runs a network, one running tests with its lid shut, a
kiosk nobody touches -- must not suspend because its lid closed, a key was
pressed or nothing happened for a while. With `sleep: never` the build tells
the two programs that decide it, and so it does on a machine that provides
anything, whose `sleep` is refused written and which never sleeps: only
`sleep: allowed` lets a machine sleep. Each program is told in its own
drop-in: logind ignores the lid, the sleep keys and idling, and
systemd's sleep configuration allows no kind of sleep, so whatever asks anyway
is told it is not available.

## Parameters

| Field | Type | Default | Required | Meaning |
| --- | --- | --- | --- | --- |
| `sleep` | `allowed` \| `never` | none: a choice | on a machine that provides nothing; refused on one that provides something -- a network, a service of its own, a link's end, its site's backups, SSH it serves to a person it holds no desktop session for (root's and its own desktop session's person's SSH serve nobody else) -- which never sleeps | `never`: the lid, the sleep keys and idling are ignored, and the machine refuses every kind of sleep. `allowed`: as the system it is built from does. `allowed` is recommended ([decision 0100](../decisions/0100-no-implicit-choices.md)). |

What `never` writes, below the header every system file carries --
`/etc/systemd/logind.conf.d/atomos.conf`:

```
[Login]
HandleLidSwitch=ignore
HandleLidSwitchExternalPower=ignore
HandleLidSwitchDocked=ignore
HandleSuspendKey=ignore
HandleSuspendKeyLongPress=ignore
HandleHibernateKey=ignore
HandleHibernateKeyLongPress=ignore
IdleAction=ignore
```

and `/etc/systemd/sleep.conf.d/atomos.conf`:

```
[Sleep]
AllowSuspend=no
AllowHibernation=no
AllowSuspendThenHibernate=no
AllowHybridSleep=no
```

The refusal is systemd's own sleep configuration, not masked sleep targets.
`AllowSuspend=` and its kin are the setting systemd documents for a machine
that must not sleep. logind reads them before it answers anyone, and
`systemd-sleep` reads them before it acts, so one file covers every way in.
They are also a file the build writes and a claim can read back, beside the
live question `system:sleep/refused` asks. Masking the sleep targets would
refuse too, but as a unit that cannot be started rather than as the
machine's stated policy.

The power key is left as it is: a person pressing it wants the machine off,
which is not sleeping. `allowed` writes nothing: there is nothing of atomos's
to say about the system's own behaviour, and whether a machine can sleep at
all is its hardware's.

### The power service

No field, and there will not be one
([§11b](../../CONTRIBUTING.md#11b-the-surface-is-curated-not-configurable)):
a machine whose battery empties with nothing to power it off loses what it
was doing, and what the service writes is the hardware's to decide.

| Target | What it writes |
| --- | --- |
| any | `/etc/systemd/system/atomos-power.socket`, enabled for `sockets.target`; `/etc/systemd/system/atomos-power.service`, enabled for `multi-user.target`; the program, `/usr/lib/atomos/atomos-power`, laid beside the system as every program of atomos's a module runs |

## Prerequisites

None of its own: logind and the sleep configuration are systemd's, in every
image. It writes through [system-file](system-file.md).

For the power service, [`systemd-unit`](systemd-unit.md) writes both units,
under the baseline every unit of atomos's carries, and the links that enable
them.

## Declared ports

None. The power service's socket is a Unix stream socket,
`/run/atomos-power/de.ts13.atomos.Power`, and no network reaches it.

## Hardening

**What each of its programs may do** is written from the program's
manifest, as its unit is, and laid beside the unit at
`/usr/share/doc/atomos/rights/<program>.md` ([decision
0411](../decisions/0411-rights-and-separation-of-every-program-as-one.md)):
[`atomos-power`](../rights/atomos-power.md).

No directive of its own. Both files are drop-ins, read after systemd's own
defaults, in the directories atomos writes and a `files:` copy may not
([what a copy may not replace](files.md#pitfalls)).

### The power service

Both units are the unit module's own types (`sleep::power::power`,
`Root::Power`):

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
  again (the owner, D-20261223-0720-2: no makeshift). Anybody reads; root
  and the person in front of a seat, any seat -- a process of theirs whose
  session is in the foreground of a seat and opened at the machine
  (decision 0202 as amended 2026-12-23) -- change the profile.
- **Its unit**, `atomos-power.service`, starts at boot all the same -- the
  row of the boot is written before it says it is ready, and the empty
  battery's guard runs whether anyone asks or not --, `Type=notify`,
  watched (`WatchdogSec=120s`, killed at once when hung) and started again
  on a failure within systemd's start limit, past which the socket fails
  and its callers say the service is not there.
- **As root, without a capability**: the knobs are root's files under
  `/sys`, and systemd's manager takes a power-off from root over the system
  bus without asking polkit, the unit saying why (`X-AtomosManagerByBus=`).
  In a user and a PID namespace of its own -- `SIGTERM`, read from a
  descriptor of its own, ends it with status 0 --, of `/run` one of its own
  -- the notify socket, the bus's directory and logind's records,
  read-only (decision 0327) --, local sockets and netlink alone (the kernel's
  announcements of a power supply), no device, and of `/sys` the
  processors' directory and the platform profile alone writable
  (`crates/atomos-power/data/writable`, the program's own list).
- **Its kept profile** under `/var/lib/atomos-power` (`StateDirectory=`),
  a gap of the state model, lost at a start until a place on a pool keeps
  it: the machine is then balanced on battery, and as it found itself on
  mains.

`systemd-analyze security` scores the unit 1.0, held under the ceiling its
unit says on every running machine (`X-AtomosExposure=`,
`hardening:confined/atomos-power.service`).

## Tests

| Claim | Level | What is asked | What it proves |
| --- | --- | --- | --- |
| `system:sleep/lid-file` | L1 | `/etc/systemd/logind.conf.d/atomos.conf` contains `HandleLidSwitch=ignore` | That logind's drop-in says it |
| `system:sleep/never-file` | L1 | `/etc/systemd/sleep.conf.d/atomos.conf` contains `AllowSuspend=no` | That the sleep configuration says it |
| `system:sleep/lid` | L3 | logind's `HandleLidSwitch` property, asked over D-Bus (`busctl get-property`) | logind holds it: closing the lid does nothing. Broken by moving the drop-in aside and reloading logind |
| `system:sleep/refused` | L3 | logind's `CanSuspend`, called over D-Bus | Asked by root whether it can suspend, the machine answers `no`: forbidden by the configuration, to a caller that may otherwise (`na` would be hardware that cannot). The same question decides for a key, a desktop and `systemctl suspend`. Broken by moving the sleep drop-in aside, which logind reads at every question |

Nothing is claimed of `allowed`. The golden case `sleep/never` holds both
files beside the power service's units; `allowed` writes neither file, and an
unwritten `sleep`, which only a machine that provides something builds with,
writes both, as `never` does. The office gateway, which a router is, never
sleeps, so the boot test of the flagship asks both live claims.

There is no oracle beside the claims: logind and systemd read these files only
when they run, and the two live claims ask them on the running machine.

### The power service

| Claim | Level | What is asked | What it proves |
| --- | --- | --- | --- |
| `power:answers` | L3 | `varlinkctl call /run/atomos-power/de.ts13.atomos.Power de.ts13.atomos.Power.GetState {}` says the state's `profile` | The power service answers on the socket systemd holds for it from `sockets.target` on, on every machine: a caller's first call is answered whenever it comes, and nobody asks again. The breaker stops the socket and the service, and the call is refused |
| `hardening:confined/atomos-power.service` | L3 | `systemd-analyze security --threshold=` the ceiling the unit says -- the last `X-AtomosExposure=` `systemctl cat atomos-power.service` shows, which the unit builder derives from its walls -- for `atomos-power.service` | The unit is held under its ceiling on every image. The breaker lays a drop-in that lifts its confinement |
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
cases `tests/golden/sleep/every-image.txt`, `office-gateway.txt` and
`cluster-member.txt` hold every file and link the module writes.

**Oracle.** `systemd_verifies_the_power_service_s_units` (systemd's own
verifier of both units); its exposure is the ceiling its unit says, held to
`systemd-analyze security` by the [unit
module](systemd-unit.md#the-exposure-each-unit-says)'s oracle.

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

## Example

A machine with a lid that runs through the night with it shut:

```yaml
# runner.atomos.yaml
sleep: never
```

## Pitfalls

**The power key still turns the machine off**: `never` is about sleep. A
power key pressed by accident ends a night's run as before; a machine whose
key must do nothing says so in a logind drop-in of its own.

**`never` is not a guarantee against the firmware**: a battery that runs
flat, or firmware that suspends on its own lid sensor, is outside what logind
decides. The claims say what systemd will do, not what the hardware does.

**Taking it out does not ask for sleep**: going back to `allowed` removes the
two drop-ins with the next image, and the system's own behaviour returns --
on a machine with a lid, a shut lid suspends again.

### The power service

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

## See also

- [keyboard](keyboard.md), [locale](locale.md), [timezone](timezone.md) -- the rest of the machine's identity fields
- [system-file](system-file.md) -- how the drop-ins are written
- [desktop](desktop.md) -- the Settings and the settings daemon, which ask
  the power service; the session, which starts after it
- [health](health.md) -- the machine watching its own hardware
- [what every image has](../build/what-every-image-has.md)
