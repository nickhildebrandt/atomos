# 0202 — atomos's own power service

**Date:** 2026-12-21 ·
**Status:** amended; accepted · **Amended by:**
[0319](0319-every-name-atomos-coins-is-built-from-one-namespace.md);
[0327](0327-who-acts-on-the-service-manager.md) (2026-12-27: the
power-off over the system bus);
[0448](0448-a-machine-whose-battery-discharges-is-on-battery.md)
(2026-12-30: on battery whenever a battery discharges, whatever supply
from outside is online); the finding attack-r70-1 (2027-01-01: only
supplies the firmware places in the machine count)

**Amended 2026-12-30** by [decision
0448](0448-a-machine-whose-battery-discharges-is-on-battery.md) (the
coordinator's ruling of 2026-12-30 05:04 on norms-r6-7): the machine is
on battery whenever one of its batteries discharges, whatever supply from
outside is online -- a charger too weak for the load gives the hold at
20 % and the power-off at 2 % --, but for a firmware's own discharge down
to its charge limit; that a supply from outside is online is said beside
it (`outside`).

**Amended 2026-12-27** by [decision
0327](0327-who-acts-on-the-service-manager.md) (the coordinator's ruling
on the power service's way to the manager, folds2): the service sees a
`/run` of its own, in which the manager's private socket is not, and asks
systemd's manager to start `poweroff.target` over the system bus, its unit
saying why (`X-AtomosManagerByBus=`); logind's records, by which it judges
who is in front of the machine, are shown to it read-only. The call has a
bound of its own (5 s); a bus that does not answer within it is said at
once at `emerg`, and the call is made again after the 5 s pause until the
battery is gone. Its cost: no orderly power-off while the bus hangs -- the
battery then ends the machine as a power cut does; the pool stays whole,
and unsaved work is lost.

**Amended 2026-12-23** by [decision
0319](0319-every-name-atomos-coins-is-built-from-one-namespace.md)
(Q-417): the interface, now `de.ts13.atomos.Power`, its errors and its socket's name -- built from atomos's one namespace, `de.ts13.atomos`, and
the former name read nowhere (decision 0082).

**Amended 2026-12-23** (roleout; D-20261223-0828, the owner: a kind of machine cannot be known and nothing is built on it): the order "laptops and mobile devices first, then desktops, then servers" became "machines with a battery first", "no power caps on servers" "no power caps on any machine", and the paragraph **Servers.** "Every machine alike". The service no longer acts because a battery is fitted -- a fitted battery stood for "not a server" -- but where a profile is kept, a program holds one, or the machine runs on its battery now; on mains with neither, every machine keeps its kernel's and firmware's settings. Q-631's intent stands: thorough on battery, the defaults otherwise.

**Note 2026-12-30** (moveremoval; the owner's D-20261226-1658: "A planned
shutdown moves by itself: a server shut down normally (also by a short
press of its button) first hands its workloads with local data to the
other servers and then goes off; a restart moves nothing"): an order that
cannot wait -- the power-off of an empty battery here, a UPS's forced
shutdown (M12.52) -- goes past that hand-over. A UPS's order moves nothing
inside a site: what was not moved stays on the machine, and after the
machine's return or loss it is treated as after any unplanned stop --
nothing on ordinary storage starts elsewhere by itself (D-20261227-2253;
[decision 0127](0127-volumes-replicated-by-atomos.md), amended
2026-12-30).

## Context

The owner decided on 2026-12-20 (Q-631, P-5 to P-8) that power management is thorough where it matters -- machines with a battery first -- and driven by what the hardware has, never by a machine's role:

- power profiles in the quick settings, as GNOME has them;
- power-saver at 20 % battery or less, with a notification, undone on mains, and the person able to switch back at once (P-5);
- no power caps on any machine, neither in band nor through a BMC, and no power budgets for sites (P-6, P-7);
- a declared UPS brings a clean shutdown before its battery runs out, with no throttling steps (P-8, as the coordinator reads it).

The research (`location-and-power.md` §4, §5 and its strand `power-desktop.md`) compared power-profiles-daemon 0.30, TuneD 2.29, TLP 1.11, auto-cpufreq and system76-power:

- ppd writes only what the firmware and the kernel decide well: the energy-performance preference (EPP) and bias (EPB), the governor, AMD's boost and lowest frequency, and the ACPI platform profile.
  - It leaves ASPM, SATA link power, USB autosuspend and runtime PM alone, as a data risk or the kernel's business.
  - AMD's and Framework's engineers recommend it.
  - A forum measurement on an AMD 7040 took idle from about 9 W to 4.3 W with the platform profile and EPP set together.
- TLP and ppd overwrite each other, as TLP's own FAQ says.
- M5.27 was to write the same knobs at boot, so ppd would be a second writer of them.

Debian 13's kernel (6.12) has no platform-profile class devices (6.14), no amd-pstate dynamic EPP (7.2), no `teo` governor and no AMD HSMP. This host is an AMD Ryzen 7 PRO 8700G under `amd-pstate-epp`.

## Decision

**One crate and one program, `atomos-power`, are the one writer of the knobs the profiles set.** They replace power-profiles-daemon, which no image installs (SP-19 dropped).

**What it writes.** It writes what the machine's sysfs offers, each value read back.

| Knob | power-saver | balanced | performance |
| --- | --- | --- | --- |
| EPP (`intel_pstate`, `amd-pstate-epp`) | `power` | `balance_performance`, on battery `balance_power` | `performance` |
| governor, `intel_pstate` | `powersave` | `powersave` | `powersave` (`performance` without HWP) |
| governor, `amd-pstate-epp` | `powersave` | `powersave` | `performance` |
| governor, any other driver | `schedutil` | `schedutil` | `performance` |
| boost: the policy's own, else the one switch | off | on | on |
| lowest frequency (`amd-pstate-epp`) | the processor's lowest | `amd_pstate_lowest_nonlinear_freq` | the same |
| EPB (Intel, per processor) | 15 | 6, on battery 8 | 0 |
| ACPI platform profile | `low-power`, `cool` or `quiet`, else `balanced` | `balanced` | `performance` or `balanced-performance`, else `balanced` |

How the rows are made:

- These are ppd 0.30's values.
- The two departures act only where ppd does nothing: a governed driver's `schedutil`/`performance` and its boost.
- The governor is written before the EPP, because `amd-pstate-epp` refuses another EPP under the `performance` governor.
- A profile whose row changes nothing beyond balanced's is not offered, nor one whose row writes a file balanced's does not: balanced could not undo it. An older desktop whose governors lack `schedutil` thus offers no performance. A machine without knobs, such as the Azure build VM, offers none.
- The EPP is written only by name. Once the kernel has dynamic EPP (7.2 and later), this row is measured again before the kernel's own is preferred.

**When.** The service starts at boot.

- Where a profile is kept in `/var/lib/atomos-power/profile`, a program holds one, or the machine runs on its battery now, it writes that profile's row (`balanced` where none is kept) before it tells systemd it is ready. That is M5.27's processor part.
- On mains, with no profile kept and none held, it writes nothing, on every machine, whether a battery is fitted or not: the kernel's and the firmware's defaults stay, as Q-631 keeps the governor and EPP of a machine nobody switched. The state says so (`defaults`).
  - At its start the service reads what the machine has at every place balanced's row writes.
  - A hold, or the machine's running on its battery, makes it write while it lasts. Once the machine is on mains, no hold remains and nothing is kept, it writes those values back, and `defaults` is true again.
  - A choice is kept, for the next boot too, and the service writes from then on.
- After that it writes a row only when it differs from the row in force: on a call, on the kernel's announcement of a power supply's change (`NETLINK_KOBJECT_UEVENT`, group 1), on the firmware's switch of its platform profile, or on battery once a minute.
- A setting that does not read back as written is written again: after a second, then after twice the wait each time, up to an hour. The journal hears it again only when other settings than the last time did not take.
- **The firmware's own switch is followed**, as ppd follows it. Some makers switch the platform profile by a key (ThinkPad Fn+L/M/H, ASUS Fn+F5).
  - The service holds the file open and waits for the kernel's mark on it (`sysfs_notify`, `POLLPRI`). It also reads it at every wakeup.
  - A choice other hands made that stands for another profile is the person's choice of that profile: `low-power`, `cool` and `quiet` stand for power-saver, `balanced` for balanced, `performance` and `balanced-performance` for performance. It ends every hold and is kept, and the rest of the row follows.
  - A choice of the maker's own (`custom`), or one standing for a profile the machine does not offer, is said and left.
- On mains nothing wakes it but its callers and announcements of a power supply (`SUBSYSTEM=power_supply`); every other subsystem's is read and passed over. An announcement is only a cue to read `/sys/class/power_supply` again, never trusted for its content. Announcements lost to a full socket buffer (`ENOBUFS`, as a coldplug burst makes) count as one.

**The policy.** It decides and does nothing (`policy.rs`):

- A person's choice ends every hold.
- A program's hold of `power-saver` or `performance` lasts as long as its Varlink call (`more`). It ends with the connection, so a crashed holder leaves nothing held, as a logind inhibitor's descriptor does.
- `power-saver` held wins over `performance` held. `balanced` cannot be held.
- On battery at 20 % or less, the service holds `power-saver` itself and its state says `lowBattery`. On mains the hold ends.
  - A choice made while the battery is low is obeyed. The battery's hold is not placed again until the machine has been on mains.
  - The batteries are one: their energies summed, as UPower's composite. A device's battery (`POWER_SUPPLY_SCOPE=Device`) does not count. *(Amended 2027-01-01, the finding attack-r70-1: a device's battery is one the kernel scopes to a device, or one whose device the firmware does not place in the machine -- see the amendment of that day below.)*
  - The machine is on battery only where a battery discharges and no supply from outside is on line, as UPower decides: a battery charging behind a charger the kernel does not list (some USB-C ones) says mains. *(Amended 2026-12-30 by [0448](0448-a-machine-whose-battery-discharges-is-on-battery.md): on battery whenever a battery discharges, whatever supply from outside is online -- a charger too weak for the load included --, but for a firmware's own discharge down to its charge limit.)*

**The interface** is `de.ts13.atomos.Power` over Varlink (decision 0136), at `/run/atomos-power/de.ts13.atomos.Power`.

- `GetState` and `Subscribe` give the profile in force and the chosen one, the profiles offered, the holds with their applications and reasons (not their users, which ppd does not show either), `lowBattery`, what holds performance back (`lap-detected`, `high-operating-temperature`), the supply, and every setting of the row in force that did not read back as written.
- `SetProfile` makes a choice. `HoldProfile` places a hold.
- Anyone may read.
- Only root and the user in front of a seat may change the profile. That user is `ACTIVE_UID` of logind's record of the seat, `/run/systemd/seats/<seat>` (amended 2026-12-23: any seat, and the session judged).
  - This departs from ppd's polkit actions (`allow_active`), which judge the caller's session: here the caller's user is judged, so the same user's SSH session may change the profile too. A socket's peer credentials carry no session; the session is asked once the login daemon (M22.16) can say a process's.
- A call that changes the policy ends its round: every later call, of any connection, is answered with the state the change made. The next round begins after the caller that made it, so no connection is starved.
- A hold's application is one word of at most 255 bytes. Its reason is at most 256 bytes, and refused where it has a character that is not shown as itself or breaks the line, so that a reason shown to the person cannot pass for another program's:
  - a control character (Cc);
  - a format character (Cf), such as the bidirectional controls and invisible joiners;
  - a line or paragraph separator (Zl, Zp);
  - a default-ignorable character, such as the Hangul fillers, variation selectors and tag characters (Unicode 16).
- The service takes 64 connections, 16 a user; root and the user in front are taken past the 64.
  - A connection whose unread replies pass 64 KiB is answered no further until it reads them.
  - What it sends meanwhile is held, up to four messages' length (`AHEAD` of `atomos-varlink`); past that the connection is ended.
  - A subscriber that far behind is cut off.

**No `org.freedesktop.UPower.PowerProfiles`.** Its consumers on Debian are GNOME's shell, settings daemon and Settings, which the atomos Desktop replaces, and unconfined GIO. The portal front end (M22.10) serves `PowerProfileMonitor` from `de.ts13.atomos.Power`.

**Every machine alike.** A processor gets the same rows whatever else the machine does, once someone chooses or holds a profile or it runs on its battery; until then its defaults stand. No caps, no BMC setpoints, no budgets on any machine (Q-631).

**A UPS** is M12.52: NUT's own `upsmon` shuts the machine down when the UPS says its battery is low (`LB`, forced shutdown). There are no throttling steps, and the power service has no part in it.

## Alternatives

- **power-profiles-daemon, as SP-19 had it.** Its values are taken. Not taken itself, for three reasons:
  - It would be a second writer beside M5.27's boot.
  - It never switches profiles by itself. The low battery is the settings daemon's, which atomos replaces.
  - Its interface is D-Bus, where atomos's own interfaces are Varlink.
  - Its holds are no reason: ppd 0.30 releases a hold when its holder leaves the bus, as atomos ends one with its call.
- **TuneD or TLP.** They write far more, and some of it is a data risk (SATA ALPM, USB autosuspend). They overwrite one another. TuneD costs about 200 ms of CPU and 29 MB at boot.
- **A compatibility facade `org.freedesktop.UPower.PowerProfiles`.** A second way to the same state, with no consumer left on an atomos Desktop. Revived only if a program the owner wants needs it.
- **Polling the batteries all the time.** A machine on mains would wake for nothing. Announcements and a minute's look on battery suffice: on battery the look is needed, since not every firmware announces every percent.
- **Asking logind over D-Bus who is in front.** atomos's own D-Bus client landed on develop after this work's base, so the service could not use it yet. The seat file is what `sd_seat_get_active(3)` itself reads (but see Consequences).

## Consequences

- One code path sets a processor's power knobs. The contract stage holds it so (`check_one_power_writer`): no source but `crates/atomos-power/` names a knob's file, and it asks its breakers first (CONTRIBUTING §10): a second writer in a crate's code, in a script, in a udev rule, and in a crate whose name only begins as the service's does, each of which it must refuse.
- The settings restored once nothing is kept or held are those read at the service's start. A service restarted after it wrote a row reads that row as the machine's own, until the next boot.
- The same code path is tested against this host's real tree (`tests/fixtures/machines/ryzen-8700g`), an Intel laptop's and an older desktop's made after the kernel's ABI, and the build VM's empty one.
- Reading logind's seat file is a stopgap. logind marks the file "private data. Do not parse", and only sd-login's API is stable. Once this work stands on atomos's own D-Bus client, `seat.rs` asks logind for the caller's session instead, or the atomos login daemon (M22.16) once it serves.
- Lap mode and the firmware's turbo are read at each wakeup, not watched (`dytc_lapmode` notifies by `POLLPRI`, as the platform profile does, which is watched). A subscriber learns of a lap at the next change. Watching it is part of M12.50, where a real ThinkPad can be tested through QA, as the following of the platform profile's switch is, on a machine whose firmware has the key.
- The platform profile is written through the legacy file, which kernels from 6.14 apply to every handler offering the choice. Class devices with disjoint choices (ppd master) wait for Debian 14's kernel.
- Intel hybrid processors without SMT could use EAS with `schedutil` in passive mode instead of EPP. That is measured on hardware before a row changes (research L-1), not decided here.
- Reversal costs a crate and a unit. The interface's consumers (M12.51) would then need another source.

## Amended 2026-12-22: the empty battery powers the machine off (roadmap M22.73)

The service now also does what `UPower`'s critical action did for GNOME
(`PercentageAction` 2, `CriticalPowerAction` `PowerOff`; atomos has no
hibernation): on battery at 2 % or less, the machine is powered off,
whether anyone is signed in or not. The settings daemon (decision 0215)
only warns; the action has to happen without a session too.

- **Held for a moment, then done** (`critical.rs`, decided and nothing
  done, as `policy.rs` is). The first reading of an empty battery on
  battery starts a hold of 20 seconds, `UPower`'s own
  `UP_DAEMON_ACTION_DELAY`. Every reading during it must be empty too,
  and the batteries are read again as it ends: power connected,
  announced or not, a charge above 2 % or a charge no longer known calls
  it off. A gauge that flaps near empty, or a charger plugged in at the
  last moment, powers nothing off. A charge never known is never empty.
  The charge is the service's whole percent, rounded to the nearest
  (UPower compares its unrounded one): 2.4 % is empty.
- **Said before it is done.** The hold is said in the journal at `crit`,
  with the reading and the time left; the power-off at `crit` again just
  before it is first asked, once a hold; what came of it after, each
  answer once for as long as it stays the same. The state says
  `poweringOff` from the hold's first moment, so that the session warns
  (the settings daemon's "Battery is Empty -- This device is about to
  shutdown", GNOME's words, shown exactly while it is true).
- **Done by systemd's manager.** The service asks systemd, over the system
  bus (decision 0327 as of 2026-12-27; its private socket
  `/run/systemd/private` before), to start `poweroff.target` with the job
  mode `replace-irreversibly`: the call logind makes at the end of its
  own `PowerOff` (systemd 257, `execute_shutdown_or_sleep`). Not logind's
  `PowerOff` itself: in systemd 257 a block inhibitor of `shutdown`
  refuses it to root too, even with `SD_LOGIND_SKIP_INHIBITORS`, unless
  polkit lets its caller pass over it, and no atomos image runs polkit.
  The rulebook has a critical battery power off through a held block
  inhibitor (R21.4): the battery ends every program anyway, and an
  orderly end is the better one. On the bus the manager takes the call
  from root at once, without asking polkit; the service stays root
  without a capability, which is all the manager asks. A bus that hangs
  holds the call: see the amendment of 2026-12-27.
  The tests play the manager on a socket of their own; that systemd's
  own manager takes the call is a claim of the running machine, in
  QEMU, with the unit's claims (no test asks the build machine's
  systemd, CONTRIBUTING's rule of 2026-12-21).
- **Asked again while the battery stays empty.** Whatever the manager
  answered, the service asks again after 5 seconds for as long as the
  battery reads empty: a job it took may be cancelled (`systemctl
  cancel`) or fail, and a job under way it names again (`StartUnit` of
  a target whose job is pending merges into it), so asking again costs
  nothing and leaves no empty battery unasked. Each answer -- the job,
  or why it was refused or could not be asked -- is said once for as
  long as it stays the same. A reading that is not empty calls it off as
  during the hold, so `poweringOff` is false again as soon as power is
  connected, and nobody reads "about to shut down" on mains; a
  `poweroff.target` job already under way is systemd's, and goes on, and
  the journal's call-off says so ("asked no more; one systemd has begun
  goes on"). Following the job itself (`JobRemoved`) to tell the two
  apart on the screen is not done: a power-off once begun ends the
  session within seconds. The
  call is made in the service's loop, and the manager is reached and
  answers within one wait of 25 seconds.
- **Watched by systemd.** The service is the machine's one guard against
  an empty battery, and `Restart=on-failure` restarts a crash but not a
  hang: its unit sets `WatchdogSec=120s`, and the loop that reads the
  battery tells systemd it is alive each round, waking at least each
  minute for it, on mains too -- 60 wakeups an hour, SP-11's budget, and
  the settings daemon's 120 seconds (R22.39). A read of sysfs that never
  returns, or a manager that never answers, is a restart.
- **The hold counts the time awake, and a sleep begins it again.** What
  the hold is for -- empty readings seen, a warning read -- happens only
  awake, so it counts on the monotonic clock; the first reading after a
  suspend of a second or more (the boot clock gone further than the
  monotonic one) begins it again. A machine whose lid closed during the
  hold is held its whole 20 seconds after it wakes, as one that wakes
  empty is, and is powered off only on readings taken awake. (UPower's
  delay, on GLib's monotonic timeout, runs on with what was left.)
- **Every other wait on the boot clock.** The service's look on battery
  and its write again are moments of `CLOCK_BOOTTIME`, which counts the
  time suspended, and every wait is a timer of it, where `poll(2)`'s own
  timeout counted the monotonic clock: a look that fell due while the
  machine slept is taken as it wakes -- a battery emptied in a suspend
  announces nothing -- and a wake of a second or more reads the batteries
  at the next round.
- **A lid closed** changes nothing else: a machine kept running with its
  lid closed (docked, or held awake) is powered off as any other.

**What remains.** A machine that suspends on an empty battery and stays
asleep until the battery is spent loses its session as a power cut
does: only a wake set before the suspend could power it off, which the
login daemon's standby power-off (M22.16) is to bring. The unit is
`data/atomos-power.service` (M12.50's form); laying it into the image, and
its QEMU claims, are the session's composition (sessioncompose, M12.50).
Debian's kernel builds no `test_power`, so a QEMU claim uses a supply
tree laid over `/sys/class/power_supply`, as M12.50 plans for the low
battery.

## Amended 2026-12-23: the person in front judged by their session (proposed by block admission, archreview-r4 R4-2, for the coordinator to accept)

The departure recorded in the Decision -- the caller's user judged, "so the
same user's SSH session may change the profile too", until a process's
session can be said -- ends, as this decision foresaw: `atomos-peer`
places a process in its session (decision 0216 as amended on 2026-12-23).

- **Who may change the profile:** root, and a process of the person in
  front of the machine (`MAY_CHANGE = [User(0), ActiveLocalSession]`): its
  session, as polkitd places a subject -- the session whose scope holds
  it, or for an app or service of the person's own manager their display
  session --, in the foreground of a seat (`STATE=active`, `SEAT=`) and
  opened at the machine (`REMOTE=0`). That is power-profiles-daemon's
  `allow_active=yes`, `allow_any=no`, and stricter by `REMOTE=0`. The
  person's SSH session, a job of cron's and a process of no session may
  read and not change; so may a connection whose process has ended,
  which nothing names any more. Anyone may still read. A unit the
  person's SSH session starts in their own manager (`systemd-run --user`)
  is placed as polkitd places it, in the display session, and may change
  the profile while they sit in front -- as under power-profiles-daemon;
  within one user the manager is a hurdle, not a boundary (decision
  0216).
- **Any seat, not only the first** (the coordinator's ruling on
  2026-12-28): the Decision named the user in front of the first seat,
  `ACTIVE_UID` of `seat0`; the person in front of any seat may change the
  profile, the second seat's as the first's -- a person at the second
  seat is as present as one at the first. The Decision's line reads "a
  seat" since.
- **Judged at each call that changes the profile** (`SetProfile`,
  `HoldProfile`), and when a connection past the 64 is taken: who is in
  front changes while a connection lasts. A connection holds its caller's
  pidfd as long as it is open; a refusal is said in the journal with why.
- **`seat.rs` is gone,** and with it the reading of
  `/run/systemd/seats/seat0`: logind's state is read in `atomos-peer`
  alone, as sd-login reads it (makeshift B3-29). The Alternative "asking
  logind over D-Bus" and the Consequence "reading logind's seat file is a
  stopgap" are superseded by this amendment: the lines read are sd-login's
  own, of the systemd atomos builds, in one place.
- **What it reads:** `/run/systemd/sessions`, `/run/systemd/users` and the
  control groups' `cgroup.procs` below `user.slice`, all everyone's to
  read; no `/proc`, so `ProtectProc=invisible` stays possible in its unit.
- **A person's timer** runs in their own manager and is placed, as polkitd
  places it, in their display session: while they sit in front it may
  change the profile, as under power-profiles-daemon. Within one user the
  group is a hurdle (decision 0216). The brief of block admission asked a
  person's timer refused, and a unit the person's SSH session starts in
  their own manager likewise; the coordinator ruled on 2026-12-23 (22:42)
  for polkit's placement now, the fallback to the person's own manager
  ending with it.
- **The fallback ends with 12-appunits and sessionunits** (D-20261223-0822,
  roadmap M22.314): once a person's apps and session services run as
  system units in `user-<uid>-app.slice` (D-20261223-0720-3) and the
  person's own manager goes, `admission::placed_session` places no unit of
  that manager in the display session, and is taught the apps' slice
  instead -- or System Settings would be refused a change. Then a person's
  timer and a unit their SSH session starts with `systemd-run --user` are
  refused, the two breakers the brief asked for (M22.314).

## Amended 2026-12-24: its socket is systemd's (roadmap M12.50)

The owner decided (D-20261223-0720-2) that every makeshift in what atomos
ships goes. The service bound its own socket, so the Settings and the
settings daemon waited and asked again while it was not there. Now:

- **The socket is systemd's.** `atomos-power.socket` listens on
  `/run/atomos-power/de.ts13.atomos.Power` (a stream, Varlink's; 0666) from
  `sockets.target` on and hands it to the service as its standard input,
  as the unit module hands every socket it listens on for a service. The
  program binds nothing and refuses anything but a listening Unix stream
  socket. A connection made while the service is not running waits in the
  socket's queue and starts it; no caller waits and asks again.
- **It still starts at boot** ("When" above), before the desktop's
  session unit: its row is the boot's, written before the desktop starts,
  and the empty battery's guard runs whether anyone asks or not.
- **Its units are the unit module's** (`desktop::power`, `Root::Power`),
  not a file of the crate's: root without a capability, local sockets and
  netlink alone, of `/sys` the processors' directory and the platform
  profile writable, watched, and the first process of a PID namespace of
  its own. There no signal reaches it that it has no handler for
  (pid_namespaces(7)), so it reads `SIGTERM` from a signal descriptor in
  its one `poll(2)` and ends, said, with status 0; a hang is killed by its
  watchdog with `SIGKILL` (`WatchdogSignal=`), as systemd's `SIGABRT`
  would fall on nothing. Its runtime directory is gone: systemd removes
  one at every stop, with the socket in it. Its state directory has
  systemd's mode, as every unit of the module's: the profile kept there is
  no secret.
- **Where it is laid:** on desktop images for now, by the need edges of
  the table of programs (the Settings and the settings daemon need it).
  That is not where it belongs: Q-631 decided power management by what the
  hardware has, never by role, and a laptop with a kiosk image, or any
  image without a desktop, would otherwise have no empty battery's
  power-off (M22.73) and no boot row. Laying it on every machine whatever
  its image is roadmap M12.104, opened with this amendment.
- **The kept profile** under `/var/lib/atomos-power` is a gap of the
  state model (decision 0094): lost at a start until a place keeps it.

## Amended 2026-12-25: on every machine, whatever its image (roadmap M12.104)

Q-631 decided power management by what the hardware has, never by a
machine's role, and D-20261223-0828 that whether a machine is a server, a
desktop or a kiosk cannot be known. The service is now laid on every
machine:

- **Where it is laid:** by the module `sleep`, as its first step
  (`crates/atomos-modules/src/sleep/power.rs`, [its
  page](../modules/sleep.md); renamed `power` by roadmap M3.209), on every
  machine and for no configuration's word -- a kiosk, a router, a server and a desktop session's machine alike,
  its units the same bytes on each. One way: the desktop module lays it no
  more.
- **What carries the program:** the base of every image
  (`atomos_programs::every_image`, beside the init and the time service).
  The Settings' and the settings daemon's need edges stay -- they say what
  each needs --, but the Desktop root takes nothing every image carries
  already: the program is shipped beside the command line, as the image
  programs are, never a second time with the desktop.
- **What it does is still the hardware's** ("When" above): a machine
  without a battery that nobody switched -- a server, a virtual machine --
  writes nothing, and its state says `defaults`.
- **Its layer:** the agent's (`base-agent.slice`, decision 0152), beside
  the health watchers -- on every machine the empty battery's guard looks
  after the machine, so it stands under the base's floor and is never
  throttled or reclaimed with the workload a kiosk or k3s fills. While only
  a desktop carried it, it stood in the workload, as an undeclared unit
  does. The floor holds it with room: on a kiosk's virtual machine of
  3.8 GiB the service held at most 2.7 MiB, and the whole base 58 MiB of
  its 485 MiB floor -- 2 % of the least floor of 128 MiB -- which the
  kiosk's QEMU test asks at every run.
- **The order at boot:** the desktop's session unit starts after the
  service (`After=atomos-power.service`), so that its row is written before
  the desktop's first frame; the service names no unit of a desktop's.
- **Its claims are every machine's:** `power:answers` (until now
  `desktop:power/answers`), and the unit's ceiling,
  `hardening:confined/atomos-power.service`, on every image.

## Amended 2026-12-28: the batteries' fuel gauge (roadmap M22.704)

The rulebook's R21.4 asks for the battery's "charge, state and time left
in the top bar and Settings ... the charge limit where the firmware offers
one", and the service, which replaced `UPower`, said no time. Now:

- **The time left is the service's.** `Battery` carries the seconds until
  the batteries are empty while they discharge (`toEmpty`) and until full
  while they charge (`toFull`), from the rate the hardware reports now
  (`POWER_NOW`, or `CURRENT_NOW` where a battery counts charge), as
  `UPower`'s master computes them: no time at 0.01 W or less, none above
  300 W, none for 10 seconds after a discontinuity -- the first reading, a
  plug or an unplug, a suspend -- and none where a battery that charges
  or discharges reports no rate; one at rest that reports none adds
  nought, as `UPower`'s composite device counts it. Where `UPower`
  estimates a rate from the energy's steps, atomos waits for the
  laptop's measurement (M22.704) before it builds one.
- **Empty is the power-off, full the limit.** The time to empty is counted
  to where the charge reads the 2 % at which the service powers the
  machine off (M22.73 above) -- 2.5 % of full, as its percent rounds to
  the nearest -- the time the machine still runs, not `UPower`'s time
  to nought (the coordinator's ruling of 2026-12-28 03:48 on the
  review's question: "the time the machine still runs, down to its
  power-off. That is what the person asks"; the showing and the laptop's
  measurement compare with that); the time to full to the charge limit
  where the firmware stops the charging below 100 %
  (`charge_control_end_threshold`), said with it (`limit`), each battery's
  own way to its own limit summed, so that one held above its limit
  hides nothing another still takes.
- **Held at the limit is a state of its own** (`held`): the kernel says
  `Not charging` for a battery held at its limit and for one not charged
  for any other reason; the charge control's files beside its `uevent`
  tell them apart (the end and start thresholds -- a percent below the
  end where no start between nought and the end is offered, as
  `thinkpad_acpi` says the firmware's own start as 0, as the firmware's percent and the
  service's may differ by one --, `charge_behaviour` `auto`). A battery
  that says its charge type (`charge_types`, `charge_type`) keeps its
  thresholds in force only while it is `Custom`, as the kernel's ABI
  says: a Dell's stored thresholds stand idle in its standard way.
- **A charging battery is looked at too**: each minute while a battery
  charges or discharges, and once more as the rate is trusted again; on
  mains with every battery at rest, still by the kernel's announcements
  alone. What a reading passes over is said once while it stays so, not
  at every reading.

## Amended 2026-12-30 (block normeditions2): Unicode 18.0

The Decision's list of what a hold's reason may not hold names its
default-ignorable characters "(Unicode 16)". It now reads Unicode 18.0,
the edition of the repository's own character database
(`crates/atomos-terminal-text/data/character-database/`,
DerivedGeneralCategory-18.0.0 and DerivedCoreProperties-18.0.0) and the
one `atomos-power`'s `is_format` names (`crates/atomos-power/src/interface.rs`).
The line above is left as written. What the service refuses is unchanged:
the list in `is_format` did not change, and it holds exactly the 4,208
code points that are Cf, Zl, Zp or `Default_Ignorable_Code_Point` in those
two files of UCD 18.0 (compared on 2026-12-30).

## Amended 2027-01-01 (the finding attack-r70-1): only supplies the firmware places count

A supply counts as the machine's -- a battery among its batteries, an
adapter among its supplies from outside -- only where its device is part
of the machine, and then only where the kernel does not scope it to a
device. "Part of the machine" is one fact of a device's place in sysfs's
tree, `atomos_device_place::part_of_the_machine`, which the census of
the hardware reads too:

- the top of the device's path below `/sys/devices` is what the firmware
  describes -- a PCI root, the platform bus, the ACPI namespace or the
  Plug and Play bus --, not `virtual` and not a device the kernel
  registers with no parent, such as a 1-Wire bus master;
- every USB device on the way is fixed in the machine as decision 0310
  says -- a port the firmware calls hard-wired, the device not removable
  there --, a root hub judged by its controller's place;
- no Bluetooth device is on the way, and no PCI device on it says it is
  removable (a Thunderbolt or USB4 tunnel, an ExpressCard slot).

A supply with no `device` link, or whose place cannot be read, is not the
machine's. One left out by its place alone -- that the kernel does not
scope to a device -- is said once at `notice`, naming it and why, and
again after it was gone; the state gains no field for it. A supply the
kernel scopes to a device is left out by that as ever, and not said.

**Why.** The scope is a property a driver may leave out, and the kernel
calls a supply that says none the system's. A USB 1-Wire adapter
(`ds2490`) at any port has the w1 core search its bus by itself every ten
seconds and load the driver of each chip it finds: a DS2760 battery
monitor brings `ds2760_battery`, which registers a `Battery` with no
`SCOPE`, says `Discharging` whenever nothing supplies it and reads its
charge from the chip's registers (Linux 6.12). Its master has no parent
(`w1_master_device`), so the battery sits at
`/sys/devices/w1_bus_master<N>/30-<id>/power_supply/<name>`, no USB device
on its path. Counted, it had a machine without a battery held empty and
powered off about 20 to 30 seconds after the plug, again at every start
while it stayed, and a laptop on its adapter put on battery by the mean
of the two percentages and powered off there at about 4 % of its own
charge (the finding's probes, through the service's own harness).

**What it takes away.** A machine's own 1-Wire gauge behind `w1-gpio` --
an ARM board's -- is left out too, since its master has no parent;
atomos's images are x86 today, and such a board is a case for its own
image when one comes. A platform device the kernel makes with no
firmware node counts: no device a person plugs in brings one. A USB
device on a hub inside the machine whose ports the firmware does not
describe is not fixed in it by decision 0310's fact, and a supply below
it is left out; no machine measured has one. The fact knows a device by
the bus it hangs from, not by a port of another kind: a device at a PS/2
port or attached through a serial port counts, and so does a PCI device
behind a tunnel whose port the firmware does not mark external (an older
Thunderbolt 3 machine's) -- a USB device behind such a dock does not, its
ports being no machine's hard-wired ones. A supply whose place cannot be
read is said at `warning`, as a supply that cannot be read is
(REQ-POWER-8).
