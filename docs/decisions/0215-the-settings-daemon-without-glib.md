# 0215 -- The settings daemon: a person's session's power, without GLib

**Date:** 2026-12-21 · **Status:** amended; accepted (the block's design
under roadmap M22.19's brief: the settings daemon's first slice, power,
brightness, idle and suspend, one Rust user daemon on `atomos-dbus`;
amended 2026-12-24 by decision 0340: the lock is never off, its delay one
to fifteen minutes, the bound proposed) · **Amended by:**
[0319](0319-every-name-atomos-coins-is-built-from-one-namespace.md),
[0340](0340-the-settings-hold-what-a-person-changes-at-run-time.md) ·
**Paragraphs:** §5, §7, §11 · rulebook R14.2, R21.2, R21.4, R22.4, R22.5,
R22.34, R22.35, R22.39 · Q-629 · roadmap M22.19, M22.71, M22.72, M22.73,
M12.69

**Amended 2026-12-23** by [decision
0319](0319-every-name-atomos-coins-is-built-from-one-namespace.md)
(Q-417): the power service's interface it reads, now `de.ts13.atomos.Power` -- built from atomos's one namespace, `de.ts13.atomos`, and
the former name read nowhere (decision 0082).

**Amended 2026-12-24** (block moveprepare, roadmap M3.81; the coordinator's
ruling C1 of 2026-12-23 on block movedomain's report): the crate this record
names `atomos-settingsd`, the settings daemon, is named
`atomos-settings-daemon` from the repository's move (roadmap M3.82), as its
manifest's `renamed` declares (CONTRIBUTING §5d rule 2), so that its path
changes once: its folder and its name say the product it is a part of, as
the standards' rule of names asks, and the move writes the new name wherever
the tree says the old one -- its package, its program and what names it.
Until the move it is `atomos-settingsd`; this record keeps the name it was
written with.

## Context

GNOME's session is kept by gnome-settings-daemon: one process per plugin on
GLib, its power plugin dimming the panel after half the idle delay,
blanking it, locking, warning of a suspend and suspending, honouring
logind's inhibitors, and warning of a low battery. It asks Mutter's private
`org.gnome.Mutter.IdleMonitor` for the person's absence, UPower for the
battery, and gnome-shell's brightness manager sets the panel through
logind.

The atomos Desktop has its own compositor, no Mutter interface, no GLib
outside the apps (R14.2: `atomos-dbus` for every process that links no
GLib), and a power service of its own (`de.ts13.atomos.Power`, the power
lane's Varlink service) in place of UPower and power-profiles-daemon. A
port must therefore keep GNOME's policy and its numbers, and take each of
its inputs from where atomos has it.

## Decision

**One crate, `atomos-settingsd`, GPL-3.0-or-later (decision 0103), one
user process per graphical session, synchronous, waiting in `poll(2)` on
everything it listens to.**

1. **The policy is GNOME's, its numbers kept.** The idle delay of five
   minutes; the dim at half of it in whole seconds, never under ten
   seconds, a minute without a lock, thirty seconds under the power saver;
   the lock at the idle delay; the blank thirty seconds after the lock, or
   thirty seconds after the session was locked otherwise; the suspend after
   fifteen minutes on mains and on battery, never in a virtual machine
   (systemd's `Virtualization`, a container's word too, as GNOME reads
   it); its warning at half its delay, thirty seconds from the dim where
   they would meet, withdrawn when the suspend is held back; the dimmed
   panel at 30 %, never brighter than it was; the panel shown fifteen
   seconds when mains is plugged in while the person is away. The battery
   warns at 20 % and is critical at 5 %, as UPower's levels are; the
   notifications are GNOME's, in icons, urgency and timeouts, and in words
   but two. Where it departs: the low battery's notice is the one at 20 %
   and says "Power Saver is on" where the power service placed it for the
   battery (`lowBattery`) -- the power service shows nothing of its own
   (M12.69), so that the person reads one notification, not two; and the
   empty battery's at 2 % says "Connect power. The battery is almost
   empty." rather than GNOME's "This device is about to shutdown", which
   UPower's action makes true and nothing makes true here until the power
   service powers the machine off (M22.73). **Amended 2026-12-24**
   ([decision 0340](0340-the-settings-hold-what-a-person-changes-at-run-time.md),
   the owner): the lock is never off on a machine with a desktop
   session -- its delay, the idle delay above, is a person's choice from
   one to fifteen minutes, five by default (the bound 0340 proposes),
   held by a type made only within that bound (`idle::LockDelay`), so
   the dim "a minute without a lock" and "never under ten seconds" have
   no case left (the shortest delay dims at thirty seconds); the suspend
   may still be off. The lid closed, the machine not docked (logind's
   `Docked`), locks at once -- GNOME locks only where the suspend is held
   back, but whether logind suspends is its configuration's
   (`LidSwitchIgnoreInhibited`, `handle-lid-switch`), which the daemon
   cannot see whole, and a lock before a suspend is no harm.
2. **The absence is counted by the compositor, over the standard.**
   `ext-idle-notify-v1` (wayland-protocols' staging, its code generated
   once and checked in with the desktop's other protocols in
   `atomos-wayland-protocols`, roadmap M22.74): one notification per
   phase, each asked with its delay; a phase whose delay did not change
   keeps counting, a new or moved one counts from the change. The
   protocol says `resumed` only to a notification that went idle, so one
   let go of while idle is kept until it resumes -- else the return after
   a lock, which moves the phases, would be heard by none; after a sleep
   every notification is asked anew, as Mutter resets the idle time on
   resume, so that a wake no one touched is an absence too. The
   compositor serves the protocol to the settings daemon alone (roadmap
   M22.71, R22.34); a window's `zwp_idle_inhibitor_v1` is the compositor's
   to honour, logind's inhibitors are the daemon's. The client is
   `wayland-client` on its pure-Rust backend, no libwayland. **The
   notifier is served on no public socket.** It tells whether the person
   is at the machine, which no application may watch; R22.34 gives a shell
   client a privileged global only on a connection the compositor made for
   it. The compositor starts the daemon as a role and hands it that
   connection (`WAYLAND_SOCKET`, as a Wayland compositor hands a client it
   starts one); the daemon takes the descriptor by its number through
   `atomos_syscall::io::take_inherited_number` -- open, not close-on-exec,
   marked close-on-exec under one lock before it is owned, so that nothing
   else owns it twice -- and never connects to `WAYLAND_DISPLAY` for it.
   Without one it serves the brightness and the battery and says why
   nothing dims; a number that names nothing handed ends its start.
3. **logind is the only privileged party.** The panel is set by the
   session's `SetBrightness` (logind lets only the session's owner set a
   device of the session's seat); the lock is the session's `Lock`,
   which the compositor answers (R22.36); the idle hint is
   `SetIdleHint`; the suspend is the manager's `Suspend(false)`.
   `BlockInhibited`, `LidClosed`, the session's `Active` and `LockedHint`
   and `PrepareForSleep` are followed as logind announces them; nothing is
   polled (R22.4). Only what logind broadcasts is believed, and only from
   the unique name that holds `org.freedesktop.login1`: the daemon asks
   the bus for it (`GetNameOwner`) once its match rules are in place, and
   follows the bus's `NameOwnerChanged` of the name, so that a restarted
   logind is heard and its state read again. A signal sent to the daemon
   alone, or by any other peer, is dropped. The match rules already name
   logind's sender, so a conforming bus delivers no stranger's broadcast;
   the daemon checks all the same, as a lock bypass must not rest on the
   broker alone. A call to logind waits for its answer while the bus
   delivers the rest; meanwhile the connection keeps only what logind and
   the bus send (`keep_only_from`), and `atomos-dbus` lets go what comes
   past its sixteen mebibytes. Lost there could be the release of an idle
   inhibitor, after which the daemon would never dim or lock again, the
   lid's closing, or a wake. So wherever messages were let go, logind's
   state (`Active`, `LockedHint`, the inhibitors, `LidClosed`) is read
   again whole at the next round: a lid closed meanwhile locks the session
   as its closing would have, and the idle count starts again as after a
   wake. The start reads `LidClosed` as well, so a lid closed while no
   daemon watched (before the session's first, or while a failed one was
   started again by systemd) locks the session too. Where logind cannot be
   read then, or answers `LidClosed` with anything but a boolean, the
   daemon fails closed and locks the session. **Amended 2026-12-31**
   (block lockedsessionend; D-20261230-1224-2, the coordinator's ruling
   r144-2, archreview-r145 R145-1): `LockedHint` is no longer followed or
   read -- the session's owner sets it without polkit, so a process of the
   person could stop the idle lock and the lid lock, or open pairing.
   Whether the session is locked is the compositor's word alone, over its
   `de.ts13.atomos.Compositor.Lock` on the session's bus (`Locked`, and
   its signal `Changed`), its holder judged by its pidfd as the leader of
   the person's desktop session; where it is not known, Bluetooth is held
   as locked and the idle and lid locks run. The inhibitors
   are read by `ListInhibitors` whenever
   `BlockInhibited` changes: `idle` held back only by an inhibitor of the
   person's own -- logind lets anyone take one (polkit's
   `inhibit-block-idle` is `allow_any`), and another login or a service
   must not keep this session from locking; GNOME too honours only its
   session's -- and `sleep` by anyone's, as the machine's suspend is not
   the person's to override. The daemon holds no capability and no
   privileged method.
4. **The battery is the power service's.** `de.ts13.atomos.Power.Subscribe`
   over its Varlink socket, the state read by the daemon's own client of
   the interface, no link to the power service's crate. Where the service
   is not there, ends, answers an error or ends the subscription, the
   daemon says so and asks again after a minute, then at doubling
   intervals up to a quarter of an hour, set back only once the service
   said its state; meanwhile the battery is not known, a warning shown is
   withdrawn, and the policy is a machine's on mains, as GNOME's is
   without UPower. **The contract is the service's own code** (the
   coordinator's decision 4 of the fix round): the product links no crate
   of the service's, but its tests do -- every state the daemon's reader
   is tested on is written by `atomos_power::interface` from the service's
   own policy (a battery's charge, none, mains, charging, power-saver
   chosen, held, placed for the battery, declined, not offered; an error),
   the played service of the daemon's tests sends those replies, and one
   test runs the service itself on a test's sysfs with the daemon
   subscribed. A field the service renames or retypes fails the daemon's
   tests; no copy of its schema is kept.
5. **The panel is chosen as Mutter chooses it**: firmware before platform
   before raw, then by name; its floor a hundredth of its range and at
   least one level, nought for a raw one of fewer than 99; twenty steps,
   or its levels where it has fewer. Where the kernel says its `scale` is
   linear, a percent is CIE 1976 lightness rather than luminance, so that
   each step looks the same -- GNOME maps linearly whatever the panel. On
   such a panel the dim's 30 % is 30 % as seen, about 6 % of the light,
   darker than GNOME's dim of the same panel; a panel whose scale is not
   linear, as most firmware panels are not, dims as GNOME dims it. **The
   level is read before it is used**: before a phase is acted on and
   before a call is answered, so that a level the firmware's own keys
   (`acpi_video`'s `brightness_switch_enabled`) or another of logind's
   clients moved is the person's -- the dim never brightens it, the return
   never restores a stale one, and `Brightness` says what the panel
   shows.
6. **Its interface** is `de.ts13.atomos.SettingsDaemon` on the session
   bus, object `/de/ts13/atomos/SettingsDaemon/Power`, interface
   `de.ts13.atomos.SettingsDaemon.Power`: `Brightness` (int32 percent, -1
   without a backlight, read and write), `Display` (`on`, `dimmed`, `off`,
   read only, which the compositor follows to blank the outputs), and
   `StepUp` and `StepDown` answering the percent reached; and the
   battery's four, read only -- `Battery` (int32 percent, -1 where none is
   known), `Charging`, `OnBattery` and `Warning` (`none`, `low`,
   `critical`, `action`) -- which the shell's battery indicator reads, over
   the session bus as desktop components speak to each other (Q-629): the
   daemon is the session's one reader of the power service, and the
   indicator shows what the notices are made of. Every change is announced
   by `PropertiesChanged`. None of it is privileged (R22.35): it does what
   the person may do through logind anyway, and says what anyone may read
   of the power service.
7. **Idle means silent** (R22.5), **and watched** (R22.39): no timer runs
   while nothing changes but the fifteen seconds of a showing and the next
   attempt at an absent power service, and the one wake with nothing
   changing is the watchdog's. The unit is `Type=notify` with
   `WatchdogSec=120s` (the coordinator's decision of the fix round): the
   daemon's wait in `poll(2)` ends at half of `WATCHDOG_USEC`, a minute,
   and the round that comes of it tells systemd `WATCHDOG=1` -- a ping
   gated on progress, as R22.39 asks, since only a loop that goes round
   sends it -- within R22.5's one wake a minute. R22.39's twenty seconds
   are the compositor's and the shell's, whose hang a person sees at once;
   a settings daemon hung for two minutes delays a dim.

## Alternatives

- **A UPower interface served by the daemon, or the kernel's
  `power_supply` read directly.** The first duplicates the power service;
  the second reads what the power service already reads and debounces,
  with a second policy beside it. One source of the battery is the power
  service.
- **Mutter's `IdleMonitor` reimplemented in the compositor.** A private
  D-Bus interface where a Wayland standard exists, and a bus in the
  compositor's path; `ext-idle-notify-v1` is what every other compositor
  serves.
- **The daemon writes `/sys/class/backlight` itself.** Needs a udev rule
  giving the session's person the file, or a capability; logind's
  `SetBrightness` already checks the session and the seat.
- **GLib and GDBus, as gnome-settings-daemon is.** A GLib main loop for a
  process that waits on five descriptors; R14.2 names `atomos-dbus` for a
  process without GLib.
- **A lock timer of its own in the compositor.** Two idle policies; the
  compositor locks on logind's `Lock`, the daemon decides when.
- **The notifier on a role socket, its peer checked by pidfd (R22.35's
  way), or declared unprivileged.** The first needs a socket and a check
  where a handed connection needs neither; the second lets any
  application watch whether the person is at the machine.
- **The shell reads `de.ts13.atomos.Power` over Varlink for its indicator, or
  the daemon serves a UPower subset.** The first gives the session two
  readers of the power service and the indicator a second protocol beside
  the session bus; the second serves an interface whose callers atomos
  does not have.
- **No watchdog for an idle daemon.** R22.39 holds for every service; a
  two-minute watchdog keeps the wake budget.

## Consequences

- The daemon cannot dim, lock or suspend by idleness until the compositor
  serves `ext-idle-notify-v1` on the connection it hands the daemon it
  starts (M22.71); until then it says so once and serves the brightness
  and the battery.
- It is not yet laid into an image: the desktop bundle and the person's
  units come with the desktop machine's block (M22.72), with a QEMU case
  of the idle phases and the lid; its texts are English until its
  catalogue does too.
- The critical battery's action is not the daemon's: the power service
  powers the machine off at 2 % without a session (M22.73), which must
  land before the laptop image ships; until then the notice at 2 % asks
  for power and promises no shutdown.
- The session bus is found at `DBUS_SESSION_BUS_ADDRESS`, else at `bus`
  in `XDG_RUNTIME_DIR` -- the convention of systemd's user manager and
  sd-bus, as the D-Bus Specification defines no default for it --, and
  nowhere else: the daemon guesses no path.
- Reversing it is one crate: the policy (`idle`, `state`) is pure and its
  inputs are each one module.

## Amended 2026-12-22: the empty battery's notice, now that it is true (roadmap M22.73)

The power service powers the machine off at 2 % on battery (decision 0202,
amended the same day), and says so while it does (`poweringOff`, from the
first empty reading of its 20-second hold until the machine is down, or
until a reading calls it off). The
daemon's `action` level is now that word of the service's and no charge
of its own: `ACTION` is gone, the levels it counts itself are low (20 %)
and critical (5 %). The empty battery's notice says GNOME's words again,
"This device is about to shutdown", which the service makes true; where
the service calls the power-off off -- power connected, or a reading
above 2 % -- the notice is replaced by the level's (critical, or low with
its charge), so that the screen never announces a power-off that is not
coming. The departure from GNOME's words in point 1 ("Connect power.
The battery is almost empty.") ends with it.

## Amended 2026-12-23: the connection taken as handed (the syscallsound block)

Point 2's taking by the number alone -- `take_inherited_number`, late in
the start, marking the descriptor close-on-exec under a lock -- could own
a descriptor a library had made at the number the variable names
(archreview-r20 H-2). The daemon now takes its connection through
`atomos_syscall::io::take_inherited` (decision 0125's amendment of this
day): on the process's one thread, only a socket the record of the
program's start holds at that number on the same file, owned as a
close-on-exec copy, the number handed closed and `WAYLAND_SOCKET`
removed, so that nothing else owns it twice. The rest of point 2 stands:
without a connection it serves the brightness and the battery and says
why nothing dims, and a number that names nothing handed ends its
start.

## Amended 2026-12-24: the sound (roadmap M22.19's sound, M22.12's volume; block quicksettings2)

The daemon is the session's one client of the person's sound server for
the desktop's parts that are no app: the quick settings' volume now, the
volume keys once they are ported (02-mediakeys, which calls the same
functions inside the daemon). The shell links no sound library and holds
no socket of the sound server's; it reads and writes the volume over the
session bus, as it does the brightness. This is point 6's reasoning for the
battery applied to sound: the alternative, the shell speaking to the sound
server itself, would give the session two clients of it beside the
Settings' -- the shell's and the daemon's for the keys, which must keep
working while a crashed top bar is started again -- and the top bar, the
most privileged component of the shell, a second protocol and a parser of
what the sound server sends.

1. **The protocol is decision 0241's**, `atomos-pulseaudio`, spoken to
   PipeWire's `PulseAudio` server at `pulse/native` in the person's runtime
   directory, where libpulse and the Settings find it; no libpipewire is
   linked (archreview-r17 R17-15). The connection is the daemon's own, a
   socket that never waits in the daemon's one `poll(2)`, the protocol
   itself without a socket (`sound::session`), so that what a server can
   make the daemon do is tested and fuzzed without one.
2. **The state is read whole and followed.** The daemon subscribes to the
   sinks, the sources, the server's defaults and the source outputs, and
   reads the state whole -- the defaults, the sinks, the sources, the
   recordings -- after each event, one reading at a time and one more after
   it however many events came meanwhile; a reading is published only once
   whole. The server acknowledges a change before it has taken it --
   PipeWire's sets the node's properties after its answer --, so each
   change the person made is held over the readings until one shows it, or
   for ten seconds at most, after which the server's word is shown: the
   slider is never pulled back by a reading older than the change. A
   change replaces the one held of its kind and direction, so that a
   slider dragged holds one change, not every step of the drag.
3. **Its interface** is the object `/de/ts13/atomos/SettingsDaemon/Sound`,
   interface `de.ts13.atomos.SettingsDaemon.Sound`: `OutputVolume`,
   `InputVolume` (`i`, read and write, the default device's level in
   percent of `PA_VOLUME_NORM`, 0 to 100, -1 where there is none or no
   server), `OutputMuted`, `InputMuted` (`b`, read and write), `Output`,
   `Input` (`s`, read and write, the default device's name), `Outputs`,
   `Inputs` (`a(ss)`, read, each device's name and description, a sink's
   monitor no input), `OutputHeadphones` (`b`, read) and `Recording`
   (`b`, read). A write is gnome-shell's (`js/ui/status/volume.js`): a
   level of nought mutes the device, any other unmutes it after its
   channels are set, their balance kept; unmuting a silent device raises it
   to a quarter first; a device chosen becomes the server's default, which
   WirePlumber keeps. The change is published before its answer, so that
   the caller hears the new value before its write ends. Refusals are
   `de.ts13.atomos.SettingsDaemon.Error.NoSoundServer`, `.NoDevice` and
   `.UnknownDevice`. None of it is privileged (R22.35): it does what any
   client of the person's own sound server may do.
4. **Idle means silent still.** With the server reached, every request
   answered and no change held, nothing of the sound wakes the daemon; its
   wait is bounded only while a request waits for its answer or a change is
   held -- ten seconds, decision 0217's -- and while the server is not
   reached, tried again after a minute, doubling up to a quarter of an
   hour, set back once a session lasted a minute. A server
   that ends a session that had read its state -- restarted, as a
   socket-activated one is at once -- is spoken to again at once, at most
   once a minute, so that a server that ends every session is tried at the
   doubling waits; one round reads at most 256 KiB of what the server sent,
   so that a server that never stops sending holds back none of the
   daemon's other work, and a request's deadline is judged after what came
   is read.

The input's slider shows while an application records, as upstream's does,
read from the sound server's source outputs; the top bar's microphone icon
is the privacy indicator's (07-privacyindicator, decision 0274 §7: one
source of "in use"), not this interface's.

## Amended 2026-12-24: the power service is followed by its socket, not by a timer (roadmap M12.50, D-20261223-0720-2)

The owner's rule of 2026-12-23 07:20, D-20261223-0720-2, takes every
makeshift out of what atomos ships, and the daemon's retry of the power
service was one: a minute's wait, doubled to a quarter of an hour, stood in
for socket activation. `atomos-power` is now socket-activated (roadmap
M12.50): systemd holds `/run/atomos-power/de.ts13.atomos.Power` from
`sockets.target` on and starts the service for a connection, so a connect
to the socket never fails for a service not yet started or started again
-- the connection waits in the socket's queue (systemd.socket(5)). Point
4's sentence "Where the service is not there, ends, answers an error or
ends the subscription, the daemon says so and asks again after a minute,
then at doubling intervals up to a quarter of an hour, set back only once
the service said its state" is replaced by this:

- **A connect that fails** -- no socket, or nobody listening on it, as
  once the socket unit failed -- finds no service to come. The daemon says
  so once, the battery is not known, and it asks no more.
- **A subscription that ends after it ran** -- its connection brought a
  state in a reply that continues; then the connection ended, a last
  reply, an error answered, a message it cannot read -- is the service
  stopped or started again. The daemon says so and subscribes again at
  once, a connect that has systemd start the service; the battery stays as
  it last said until the new state replaces it, so that a warning is not
  withdrawn and shown again for a restart.
- **A subscription that ends before it ran** -- the connection ended or
  failed under it, or its one reply was final -- is subscribed to once
  more: the service may have stopped between the connect and its first
  state. A second such in a row, or an error answered or a message it
  cannot read before it ran, is a service that cannot serve. The daemon
  says so once, the battery is not known, and it asks no more: a service
  that ends every subscription so, failing or not, is not asked as fast as
  the daemon turns. A failing service is bounded by its unit's `Restart=`
  and start limit: once the socket unit fails, the connect does, and the
  first case holds.

The daemon has no timer of its own for the service: `Pace` keeps the
panel's showing and the sound server's waits alone (the amendment above). What a battery not known means is unchanged: it warns of
nothing, a warning shown is withdrawn, and the policy is a machine's on
mains.

## Amended 2026-12-28: the sound's devices are the Settings' entries (roadmap M22.723; block soundnames)

Clarity round 3 (root D1) found one device shown two ways: the quick
settings listed the server's sinks by their raw descriptions ("Built-in
Audio Analog Stereo"), the Sound page each usable port of a device as an
entry of its own ("Headphones - Built-in Audio"), and the quick settings'
mute button drew the kind of device where Settings' draws the level. The
readers stay as decided -- this daemon for the shell, the Settings over
the protocol itself (decision 0241) --; what each shows of one device is
now made once:

1. **The entries are one function's.** The daemon reads the cards too (a
   fifth part of each reading, and the cards' events among those it
   subscribes to) and lists each direction's entries by
   `atomos_pulseaudio::choices`, the function the Sound page lists by: each
   device, or each of its usable ports where it has two or more, named by
   the desktop's one presentation of a sound device
   (`atomos-device-presentation`): the port alone on the machine's own
   card where no other entry shows it, else the port and the card, a
   device without a port or card by its own description.
2. **The interface** of point 3 changes so: `Outputs`, `Inputs` (`a(ss)`)
   are the entries, each its key -- the device's name, or with its port's
   after a unit separator -- and its name; `Output`, `Input` (`s`) the key
   of the entry the default device is on, and written, the entry of that
   key chosen: its port, where it is one the device has not chosen, then
   its device as the default (`gvc_mixer_control_change_output`, as the
   Sound page asks it). `OutputHeadphones` goes: its one reader, the quick
   settings' mute button, now draws the volume's level and muting as the
   Sound page does, and the headphones are named by their port. Nothing
   keeps the former properties (decision 0082).
3. **The name's rule is a hybrid, ratified.** The brief asked for KDE's
   rule, the port alone wherever it is unambiguous; the port stands alone
   only on the machine's own card, as a headset's port ("Analog Output",
   "Headphone") names a connector and not the device on the person's head.
   The coordinator ratified it on the block's review (2026-12-28). Two
   devices alike in card and port, as two of one headset, whose names the
   rule makes alike -- as GNOME and KDE show them, one name twice -- get
   a number behind the name, "Headset" and "Headset 2" (the coordinator's
   ruling on the block's second review, 2026-12-28): the first by the
   name alone, the others numbered in the order of their stable identity,
   the bus path their card is plugged into (`device.bus_path`) before the
   server's names, never of the list, so that every list -- the quick
   settings, the Sound page, the Sound Recorder and the Camera -- numbers
   them alike, and a device keeps its number while the twins before it in
   that order stay plugged; a number another device's own name holds is
   passed over.
4. **One act and one word for a volume's button.** At an unmuted nought
   both surfaces draw the lowest level's icon; the Sound page's button
   raised such a device to a quarter and was called "Unmute", the quick
   settings' muted it. Ruled the same day: both mute it and call the
   button "Mute" -- what pressing it does --, decided by one function,
   `atomos_device_presentation::sound::Press`, which the shell's model
   and the Sound page both ask. Unmuting is one act as well: a silent
   device unmuted is raised to a quarter (`Press::raised`, gnome-shell's
   `UNMUTE_DEFAULT_VOLUME`), by the daemon for the shell and by the Sound
   page for itself.

Laid on decision 0241's amendment of 2026-12-29 (cut 9): the daemon
speaks PipeWire's own protocol through `atomos-pipewire`, whose reading
holds the cards whole already, so point 1's fifth part falls away; the
entries are listed by the same rule on PipeWire's model,
`atomos_settingsd::sound::choices`, each card's description, form factor
and bus path (`device.bus-path`) read from its properties, and a port
chosen is written as the card's `Route`, as `pipewire-pulse` writes it
(`set_card_port`). The Sound page keeps `atomos_pulseaudio::choices` until
03-pipewirestream moves it; the two are held to one fixture, the desktop
testkit's, each by its own test.
