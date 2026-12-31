# media

## Summary

The machine's sound and media stack ([decision
0220](../decisions/0220-the-media-stack-is-a-module-of-its-own.md), roadmap
M22.21). Wherever a person's programs make sound -- a desktop session, or a
machine whose `hardware` names `audio` -- it installs the one sound stack,
PipeWire (rulebook R18.7, Q-593), with its session manager WirePlumber, its
PulseAudio and ALSA faces, and confines each of its services. With
a desktop session it adds GStreamer, the framework every app plays and
records through (R22.18), and, where the project consents to codecs under
patent pools (`proprietary: true`, Q-521), GStreamer's bad, ugly and libav
sets. Its players autoplug none of the decoders R22.18 refuses.

| Where | What it installs |
| --- | --- |
| A desktop session, or `hardware: [audio]` | `pipewire`, `wireplumber`, `pipewire-pulse`, `pipewire-alsa` |
| A desktop session | `gstreamer1.0-plugins-base`, `gstreamer1.0-plugins-good`, `gstreamer1.0-pipewire`, `gstreamer1.0-gtk4`, `libgtk-4-media-gstreamer` |
| A desktop session of a project with `proprietary: true` | `gstreamer1.0-plugins-bad`, `gstreamer1.0-plugins-ugly`, `gstreamer1.0-libav` |

The graphics card's own decoders, the VA-API drivers, are the graphics
categories' ([`drivers`](drivers.md)) under the same consent; GStreamer's
`va` plugin, in the bad set, decodes through them first.

Debian's good set carries libvpx's VP8 and VP9 decoders, and its bad set
`OpenH264`'s and libde265's, all of which R22.18 never plays through. With
a desktop session the module ranks each NONE in the person's service
manager's environment, `/etc/environment.d/61-atomos-media.conf`
(`GST_PLUGIN_FEATURE_RANK=vp8dec:NONE,vp9dec:NONE,openh264dec:NONE,libde265dec:NONE`),
which every app of the session reads; `decodebin3`, which `playbin3` and
`GstPlay` decode through, autoplugs no element of that rank. Their
encoders keep theirs. VP8 and VP9 then play through FFmpeg's or the
graphics card's decoders, with the consent; under `proprietary: false`
they do not play, nor does AV1, whose decoders are the bad set's -- AV1
without the consent is roadmap M22.146. atomos deletes no plugin from
Debian's packages; each app's own allow-list is M22.84's.

WirePlumber is told what the image has, in a fragment of the directory it
reads from the system's configuration,
`/etc/wireplumber/wireplumber.conf.d/60-atomos-media.conf`, beside the
package's own file: its main profile's `support.portal-permissionstore` and
`script.client.access-portal` are disabled on every machine -- the portal's
permission store is replaced by the one permission service (decision 0274),
so the module would ask a store no image has, and the script needs the
module; WirePlumber's own mixin for an instance without a person's session
bus, `mixin.systemwide-session`, turns off the same two -- and
`hardware.bluetooth` where the image
lays no Bluetooth plugin of PipeWire's (`libspa-0.2-bluetooth`, laid by the
[`drivers`](drivers.md) for a sound card and Bluetooth both), so that its
Bluetooth monitors, the MIDI server's among them, make no node they have no
plugin for (it said `can't create node` at warning at every start).

## Parameters

None of its own. It reads:

| Read from | What it decides |
| --- | --- |
| `desktop` | The sound stack and GStreamer |
| `hardware` | The sound stack, where it names `audio` |
| `proprietary` | GStreamer's bad, ugly and libav sets |

## Prerequisites

[`apt`](apt.md) installs the packages, after the [`memory`](memory.md)
module, which media needs on its machine ([`atomos module show
media`](../../manual/src/concepts/how-a-configuration-is-checked.md#modules-pulled-in)): WirePlumber, `pipewire-pulse` and GStreamer's plugins depend on
`libpam-systemd`, whose script must find the memory module's login profile
there. The module lays the drop-ins of
PipeWire's user units itself, with the unit module's writer for a person's
units ([`systemd-unit`](systemd-unit.md)), through
[`system-file`](system-file.md).

## Declared ports

None. PipeWire speaks on unix sockets in each person's runtime directory;
its network modules (RTP, AirPlay, ROC) are not loaded, and its services may
open no internet socket at all.

## Hardening

**PipeWire, WirePlumber and the PulseAudio server** are user units of each
person's own service manager, as Debian ships them, with Debian's own
restrictions (no new privileges, `@system-service`, no write-and-execute
memory). Each gets a drop-in,
`/usr/lib/systemd/user/<unit>.d/90-atomos-hardening.conf`
(the image's own user units' directory, decision 0239),
with what a person's service manager can lay on a unit that the service
lives with: a user namespace of its own (`PrivateUsers=yes`), the file
system read-only (`ProtectSystem=strict`), the person's runtime directory
included, but for the PulseAudio server's own directory in it, where its
socket is and it writes its process's id (`ReadWritePaths=%t/pulse`) --
PipeWire's sockets are its socket unit's, made by the person's manager, and
so are the files beside them it locks, `pipewire-0.lock` and
`pipewire-0-manager.lock`, which it cannot make in a read-only directory
but opens there to read and locks: a drop-in on `pipewire.socket` makes
them as the sockets are (`ExecStartPre=/usr/bin/touch`); WirePlumber only
connects -- the person's service manager's own socket
hidden from all three (`InaccessiblePaths=-%t/systemd`), the session's
kernel keyring out of reach (`KeyringMode=private`), the home read-only
(`ProtectHome=read-only`) and WirePlumber's state directory its one place to
write there (`StateDirectory=wireplumber`), a temporary directory and System
V's IPC of its own (`PrivateIPC=yes`), the kernel's tunables, modules, logs
and control groups out of reach, `@privileged` system calls refused, no
capability, `UMask=0077`, and the socket families each speaks: `AF_UNIX`
for PipeWire and its PulseAudio server, `AF_UNIX` and `AF_NETLINK` for
WirePlumber, which learns of devices from udev. PipeWire and its PulseAudio
server speak unix sockets alone, reached through the file system from any
network namespace, so each gets an empty network of its own
(`PrivateNetwork=yes`); WirePlumber does not, as udev's announcements reach
the host's network namespace alone. **Realtime scheduling is refused**,
by the units' realtime limit of 0, soft and hard (`LimitRTPRIO=0`): no
service takes it for itself. A process of the units is refused
`SCHED_FIFO`, `SCHED_RR` and `SCHED_DEADLINE`, with
`SCHED_RESET_ON_FORK` and without, by the kernel, and cannot raise the
limit again, holding no `CAP_SYS_RESOURCE`; a grant made for it from
outside still holds (decision 0253, below). The limit stands in the place
of the `RestrictRealtime=yes` every other confined unit has -- the same
wall, set by the kernel -- because that filter refused, and had the kernel
record, `module-rt`'s `SCHED_OTHER` with `SCHED_RESET_ON_FORK`, which is
no realtime policy, on every start; the limit refuses what nobody asks
(the coordinator's ruling of 2026-12-30 on denialsall's review; decision
0253's amendment of that day). The units are one list,
`atomos_config::media::REALTIME_LIMITED`, the reason beside it, which each
drop-in says; `media:sound/realtime_limited` claims the limit as a
person's service manager reads it, and the QEMU test of realtime
scheduling runs a probe as each unit's own program, which asks every
realtime policy. The units' exposure score rises by exactly that one check,
`RestrictRealtime=`: 1.5 to 1.6 for PipeWire and its PulseAudio server,
2.0 to 2.1 for WirePlumber (`systemd-analyze security`, measured by the
score's oracle).

**For people alone.** Every service manager reads the image's user
units, `/usr/lib/systemd/user`:
a person's, and a system account's too -- root's at an SSH login, and
`nobody`'s, which a session `runuser -l` opens for it starts, as the memory
module's login claims open theirs. Each drop-in therefore opens with
`ConditionUser=!@system` and `ConditionUser=!nobody`, which systemd joins
with "and", and so does a drop-in on each socket unit that starts a
service, `pipewire.socket` and `pipewire-pulse.socket`: a system
account's manager skips them, and a unit skipped for a condition is no
failure. `@system` is every id up to the system range's end, 999, root
and every service account included; `nobody`'s 65534 lies above it, and
systemd 257 does not count it a system account
(`src/basic/uid-classification.c`, `uid_is_system`), so it is named on
its own. Debian's PipeWire units hold off root alone
(`ConditionUser=!root`); without the second condition WirePlumber
started for `nobody` and failed on its state directory, under
`nobody`'s home, `/nonexistent`. The two kinds are one list,
`atomos_config::accounts::NO_PERSON`, which the drop-ins and the claims
read.

What a person's manager cannot lay is a device list or IP filters (both BPF
programs on the control group, which needs a privilege it lacks); the sound
cards are reached by the session's access lists, as any program of the
person's reaches them. `PrivateDevices=` is not laid: it would take the
sound cards away. Nor does a drop-in close the session's bus, whose socket
is in the runtime directory too, `%t/bus`: through it the person's service
manager still answers a service that asks it to start a unit, as it
answers any program of the person's, until the bus's own policy says
otherwise (the broker's, roadmap M22.37) -- the manager's own socket is
hidden, its bus name is not.

**Realtime scheduling is granted, not taken.** PipeWire asks for realtime
scheduling of its audio threads: from the person's `RLIMIT_RTPRIO` first,
then over the system bus on RTKit's interface. Debian's answer, the
`pipewire` group with a realtime priority limit of 95, hands that limit to
every program of every person in it, and is not taken. atomos has one
realtime mechanism, the caller-checked grant of R22.47, made by a program
of its own, `atomos-realtime` ([decision
0253](../decisions/0253-realtime-scheduling-is-granted-by-a-service-of-its-own.md),
which amends point 3 of decision 0220: not the login daemon). The desktop
module lays it with a desktop session; it answers on the interface
PipeWire already asks, RealtimeKit's, and gives `SCHED_RR` with
`SCHED_RESET_ON_FORK` within RTKit's bounds -- priority 20 at most, after
the caller set `RLIMIT_RTTIME` to at most 200 ms -- to a thread of the
caller's own, and only to `pipewire.service` and `pipewire-pulse.service`
of the session in front of a seat, two threads at most
([measurement
0188](../measurements/0188-the-realtime-threads-the-sound-server-holds.md)).
No RTKit daemon and no polkit. Without a desktop session nothing grants
it, and PipeWire's threads run at an ordinary priority, its quantum the
margin against a missed period.

**Asked, never tried by itself.** PipeWire's `module-rt` would first try
to take realtime scheduling itself -- `pthread_setschedparam` to
`SCHED_FIFO|SCHED_RESET_ON_FORK` under the person's `RLIMIT_RTPRIO` --,
which the sound units' realtime limit refuses on every start. So each
configuration of PipeWire's that loads `module-rt` carries a drop-in,
`62-atomos-realtime.conf`, with the module's `rlimits.enabled` off
(`module.rt.args`, which `module-rt` merges over the arguments its
configuration gives it; PipeWire 1.4.2's `module-rt.c`) and its
`nice.level` at 20, the module's "do not change": the server
(`pipewire.conf.d`), its PulseAudio server (`pipewire-pulse.conf.d`) and
every client of PipeWire's own -- an app that opens a stream through
PipeWire, its ALSA device or GStreamer -- (`client.conf.d`). Off, the
module raises no limit, tries nothing itself, and asks RealtimeKit's
interface from the start, where `atomos-realtime` grants the sound
server's data threads; and it asks no raised nice level, which
`atomos-realtime` never grants -- the configurations ask `nice.level =
-11`. The three drop-ins are written in one place, from
`atomos_config::media::REALTIME_ASKED_BY` and `REALTIME_ASKED`, and
claimed as `pw-config` merges them, each setting of each:
`media:sound/realtime_asked/<configuration>` and
`media:sound/nice_unasked/<configuration>` (the coordinator's rulings of
2026-12-29 and 2026-12-30 on denialsall's review).

WirePlumber loads `module-rt` through its own reader of its
configuration, which a section of `wireplumber.conf.d` did not reach (a
desktop boot of 2026-12-30), and no drop-in of its says otherwise: it
still tries `SCHED_FIFO` itself, which its realtime limit of 0 has the
kernel refuse without a record, and asks its nice level raised, which
`atomos-realtime` refuses on the bus and says once a start.

### What starts them

Debian's scripts enable PipeWire's units for every person as the packages
are installed (`systemctl --global enable`: links under
`/etc/systemd/user`), and its filter chain too. The package facility takes
every such link back after the install, as it takes back a system unit's
(Q-398), and this module enables the five it runs itself, through the unit
builder (`systemd::enable_for_people`), so each is in the image's record
of units -- its link beside the unit under `/usr/lib/systemd/user`, as
everything an image lays for a person's manager is (decision 0219):
`pipewire.socket` and `pipewire-pulse.socket` with `sockets.target`, `pipewire.service` and `pipewire-pulse.service` with
`default.target`, `wireplumber.service` with `pipewire.service`, as
Debian's own `[Install]` sections say. `filter-chain.service`, which
nothing here confines or configures, stays disabled (archreview-r16 R16-5,
its review's fix round).

## Cut to atomos

**Checked:** 2026-12-21

What was read:

- Debian 13's `pipewire` 1.4.2-1 and `wireplumber` 0.5.8-2: their units as
  they ship them (the fixtures in `crates/atomos-modules/tests/fixtures/units/`),
  the `pipewire` group's limits in `/etc/security/limits.d/25-pw-rlimits.conf`,
  and their dependencies;
- [`systemd.exec`](https://www.freedesktop.org/software/systemd/man/latest/systemd.exec.html),
  for which directive a user manager can apply (a mount, network and IPC
  namespace inside a user namespace of its own; no BPF device or IP lists);
- PipeWire's [module-rt](https://docs.pipewire.org/page_module_rt.html):
  realtime through `RLIMIT_RTPRIO` first and RTKit's interface after,
  and RTKit's interface alone with `rlimits.enabled` off, as every
  configuration of the image has it (`module.rt.args`);
- [RTKit's README](https://gitlab.freedesktop.org/pipewire/rtkit/-/blob/master/README):
  the bounds of a grant (priority 20 at most, `RLIMIT_RTTIME` required),
  which the login daemon's keeps;
- GStreamer's [`GST_PLUGIN_FEATURE_RANK`](https://gstreamer.freedesktop.org/documentation/gstreamer/running.html),
  and that `decodebin3` autoplugs no feature ranked NONE.

**The graph's clock, and silence that costs nothing** (roadmap M22.86,
D-20261224-0540, [measurement
0447](../measurements/0447-the-sound-graph-s-clock-and-silence.md)).
PipeWire 1.4.2 runs its graph in cycles of one quantum: each cycle wakes
its data loop, and the card is fed a quantum at a time. The media module
writes `/etc/pipewire/pipewire.conf.d/61-atomos-clock.conf`, merged into
`pipewire.conf`'s `context.properties`:

| Setting | Value | Why |
| --- | --- | --- |
| `default.clock.rate` | 48000 | The rate every card is opened at, and the one desktop and video sound is made at; a stream at another rate is resampled by PipeWire |
| `default.clock.allowed-rates` | `[ 48000 ]` | The card is never let follow a stream's rate: a card that follows is stopped and set up again at each change of rate -- measured between a 44.1 kHz stream and a 48 kHz one, two runs of the card's stream where the one rate keeps one -- what it held dropped and started anew from silence; some drivers and Bluetooth's links do not follow at all, which is why `pipewire.conf(5)` leaves the list at the one rate |
| `default.clock.quantum` | 1024 | The quantum where no client asks for another, 21.3 ms: at most some 47 cycles a second, each a wakeup of PipeWire's data loop -- the graph's cycles, not a cap on PipeWire's process, whose main thread, answering the clients, wakes about as often again while one plays. A client that asks for less -- a call, a game -- is given its own while it plays, down to PipeWire's floor, `default.clock.min-quantum`: 32 on hardware, 1024 on a virtual machine, where PipeWire's own configuration raises it (its rule on `cpu.vm.name`), which atomos leaves as it is; one that asks for more, as `pw-play`'s 100 ms does, up to its ceiling of 2048 |

Each value is PipeWire 1.4.2's own default, written down so that the
graph keeps it whatever a later PipeWire's defaults are (the one built by
atomos, 1.6.12, roadmap M24.23), and claimed: the claims read it as
PipeWire reads its configuration, every drop-in merged. And it writes
`/etc/wireplumber/wireplumber.conf.d/61-atomos-silence.conf`, appended to
WirePlumber's `monitor.alsa.rules`: every card's node is suspended after 5 s
with nothing playing or recording through it
(`session.suspend-timeout-seconds`, WirePlumber's own default too) -- its
stream is closed, and from then on no thread of PipeWire, WirePlumber or the
PulseAudio server is woken at all while the machine is silent. 0 would keep
each card open and PipeWire waking every quantum for as long as the machine
runs.

What was decided: the drop-ins above. Debian's user units score 6.9
(PipeWire and its PulseAudio server) and 7.6 (WirePlumber) in
`systemd-analyze security`; confined, 1.5 (the two with a network of
their own) and 2.0 (WirePlumber), under the ceiling of 2.5. The scores,
what the kernel holds each process to, and sound played and recorded through
a card under them, are [measurement
0157](../measurements/0157-the-media-stack-s-closure-and-confinement.md).

Not taken: PipeWire's network modules, a device list for the user units
(no privilege for it), the `pipewire` group's limits, RTKit with polkit (a
second realtime mechanism beside `atomos-realtime`'s), and deleting libvpx's
plugin from Debian's good set (atomos only adds; the rank keeps it from
playing).

## Tests

`crates/atomos-modules/tests/media.rs`, planned and run against a sandbox
that records what it is asked: nothing without sound, the sound stack alone
for a sound card, GStreamer with a desktop session and its consented sets
with `proprietary: true` alone, each drop-in as described (PipeWire's
socket unit's among them), the decoders
R22.18 refuses ranked NONE with a desktop session and the file absent
without one, WirePlumber's fragment for a sound card alone, with Bluetooth
and for a desktop session, and the step pointing at the line that brought
the stack.
`crates/atomos-config/tests/expectations/media.rs` holds the claims: each
pointed at the line that brought it -- the desktop session's, the sound
card's, the consent's for the consented plugins.
`crates/atomos-modules/tests/hardened.rs`'s oracle
`systemd_analyze_scores_the_sound_stack_s_services_under_their_ceilings`
scores each unit as Debian ships it (over the ceiling) and confined (under
it). `crates/atomos-modules/tests/media_packages.rs`'s oracles ask Debian's
own index that every name is a package, that the free set's closure holds
nothing the consent's guard refuses, and that the closure holds neither
RTKit nor polkit; they say its size, which is never gated (the owner,
2026-12-22).

| Claim | Level | What is asked | What it proves |
| --- | --- | --- | --- |
| `media:sound/starts_for_a_person` | L1 | The link `/usr/lib/systemd/user/sockets.target.wants/pipewire.socket` exists, to PipeWire's socket | The sound server starts for each person who logs in: this module's decision, placed by the unit builder |
| `media:sound/confined/<unit>` | L3 | `systemd-analyze security --offline=true --user --threshold=25 <unit>`, for `pipewire.service`, `wireplumber.service` and `pipewire-pulse.service`, with a runtime directory made for the claim and removed after -- a person's manager looks one up, and the daemon that asks is nobody's session | Each sound service, as a person's service manager reads it with its drop-in, is under its ceiling, 2.5. The breaker moves the drop-in aside, and Debian's unit alone scores over it |
| `media:sound/not_for_system_accounts/<account>` | L3 | For `daemon` (base-passwd's, id 1: `@system`) and `nobody` (65534), each in a session `runuser -l` opens for it: its own service manager comes up (`systemctl --user is-system-running --wait`, asked again for up to 20 s until its socket is there) as `running`, no unit of it failed, and `ActiveState` of `pipewire.service`, `wireplumber.service`, `pipewire-pulse.service`, `pipewire.socket` and `pipewire-pulse.socket` is `inactive` | No system account runs the sound stack, and nothing of it fails there: each condition proven on its own. The breaker takes that account's `ConditionUser=` line out of every drop-in, keeping each file aside in `/run`, and stops the account's service manager, so that its next session's -- which the session's scope wants -- reads them anew: PipeWire runs for the account. The mender puts each file back and stops the manager again |
| `media:sound/clock/<setting>` | L3 | `pw-config --no-colors --name pipewire.conf merge context.properties` -- PipeWire's own reader of its configuration, every drop-in merged as the server merges them -- says `"default.clock.rate": 48000` (`rate`), `"default.clock.allowed-rates": [ 48000 ]` (`allowed_rates`) and `"default.clock.quantum": 1024` (`quantum`) | The graph's clock is the media module's, as PipeWire reads it. The breaker moves the drop-in aside: PipeWire's own configuration writes none of the three, and each claim fails |
| `media:sound/realtime_asked/<configuration>`, `media:sound/nice_unasked/<configuration>` | L3 | `pw-config --no-colors --name <configuration>.conf merge module.rt.args`, for `pipewire`, `pipewire-pulse` and `client`, says `"rlimits.enabled": false` (`realtime_asked`) and `"nice.level": 20` (`nice_unasked`) | Each configuration of PipeWire's that loads `module-rt` asks realtime of RealtimeKit's interface alone and no raised nice level, as PipeWire reads it. The breaker moves the configuration's drop-in aside: its own `module-rt` arguments |
| `media:sound/realtime_limited` | L3 | In a session `runuser -l` opens for `nobody`, its own service manager up as `media:sound/not_for_system_accounts/*` asks it: `systemctl --user show -p LimitRTPRIO -p LimitRTPRIOSoft` of `pipewire.service`, `wireplumber.service` and `pipewire-pulse.service` says `LimitRTPRIO=0` and `LimitRTPRIOSoft=0` | Each sound unit runs under a realtime limit of 0, soft and hard, as the service manager that starts it reads it and sets it on its process (decision 0253, amended 2026-12-30). The breaker has PipeWire's drop-in say `LimitRTPRIO=1` and stops `nobody`'s manager, so that the next session's reads it anew |
| `media:sound/suspended_after_silence` | L1 | `/etc/wireplumber/wireplumber.conf.d/61-atomos-silence.conf` holds `session.suspend-timeout-seconds = 5` | WirePlumber is given the seconds of silence after which it suspends a card's node; that it does so, and that nothing wakes after, is the QEMU test's. The breaker moves the file aside |
| `media:gstreamer/<plugin>` | L2 | The plugin's file under `/usr/lib/x86_64-linux-gnu/gstreamer-1.0` is a file: `playback` (playbin3), `pipewire`, `gtk4` -- and with the consent `va` and `libav` | GStreamer has what plays: the player's elements, the sink into PipeWire and GTK's paintable sink, and the decoders. The breaker moves the file aside |

QEMU (`crates/atomos-cli/tests/qemu/desktop_session.rs`,
`a_desktop_session_plays_and_records_sound_through_its_card`): a desktop
session on its test machine's hardware with an Intel HD Audio card,
its configuration naming `hardware: [audio]`;
the person, in no group that reaches a sound card, has the card by her
session on the seat; the card was set to its initial state as it appeared
by the [drivers](drivers.md#sound-cards-set-to-their-initial-state-as-they-appear)
module's rule alone, as udev reads it; from an idle graph she plays a tone through PipeWire
to the card's sink -- the kernel's playback stream opens, runs and
advances, and the sink's monitor carries the tone at its frequency -- and
records from the card's source -- the kernel's capture stream runs,
waited for, and advances, and the file holds the card's frames, at least
one period; an underrun between the reads, and how much of the time
recorded the file holds, are said and not failed, as the recorder runs at
an ordinary priority (no missed period is M22.86's); each service's confinement is the one systemd
applied, scored live under its ceiling, and the one the kernel holds its
process to -- no new privileges, a system call filter, no capability, a
user namespace mapping the person alone, a read-only root and runtime
directory (the PulseAudio server's own directory writable to it alone),
the person's manager's socket hidden, PipeWire's locks made by its socket
unit, IPC and (but for WirePlumber)
network namespaces of its own, no thread at a realtime policy but the
`SCHED_RR` `atomos-realtime` grants PipeWire's data loops -- with
nothing in its journal, read by root, that the confinement refused; the
session's environment ranks the refused decoders NONE, as the person's
manager holds it; and PipeWire killed by `SIGKILL` comes back as a new process, and
the tone plays again.

QEMU (`crates/atomos-cli/tests/qemu/desktop_session.rs`,
`a_desktop_session_s_sound_keeps_its_clock_and_wakes_for_no_silence`,
measurement 0447), on the same machine with an Intel HD Audio card: PipeWire's
configuration holds the clock's drop-in, and its `settings` say the rate,
the one allowed rate and the default quantum; the card's node carries
WirePlumber's 5 s; a player asking for 256 frames is given at most 256 or
the graph's floor, whichever is higher -- 1024 on the test machine, a
virtual one -- one asking for 1024 at most 1024, and `pw-play`'s own ask at least the
default, each stream running on the card at 48 kHz as `pw-top` reads the
card's node, PipeWire's data loop woken no more than once a cycle -- at the
quantum the player is given, or the default's where that is smaller -- and
the wakeups of its other threads and the card's xruns said beside it; a 44.1 kHz stream and a 48 kHz one played back to back reach the
card at 48 kHz alone; and once the last stream ended the card's node is
suspended no sooner than 5 s after, its stream closed, and over the 10 s
after no thread of PipeWire, WirePlumber or the PulseAudio server is woken,
as the kernel counts each thread's switches. Whether a stream at 256 frames
plays ten minutes under load without an xrun is a speed bound a QEMU guest
cannot hold: its xruns there are said, and the bound is the test laptop's
(measurement 0447), to be held there by 03-soundclocklaptop under a load of
the test world's own. What is no time bound was measured on the test laptop
too (measurement 0447), with a PipeWire and a WirePlumber of the
measurement's own reading exactly these two drop-ins: the graph's floor 32,
a player asking for 256 frames given 256 -- the data loop woken 187.5 times
a second, once a cycle -- and no xrun over 60 s of it, and the silence
waking nothing. The ignored `a_card_following_each_stream_s_rate_measured`
takes measurement 0447's comparison again: the same two streams with the
card let follow each stream's rate, and as shipped.

## Pitfalls

**A sound card is reached through the person's session.** The cards'
devices are the person's by logind's access lists while their session is
in front; a program run outside any seat -- a login over SSH -- reaches
none, and PipeWire there offers only a dummy output. The desktop's
session runs on the seat where the machine has a screen: on one without,
measured in QEMU, no session of the person's is in front, and the card
stays closed to her (measurement 0157).

**The `pipewire` group is not for people.** Putting a person in it gives
every program of theirs a realtime priority of 95. Realtime for PipeWire
comes through `atomos-realtime`'s grant (decision 0253).

**`proprietary: false` takes GStreamer's bad set with it.** Debian's
`gstreamer1.0-plugins-bad` depends on x265, OpenH264, FAAD2, libde265 and
VisualOn's AAC encoder, so the consent's guard would refuse it; without it
there is no VA-API decoding through GStreamer and no MP3 muxing for the
Sound Recorder.

**A second sound server is not the way.** A project that adds PulseAudio or
JACK beside PipeWire through its own package list breaks the one sound
stack (R18.7). No check refuses or warns of it yet: `validate` doing so, as
the risk analysis decides, is roadmap M22.147. PipeWire's own layers,
`pipewire-pulse` and `pipewire-alsa`, serve programs written for them.

## Example

A machine with a sound card and no desktop -- the sound stack alone:

```yaml
# appliance.atomos.yaml
hardware: [audio]
```

A machine with a desktop session -- the sound stack, GStreamer, and with the
project's `proprietary: true` the consented sets:

```yaml
# workstation.atomos.yaml
users:
  - name: ben
    service: false
    shell: /bin/bash
desktop:
  users: [ben]
hardware: [intel_graphics, audio]
```

## See also

- [`desktop`](desktop.md) -- the session whose apps play through it
- [`drivers`](drivers.md) -- the sound card's firmware and routing, and the
  graphics card's VA-API drivers
- [Decision 0118](../decisions/0118-one-consent-for-everything-proprietary.md)
  -- the consent the codecs follow
