# media

## Summary

The machine's sound and media stack ([decision
0220](../decisions/0220-the-media-stack-is-a-module-of-its-own.md), roadmap
M22.21). Wherever a person's programs make sound -- a desktop session, or a
machine whose `hardware` names `audio` -- it installs the one sound stack,
PipeWire (rulebook R18.7, Q-593), with its PulseAudio and ALSA faces, and
confines each of its services. With
a desktop session it adds GStreamer, the framework every app plays and
records through (R22.18), with GStreamer's bad, ugly and libav sets, the
codecs under patent pools among them, which every image with a desktop
session carries ([decision
0118](../decisions/0118-one-consent-for-everything-proprietary.md) as
amended; the owner, 2026-12-29). Its players autoplug none of the decoders R22.18 refuses.

| Where | What it installs |
| --- | --- |
| A desktop session, or `hardware: [audio]` | `pipewire`, `pipewire-pulse`, `pipewire-alsa` |
| A desktop session | `gstreamer1.0-plugins-base`, `gstreamer1.0-plugins-good`, `gstreamer1.0-plugins-bad`, `gstreamer1.0-plugins-ugly`, `gstreamer1.0-libav`, `gstreamer1.0-pipewire`, `gstreamer1.0-gtk4`, `libgtk-4-media-gstreamer` |

The graphics card's own decoders, the VA-API drivers, are the graphics
categories' ([`drivers`](drivers.md)); GStreamer's
`va` plugin, in the bad set, decodes through them first.

Debian's good set carries libvpx's VP8 and VP9 decoders, and its bad set
`OpenH264`'s and libde265's, all of which R22.18 never plays through. With
a desktop session each is ranked NONE in the session's environment
(`GST_PLUGIN_FEATURE_RANK=vp8dec:NONE,vp9dec:NONE,openh264dec:NONE,libde265dec:NONE`,
`atomos_modules::media::decoder_ranks`), the one list every unit of the
session is written with (`atomos_program_manifest::SessionEnvironment`, the
desktop module's), so every app of the session reads it; `decodebin3`, which `playbin3` and
`GstPlay` decode through, autoplugs no element of that rank. Their
encoders keep theirs. VP8 and VP9 then play through FFmpeg's or the
graphics card's decoders, and AV1 through the bad set's. atomos deletes no
plugin from Debian's packages; each app's own allow-list is M22.84's.

### The session's policy: atomos-media-policy, not WirePlumber

No image carries WirePlumber, its configuration or its Lua: PipeWire stays,
controlled by atomos's own policy in Rust (D-20261229-1411; [decision
0332's amendment of
2026-12-29](../decisions/0332-atomos-pipewire-the-one-native-protocol-client.md),
which says who does what and is not repeated here). The boundary, in
short: PipeWire's daemon is the one way to every device; `atomos-pipewire`
is the one client of its protocol; `atomos-media-policy` hosts the sound
cards and decides profiles, routes, volumes, defaults and where each stream
goes. It also has each camera made a node in the daemon, as WirePlumber's
V4L2 monitor did: a video device the kernel has and udev's database says
captures (`ID_V4L_CAPABILITIES`), while the person may open its file and
the session is at its seat's screen, becomes one node of SPA's V4L2 source
through the daemon's `spa-node-factory`, named `v4l2_input.<place>` as
WirePlumber names it (REQ-MEDIAPOLICY-16, REQ-MEDIAPOLICY-19). The plugin
runs in the daemon; the policy opens no video device, so its walls name
none.

The policy is a unit of the system's manager in the person's session
slice (D-20261223-0720-3, D-20261223-0822), one more of the sound stack's
units below (**Hardening**), one for every person the
machine's file declares wherever there is sound -- a desktop's, or a
machine's whose hardware names a sound card and which has no desktop (the
coordinator's ruling 2 of 2026-12-29; REQ-MEDIAPOLICY-20) -- and none for a
service account. This module lays it, the [`desktop`](desktop.md) module
none of its own: `atomos-media-policy@<uid>.service`, run as the person, a
client of the person's PipeWire -- started with it and bound to it
(`pipewire@<uid>.service`, itself started with the person's first login of
any kind), whatever session the person opens. `Type=notify`: ready once every card
there is hosted, so that the session's programs find the sinks. Its walls
([decision
0323](../decisions/0323-one-description-per-program-on-systemd.md)): the machine's
network namespace with local sockets and netlink alone (`AF_UNIX
AF_NETLINK`) -- the kernel's announcements of its cards reach no namespace
of its own --, the sound cards its one device (`DeviceAllow=char-alsa rw`;
the files are the person's by logind's access lists at the seat), the
person's runtime directory bound in below its own
(`BindPaths=/run/user/<uid>:/run/atomos-media-policy-<uid>/runtime`, told
by `XDG_RUNTIME_DIR`, the shell parts' way), through which it reaches the
daemon's manager socket `pipewire-0-manager`, the system bus for logind,
and the person's choices in their home, `~/.local/state/atomos-media-policy`,
made theirs and closed at boot by their places unit
(`atomos-session-places-<person>.service`, the [`storage`](storage.md)
module's, which makes that place alone for a person of no desktop) and
bound in below its own runtime directory (`XDG_STATE_HOME`), as the
compositor's state is (decision 0361: one way, the person's own) -- kept
with the home, never in `/var/lib`, which a machine without a pool loses at
every start; read-only everywhere else, SPA's plugins among it, which it
loads from their fixed place. Its own `AppArmor` profile, compiled from
its manifest and its trace, is enforced (the coordinator's ruling
D-20261230-0038-3: a new unit brings its own profile): loaded by the one
loader of every enforced profile of the machine,
`atomos-apparmor-profiles.service` (D-20261230-1133), which the unit wants
and starts after, so that it never runs unconfined; the person's
places it is shown lie beneath its own runtime directory, which the profile
grants it as its own. Its program is shipped beside the command
line, not with the Desktop, as this module runs it. It waits in atomos's
one event loop (`atomos-event-loop`, decision 0149) on all it hears -- the
daemon, the system bus, the kernel's announcements, SPA's loop of the
cards -- and on the devices' files, `/dev/snd` and the video devices'
directory, through the loop's one watch of the file system (`FileWatch`):
no wait and no inotify instance of its own.

**Which session hears the cards.** The policy takes the cards while the
person's session is at the seat's screen, by logind's word, as a desktop
session's is: the user's `Display` session and its `Active`, and logind's
access lists (`uaccess`) on the cards' devices. A console session -- a
login on a virtual console, `login`'s PAM service registering it with
`pam_systemd` -- is a session of the class `user` on `seat0`, and logind
elects it the user's `Display` as it elects a graphical one, a graphical
session ranked above it and a session of the same type kept once elected
(`user_elect_display`, systemd 257): a person logged in over SSH first
keeps that session as her `Display`. A session with no seat is always
`Active` to logind, so the access lists decide then: logind gives them to
the active session at the seat, whatever its type, and takes them from it
when its console leaves the screen -- a login over SSH alone hosts no card.
The QEMU claim
`a_person_s_console_session_at_the_seat_of_a_machine_with_no_desktop_plays_through_the_card`
holds this on a machine with a sound card and no desktop: the card not the
person's with her SSH logins alone, hers once her console session is at
the seat, hosted, and a stream played.

**Away from the screen, nothing records.** When the person's session
leaves the seat's screen -- another session switched to, the greeter
shown -- the policy takes away every node of a card's that records, which
closes the card's capture device in the person's daemon, takes down every
link into a stream that records -- from a microphone, from a sink's
monitor, or of video --, whoever made it, and lets go of the cameras; until
the session is back it makes none of them again and hosts no card or camera
newly there (REQ-MEDIAPOLICY-23). logind's access lists alone would not do
it: logind takes them as the session leaves, but a device already open
stays open. What plays plays on: the card stays hosted with its nodes of
playback, so music at a switch is heard on; the access lists logind takes
first, before it says the session left, the policy reads as the switch
they are and asks logind, so it does not let go of the card for them. Once
the session is back, each node that records is made anew and each
recording stream linked where it is to go; each step is said in the
journal (`media-policy-capture-closed`, `media-policy-capture-opened`).

**The first volume.** A route of a card the person's choices keep no
volume of is set to 40 per cent on the cubic scale (`0.064` on the linear
scale of `channelVolumes`) for output and whole for input
(REQ-MEDIAPOLICY-17): a fresh home hears a normal volume, never what the
card's mixer held; a value of atomos's own, which the laptop round
confirms. The QEMU claim moves the card's mixer to its full volume before
the policy hosts the card, and finds the route at its first volume, kept as
no choice.

**A restart of the policy.** The cards' nodes and their links linger in
the daemon while the policy is ended and started again, and the new
process knows them by their names (REQ-MEDIAPOLICY-18): it links streams
to them and hosts their card only once the daemon has closed their device
-- ACP probes each profile's PCMs as it opens a card, and finds a PCM a
lingering node holds busy and the profile none --, making them anew in
their place, with the device it exported then. A listener
recording a playing sink through a `SIGABRT` of the policy hears no run of
silence of a millisecond, its recording short of the graph's clock by no
more than two quanta beyond what it is short over the same readings with no
restart, and the card's kernel stream is never started anew.

**Every client of the programs' socket is whole at once.** The daemon's
`module-access` is in its legacy mode -- Debian's `pipewire.conf` sets no
`access.socket` -- and the policy grants no client anything: a client of
`pipewire-0` is `unrestricted` as it connects, never held for a manager's
grant, which the socket mode with `pipewire-0 = "default"` would do with
no manager granting. No account of an app's exists yet, so no rule by uid
is needed (REQ-MEDIAPOLICY-21; QEMU claim
`a_client_on_the_programs_socket_plays_with_no_manager_granting_it`).

**Its memory.** The policy holds 4,741 to 4,761 KiB of proportional set
size with a card hosted, at rest or playing (WirePlumber held 8.9 MiB on
the same desktop): held to 10 MiB (REQ-MEDIAPOLICY-22), the margin of every
regression budget of the desktop's memory, and counted in WirePlumber's
former place among the person's processes of `memory-budgets.tsv`.

It suspends a card's node itself after 5 s with nothing playing or
recording through it (`atomos_media_policy::idle`), a rule compiled into
it and written in no file.

**The session's defaults are the daemon's own.** PipeWire's
`pipewire.conf` leaves the `default` metadata -- the person's chosen
default sink and source, and the effective ones -- to the session manager,
its entry in `context.objects` commented out. The module writes
`/etc/pipewire/pipewire.conf.d/62-atomos-metadata.conf`, appended to that
list: `{ factory = metadata args = { metadata.name = default } }`, so the
daemon makes the object as it starts, the policy binds it and writes into
it, and it outlasts a restart of the policy. The other modules the policy
asks of the daemon -- `module-client-device`, `module-adapter`,
`module-link-factory`, `module-metadata` and `module-access` -- are loaded
by PipeWire's own `context.modules`, which the module leaves as it is.

**Known limits.** No program hosts PipeWire's Bluetooth plugin, laid by
the [`drivers`](drivers.md) for a sound card and Bluetooth both:
Bluetooth's sound devices are roadmap M22.20's.

## Parameters

None of its own. It reads:

| Read from | What it decides |
| --- | --- |
| `desktop` | The sound stack and GStreamer |
| `hardware` | The sound stack, where it names `audio` |

## Prerequisites

[`apt`](apt.md) installs the packages, after the [`memory`](memory.md)
module, which media needs on its machine ([`atomos module show
media`](../../manual/src/concepts/how-a-configuration-is-checked.md#modules-pulled-in)): `pipewire-pulse` and GStreamer's plugins depend on
`libpam-systemd`, whose script must find the memory module's login profile
there. The module writes each person's units of the sound stack itself,
with the unit module's writer ([`systemd-unit`](systemd-unit.md)).

## Declared ports

None. PipeWire speaks on unix sockets in each person's runtime directory;
its network modules (RTP, AirPlay, ROC) are not loaded, and its services may
open no internet socket at all.

## Hardening

**PipeWire, the session's policy and the PulseAudio server run for each
person as units of the system's service manager** (D-20261223-0720-3,
D-20261223-0822; roadmap M22.238): `pipewire@<uid>.service`,
`atomos-media-policy@<uid>.service` and `pipewire-pulse@<uid>.service`,
each the person's instance of its session service
(`atomos_peer::unit::SessionService`, each name checked as the build
compiles it: `atomos_peer::unit::{PIPEWIRE, MEDIA_POLICY, PIPEWIRE_PULSE}`,
the one name of each that the media module's units and the realtime
grant's callers take),
written by the media module through the one unit writer for every person
the configuration declares (`atomos_config::media::sound_persons`). Each
runs as the person (`User=`) in the person's root-owned session slice,
`user-<uid>-session.slice` (`Slice=`), whose groups no process of the
person's can join; it starts with the person's first login of any kind --
`user-runtime-dir@<uid>.service`, which logind starts for it, wants it --
and stops with the last, before the runtime directory goes (`BindsTo=`,
`After=`); the policy and the PulseAudio server start after PipeWire and
stop with it; each is started again whenever its process ends, a crash
or a clean exit -- the person's own `pkill pipewire`, the usual first
remedy for broken sound, which PipeWire answers by exiting 0
(`Restart=always`): with no socket unit left to start it at the next
client and no `systemctl restart` of a unit of the system's for the
person, nothing else would. A stop of the unit -- her last login's end,
passed on through `BindsTo=` -- is a stop, and starts nothing again.
Each starts after the person's own manager, whose socket the person's
bus is until the bus leaves it, and the desktop's session unit after the
PulseAudio server, so that it is started before any app. None says when
it is up but the policy, which says so once every card is hosted
(`Type=notify`) -- upstream's units are `Type=simple`, and PipeWire 1.4.2
sent no `READY=1` as `Type=notify` -- so PipeWire's two are up once their
program was executed (`Type=exec`), and the order is of the server's execution, not
of its socket. What an app's sound rests on is a margin, measured on the
booted desktop and held by the QEMU test: the socket is bound 140 to
250 ms after the server's execution, some 600 to 700 ms before the
shell's first part starts and a second before the first app ([measurement
0232](../measurements/0232-a-device-provider-against-a-socket-started-sound-server.md),
amended 2026-12-27). Each is told the session's
environment (`Environment=`, `atomos_program_manifest::SessionEnvironment`),
as every unit of a person's session is.

Each carries the baseline every unit of atomos's carries (§12): the file
system read-only, the home hidden, no capability, `@system-service` and no
write-and-execute memory, realtime scheduling refused to its own calls --
for PipeWire's two by their realtime limit of 0, soft and hard
(`LimitRTPRIO=0`), in place of the baseline's `RestrictRealtime=yes`, as
below; the policy, which loads no `module-rt`, keeps the filter --, a
device list -- `char-alsa` and `char-video4linux` for PipeWire, which
opens the sound cards and the cameras, `char-alsa` alone for the policy,
the person's by the seat's access lists; none for the PulseAudio server --
and what it
sees of the person's own (`atomos_program_manifest::PersonsOwn`): their
runtime directory, bound at `/run/<unit>/runtime` and named by
`XDG_RUNTIME_DIR`, where PipeWire makes `pipewire-0` and
`pipewire-0-manager` and the locks beside them, and the PulseAudio server
`pulse/native`, as upstream's do; and, for the policy, the person's
choices in their home, `~/.local/state/atomos-media-policy` (`XDG_STATE_HOME`,
`atomos_programs::SOUND_HOME_PLACES`), which the storage module makes the
person's before the first login. PipeWire and its PulseAudio server speak
unix sockets alone and get an empty network of their own
(`PrivateNetwork=yes`); the policy hears the kernel's announcements of
its cards in the machine's network namespace (`AF_NETLINK`, and `AF_UNIX` for the bus and
PipeWire's socket), and, where the image lays PipeWire's Bluetooth plugin,
opens Bluetooth's sockets (`AF_BLUETOOTH`): its Bluetooth monitor makes the
plugin's enumerator in its own process, whose headset backend listens on a
controller's audio channel (SCO). Beside the baseline, each keeps the walls the same
program had as a unit of the person's own manager (archreview-r129
R129-2): System V's IPC and POSIX message queues of its own
(`PrivateIPC=yes`), and the calls that need a capability refused
(`SystemCallFilter=~@privileged`). Each opens as many files as every
program of the person's session that must go on, `LimitNOFILE=65536`
(`person::SESSION_FILES`): run as the person, it passes descriptors on
the person's count, above what the apps can leave in flight (rulebook
R22.64, [measurement
0497](../measurements/0497-descriptors-in-flight-per-kernel-user.md)).

One wall of the person's manager's cannot stay: a user namespace of its
own (`PrivateUsers=yes`). A unit of the system's manager sees `/proc` as
the baseline's `ProtectProc=invisible` shows it, which hides each process
the reader may not inspect, and the kernel lets a process inspect another
only in the same user namespace (security/commoncap.c,
`cap_ptrace_access_check`): no client of PipeWire's -- the session's
policy (WirePlumber when this was measured), the
PulseAudio server, the person's programs -- is in PipeWire's own, and
PipeWire's access module, which reads each client's `/proc/<pid>` to tell
a sandboxed app, finds none. Measured on 2026-12-30 in QEMU, with the
three in user namespaces of their own: PipeWire's journal said "flatpak
check failed: No such file or directory" of every client, WirePlumber
spun at a whole core and never asked for realtime scheduling, and `wpctl
inspect` ended not within 900 s. The
person's manager's units carried no `ProtectProc=`, and the units of the
system's manager without a user namespace of their own say none of it.

**One unit for each program.** Debian's units of the three for a person's
own service manager, and PipeWire's filter chain beside them, which
Debian enables for every person and nothing configures a chain of, are not
unpacked (`path-exclude /usr/lib/systemd/user/pipewire*`, `wireplumber*` for
an image that would still carry it,
`filter-chain.service` in the apt module's dpkg settings): their
packages' scripts, which enable them for every person
(`deb-systemd-helper --user enable`), then enable nothing -- measured in
the build's sandbox by `crates/atomos-modules/tests/apt.rs`. The person's
manager runs none of the sound stack; it goes itself with the block
appunits.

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
caller's own, and only to the person's `pipewire@<uid>.service` and
`pipewire-pulse@<uid>.service` in their session slice, judged by the root-owned
group (`atomos_peer::SystemUnit::Person`), of the person in front of a seat,
two threads at most
([measurement
0188](../measurements/0188-the-realtime-threads-the-sound-server-holds.md)).
No RTKit daemon and no polkit. Without a desktop session nothing grants
it, and PipeWire's threads run at an ordinary priority, its quantum the
margin against a missed period.

**Refused by the limit, not the filter.** Each sound unit's realtime
limit is 0, soft and hard (`LimitRTPRIO=0`), where every other confined
unit has `RestrictRealtime=yes`: a process of the units is refused
`SCHED_FIFO`, `SCHED_RR` and `SCHED_DEADLINE`, with `SCHED_RESET_ON_FORK`
and without, by the kernel, and cannot raise the limit again, holding no
`CAP_SYS_RESOURCE`; `atomos-realtime`'s grant, made from outside, still
holds. The same wall, set by the kernel: the filter refused, and had the
kernel record, `module-rt`'s `SCHED_OTHER` with `SCHED_RESET_ON_FORK`,
which is no realtime policy, on every start; the limit refuses what
nobody asks (the coordinator's ruling of 2026-12-30 on denialsall's
review; decision 0253's amendment of that day). The units are one list,
`atomos_config::media::REALTIME_LIMITED`; the media module says so in each
one's manifest, and the compiler of a program's walls writes the limit in
the filter's place, its reason above it
(`atomos_program_manifest::REALTIME_LIMITED_BECAUSE`).
`media:sound/realtime_limited/<unit>` claims the limit as the system's
manager reads it, and the QEMU test of realtime scheduling runs a probe as
each unit's own program, which asks every realtime policy. The units'
exposure score rises by exactly that one check, `RestrictRealtime=`: 0.6
to 0.7 for PipeWire and its PulseAudio server (the policy keeps the
filter, and its score its own),
as atomos's derivation of systemd 257's score says them in each unit
(`X-AtomosExposure=`), which the score's oracle holds to `systemd-analyze
security`.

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

The session's policy loads no `module-rt`: it asks neither realtime
scheduling nor a raised nice level, and `atomos-realtime` says nothing of
it (WirePlumber, in its place until D-20261229-1411, asked its nice level
raised once a start).

### What starts them

Debian's scripts enable PipeWire's units for every person as the packages
are installed (`systemctl --global enable`: links under
`/etc/systemd/user`), and its filter chain too. The package facility takes
every such link back after the install, as it takes back a system unit's
(Q-398), and this module enables the four it runs itself, through the unit
builder (`systemd::enable_for_people`), so each is in the image's record
of units -- its link beside the unit under `/usr/lib/systemd/user`, as
everything an image lays for a person's manager is (decision 0219):
`pipewire.socket` and `pipewire-pulse.socket` with `sockets.target`, `pipewire.service` and `pipewire-pulse.service` with
`default.target`, as Debian's own `[Install]` sections say. WirePlumber's
`wireplumber.service`, which Debian's enabled with `pipewire.service`, is
no more: no image installs it. `filter-chain.service`, which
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
PipeWire reads its configuration, every drop-in merged. And the session's
policy suspends every card's node after 5 s with nothing playing or
recording through it (WirePlumber's default, which this module wrote into
WirePlumber's rules until the policy took its place, a rule of the
policy's own now, in no file) -- its stream is
closed, and from then on no thread of PipeWire, the policy or the
PulseAudio server is woken at all while the machine is silent. 0 would keep
each card open and PipeWire waking every quantum for as long as the machine
runs.

What was decided (2026-12-27, block sessionunits): the units above, in
place of Debian's user units under drop-ins (decided 2026-12-21,
[measurement 0157](../measurements/0157-the-media-stack-s-closure-and-confinement.md),
whose scores were of those, and whose amendment of 2026-12-27 scores
these). Each scored by `systemd-analyze security` as the system's manager
reads it, under the ceiling its unit says (`X-AtomosExposure=`) --
PipeWire and its PulseAudio server 0.8, the policy its own -- where
upstream's unit of the same program, read as the system's, is over it
(6.9, 7.6, 6.9).

Not taken: PipeWire's network modules, the `pipewire` group's limits, RTKit with polkit (a
second realtime mechanism beside `atomos-realtime`'s), and deleting libvpx's
plugin from Debian's good set (atomos only adds; the rank keeps it from
playing).

## Tests

`crates/atomos-modules/tests/media.rs`, planned and run against a sandbox
that records what it is asked: nothing without sound, the sound stack alone
for a sound card, GStreamer with a desktop session and the codecs under
patent pools with it, each person's sound units as described
(the slice, the user, the binds, the devices, the start with the person's
login), the place of the policy's state made before it, the decoders
R22.18 refuses ranked NONE in the session's environment, no word of
WirePlumber's in any image, and the step pointing at the line that brought the stack.
`crates/atomos-config/tests/expectations/media.rs` holds the claims: each
pointed at the line that brought it -- the desktop session's, the codecs
under patent pools among it, and the sound card's.
`crates/atomos-modules/tests/hardened.rs`'s oracle
`systemd_analyze_scores_the_sound_stack_s_services_under_their_ceilings`
scores each person's unit as written (under the ceiling) and upstream's
unit of the same program (over it). `crates/atomos-modules/tests/media_packages.rs`'s oracles ask Debian's
own index that every name is a package, and that the closure holds neither
RTKit nor polkit; they say its size, which is never gated (the owner,
2026-12-22).

| Claim | Level | What is asked | What it proves |
| --- | --- | --- | --- |
| `media:sound/starts_for_a_person/<person>` | L1 | The link `/etc/systemd/system/user-runtime-dir@<uid>.service.wants/pipewire@<uid>.service` exists, to the person's PipeWire | The sound stack starts with each person's first login; the session's policy and the PulseAudio server are bound to PipeWire. Each unit is held under its ceiling as every unit of the machine's is (`hardening:confined/<unit>`), and is not asked running, as it runs while the person is logged in |
| `media:sound/manager_hidden/<unit>` | L1 | Each sound unit of a person's, `/etc/systemd/system/<unit>`, has the line `InaccessiblePaths=-/run/<name>-<uid>/runtime/systemd` | A sound service sees the person's runtime directory, where it makes its sockets, but not the person's own service manager's sockets in it: that manager would start a program of the person's unconfined, and the hardening of the person's manager's units hid it before the sound stack became units of the system's manager |
| `media:sound/clock/<setting>` | L3 | `pw-config --no-colors --name pipewire.conf merge context.properties` -- PipeWire's own reader of its configuration, every drop-in merged as the server merges them -- says `"default.clock.rate": 48000` (`rate`), `"default.clock.allowed-rates": [ 48000 ]` (`allowed_rates`) and `"default.clock.quantum": 1024` (`quantum`) | The graph's clock is the media module's, as PipeWire reads it. The breaker moves the drop-in aside: PipeWire's own configuration writes none of the three, and each claim fails |
| `media:sound/realtime_asked/<configuration>`, `media:sound/nice_unasked/<configuration>` | L3 | `pw-config --no-colors --name <configuration>.conf merge module.rt.args`, for `pipewire`, `pipewire-pulse` and `client`, says `"rlimits.enabled": false` (`realtime_asked`) and `"nice.level": 20` (`nice_unasked`) | Each configuration of PipeWire's that loads `module-rt` asks realtime of RealtimeKit's interface alone and no raised nice level, as PipeWire reads it. The breaker moves the configuration's drop-in aside: its own `module-rt` arguments |
| `media:sound/realtime_limited/<unit>` | L3 | For each sound unit of a person's, `systemctl show -p LimitRTPRIO -p LimitRTPRIOSoft <unit>` says `LimitRTPRIO=0` and `LimitRTPRIOSoft=0` | The unit runs under a realtime limit of 0, soft and hard, as the system's manager reads it and sets it on its process (decision 0253, amended 2026-12-30). The breaker lays a drop-in in `/run/systemd/system/<unit>.d` that says `LimitRTPRIO=1` and has the manager read its units again; the mender takes it away |
| `media:gstreamer/<plugin>` | L2 | The plugin's file under `/usr/lib/x86_64-linux-gnu/gstreamer-1.0` is a file: `playback` (playbin3), `pipewire`, `gtk4`, `va` and `libav` | GStreamer has what plays: the player's elements, the sink into PipeWire and GTK's paintable sink, and the decoders. The breaker moves the file aside |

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
process to -- the person's user, no new privileges, a system call filter,
no capability, a read-only root with the person's runtime directory bound
in writable, (but for the session's policy) a network namespace of its own, no
thread at a realtime policy but the `SCHED_RR` `atomos-realtime` grants
PipeWire's data loops -- its group root's in the person's session slice,
which a process of the person's that writes itself into it is refused
with `EACCES`,
the session's socket and its locks PipeWire's own, with nothing in its
journal, read by root, that the confinement refused; the session's
environment, as an app's unit says it to its manager, ranks the refused
decoders NONE; PipeWire, then the session's policy, killed by `SIGKILL` under a
player that goes on or says why it ended, each comes back as a new
process by its unit's `Restart=`, all three serving, and the tone plays
again; PipeWire ended by her own `SIGTERM`, a clean exit, is started
again all the same (`Restart=always`), its journal saying it ended
successfully and was scheduled to start again, and the tone plays again;
before all of it, her PulseAudio server's socket is bound before her
session's first client starts (measurement 0232); with the session's unit and its session manager stopped and her
login held, PipeWire killed again leaves a file of hers in the machine's
`/dev/shm` where it was -- every unit of hers has `RemoveIPC=yes`, and her
own manager, run as her while she is logged in, keeps systemd from ever
counting her user unreferenced; and with the login beside it ended, her
runtime directory's unit stops within a minute and no process of hers is
left.

QEMU (`crates/atomos-cli/tests/qemu/desktop_session.rs`,
`a_desktop_session_s_sound_keeps_its_clock_and_wakes_for_no_silence`,
measurement 0447), on the same machine with an Intel HD Audio card: PipeWire's
configuration holds the clock's drop-in, and its `settings` say the rate,
the one allowed rate and the default quantum; a player asking for 256 frames is given at most 256 or
the graph's floor, whichever is higher -- 1024 on the test machine, a
virtual one -- one asking for 1024 at most 1024, and `pw-play`'s own ask at least the
default, each stream running on the card at 48 kHz as `pw-top` reads the
card's node, PipeWire's data loop woken no more than once a cycle -- at the
quantum the player is given, or the default's where that is smaller -- and
the wakeups of its other threads and the card's xruns said beside it; a 44.1 kHz stream and a 48 kHz one played back to back reach the
card at 48 kHz alone; and once the last stream ended the card's node is
suspended no sooner than 5 s after, its stream closed, and over the 10 s
after no thread of PipeWire, the session's policy or the PulseAudio server is woken,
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

Sound that goes on (QEMU, `crates/atomos-cli/tests/acceptance/sound_continuity.rs`;
D-20261224-0540, roadmap M22.400): a tone played without end by a unit of
the person's, a stream with no target of its own, read back from the graph
the daemon holds as it changes, the kernel's state of each card's stream
(running, its pointer moving) and the default sink's monitor:

- `a_playing_stream_follows_the_usb_card_the_person_chooses_and_falls_back_when_it_is_pulled_out`:
  a USB sound card plugged in over QMP while the tone plays, ranked above
  the machine's card (a USB card's nodes above one inside), becomes the
  default with nobody's choice and takes the tone; the person chooses the
  machine's card (`default.configured.audio.sink`), and the tone moves
  back to it, her choice above every rank; she chooses the USB card, and
  the policy writes it as the default and moves the tone to it, the
  machine's card suspended and closed; pulled out, the tone is back on the machine's card as the
  default, her choice still written; plugged into the same port again,
  named alike, the tone moves to it by itself; pulled out at the end, the
  machine's card carries the tone.
- `a_playing_stream_plays_on_after_each_of_a_hundred_wakes`: a hundred
  times the machine sleeps as logind puts it to sleep and is woken over
  QMP; each time the tone is on the card's sink again, which runs unmuted
  at a volume above none, the card's stream runs with its pointer moving,
  the sink's monitor carries the tone, and the card's source runs again as
  it is recorded from.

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

**A second sound server is not the way.** A project that adds PulseAudio,
JACK or another sound server beside PipeWire breaks the one sound stack
(R18.7), and is refused (roadmap M22.147,
`atomos_config::media::OTHER_SERVERS`): a package of one that `packages` or
a service's `package` names at its line, and one that another package needs
or a step would install by the build, before its first step runs, naming
what asks for it. Each refusal says what serves the server's programs
instead: PipeWire's own layers, `pipewire-pulse` and `pipewire-alsa`, which
the stack installs, and `pipewire-jack`, which a project may add for
programs written for JACK while packages are Debian's (decision 0300 builds
no JACK into the base of upstream releases; [one sound
stack](../schema/README.md#one-sound-stack)).

## Example

A machine with a sound card and no desktop -- the sound stack alone:

```yaml
# appliance.atomos.yaml
hardware: [audio]
```

A machine with a desktop session -- the sound stack, and GStreamer with
its bad, ugly and libav sets:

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
  as amended -- the codecs under patent pools every image carries
