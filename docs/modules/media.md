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
media`](../cli.md#atomos-module-verb)): WirePlumber, `pipewire-pulse` and GStreamer's plugins depend on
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
the host's network namespace alone. **Realtime scheduling is refused**
(`RestrictRealtime=yes`): no service takes it for itself. That filter is on
a service's own calls alone; a grant made for it from outside still holds
(decision 0253, below).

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
  realtime through `RLIMIT_RTPRIO` first and RTKit's interface after;
- [RTKit's README](https://gitlab.freedesktop.org/pipewire/rtkit/-/blob/master/README):
  the bounds of a grant (priority 20 at most, `RLIMIT_RTTIME` required),
  which the login daemon's keeps;
- GStreamer's [`GST_PLUGIN_FEATURE_RANK`](https://gstreamer.freedesktop.org/documentation/gstreamer/running.html),
  and that `decodebin3` autoplugs no feature ranked NONE.

**Where a person's sound goes** (checked 2026-12-25, the coordinator's
ruling on lane soundcontinuity's review, D-20261224-0540): WirePlumber
0.5.8 chooses the default sink and source by its scripts
`default-nodes/find-best-default-node.lua` (the highest `priority.session`),
`find-stored-default-node` (a device the person chose before, ranked
20001 above the rest) and `find-selected-default-node` (the person's
present choice, `default.configured.*`, ranked 30000 above), and moves
every stream with no target of its own to the default. Its ALSA monitor
ranks every card's first analog device alike -- 1009 for playback, 2009
for capture, a USB card's as the machine's own -- so a USB headset plugged
in took nothing (measurement 0363), and a Bluetooth device's nodes 1010 and
2010. The media module writes
`/etc/wireplumber/wireplumber.conf.d/61-atomos-plugged-in.conf`, appended
to WirePlumber's own `monitor.alsa.rules` and `monitor.bluez.rules`: a USB
card's own profiles (`analog`, `iec958`, `mono`, `multichannel`, `pro`) and
a Bluetooth device's nodes are raised to 1500 for playback and 2500 for
capture. So a sound device plugged in takes the default and the running
streams; pulled out, the sound goes back to what was used before; a
display's sound (HDMI, `DisplayPort`, a USB card's `hdmi-` profiles) is not
raised, as a monitor plugged in is seldom meant to speak; and a choice the
person makes by hand ranks above every priority and is kept for that
device, also when it is plugged in again. A headset on the machine's own
jack is a port of its card, which the card's profile switches, not a
device of its own.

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
without one, and the step pointing at the line that brought the stack.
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
| `media:sound/starts_for_a_person` | L1 | The link `/etc/systemd/user/sockets.target.wants/pipewire.socket` exists, to PipeWire's socket | The sound server starts for each person who logs in: the decision `pipewire`'s own script makes, kept |
| `media:sound/confined/<unit>` | L3 | `systemd-analyze security --offline=true --user --threshold=25 <unit>`, for `pipewire.service`, `wireplumber.service` and `pipewire-pulse.service`, with a runtime directory made for the claim and removed after -- a person's manager looks one up, and the daemon that asks is nobody's session | Each sound service, as a person's service manager reads it with its drop-in, is under its ceiling, 2.5. The breaker moves the drop-in aside, and Debian's unit alone scores over it |
| `media:sound/not_for_system_accounts/<account>` | L3 | For `daemon` (base-passwd's, id 1: `@system`) and `nobody` (65534), each in a session `runuser -l` opens for it: its own service manager comes up (`systemctl --user is-system-running --wait`, asked again for up to 20 s until its socket is there) as `running`, no unit of it failed, and `ActiveState` of `pipewire.service`, `wireplumber.service`, `pipewire-pulse.service`, `pipewire.socket` and `pipewire-pulse.socket` is `inactive` | No system account runs the sound stack, and nothing of it fails there: each condition proven on its own. The breaker takes that account's `ConditionUser=` line out of every drop-in, keeping each file aside in `/run`, and stops the account's service manager, so that its next session's -- which the session's scope wants -- reads them anew: PipeWire runs for the account. The mender puts each file back and stops the manager again |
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

Sound that goes on (D-20261224-0540, measurement 0363; QEMU, the same
file, a tone played without end by a unit of the person's, read back from
the kernel's state of each card's stream, the graph PipeWire holds and the
default sink's monitor):

- `a_playing_stream_follows_a_usb_sound_card_plugged_in_and_pulled_out`:
  a USB sound card plugged in over QMP with nobody's choice takes the
  default and the tone -- ranked above the machine's card, its stream's
  pointer moving with no break, its sink carrying the tone; pulled out,
  the tone is back on the machine's card within a liveness bound, the
  silence measured; the machine's card chosen by hand keeps the tone
  through a pull and a plug; the USB card chosen by hand takes it, gives
  it back when pulled out, and takes it again when plugged into the same
  port. A display's sound, which no QEMU card has, the module's own test
  holds (`a_sound_device_plugged_in_outranks_the_machine_s_own_cards_and_a_display_does_not`).
- `a_playing_stream_plays_on_after_each_of_a_hundred_wakes`: a hundred
  times the machine sleeps as logind puts it to sleep and is woken over
  QMP; each time the card's stream runs again with its pointer moving,
  its sink runs at a volume a person hears, its monitor carries the tone,
  and its source runs again as it is recorded from.
- `the_sound_services_restarted_under_playing_programs_come_back`: with the
  tone, Chromium's `<audio>`, a ringing alarm's bell, the Sound Recorder's
  capture (its preferences' level meter) and the Settings' Sound page
  playing, capturing or connected, `pipewire-pulse` and then WirePlumber are
  restarted, each checked by its new process; each program plays into a
  running sink or holds to the graph again within a liveness bound, the
  bell by ringing on with the server's successor (`atomos-clocks-alarms`'
  bell), the Sound Recorder by capturing on with it, and Chromium tells its page it lost its sound -- the element
  does not play again by itself (that the page opened anew in the same
  browser plays is measured and said, not judged); at WirePlumber's
  restart Chromium plays on; the default sink writes no silence after
  either.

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
