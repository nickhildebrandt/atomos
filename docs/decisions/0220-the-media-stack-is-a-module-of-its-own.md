# 0220 -- The media stack is a module of its own

**Date:** 2026-12-21 · **Status:** amended; accepted: the module, its packages by
the consent, the confinement of the sound services, the claims -- the
builder's readings within the owner's decisions (Q-521, Q-593, rulebook
R18.7, R22.18 to R22.22); the closure's size measured and never gated is
the owner's decision (voice, 2026-12-22); realtime through the login daemon's
grant and VP8, VP9 and AV1 left unplayed without the consent are the
coordinator's decisions on the block's review (2026-12-21), whether R22.18
admits libvpx put to the owner · **Roadmap:** M22.21 · **Amends:**
[0015](0015-coarse-driver-categories.md) (the `audio` category installed
the sound server) · [measurement
0157](../measurements/0157-the-media-stack-s-closure-and-confinement.md) ·
[the module's page](../modules/media.md) · **Amended by:**
[0253](0253-realtime-scheduling-is-granted-by-a-service-of-its-own.md) (point 3:
the grant is `atomos-realtime`'s, not the login daemon's), [0399](0399-atomos-media-one-media-engine-on-ffmpeg-s-codecs.md) (points 1,
5 and 6: atomos Media in GStreamer's place); the owner's
D-20261229-1147-10 and D-20261230-0011-2 (points 5 and 6: one FFmpeg build,
block ffmpegone, 2027-01-01)

**Amended 2026-12-22** (the coordinator; block systemusers): the sound
services are a person's alone. Every service manager reads the user units,
a system account's too -- root's at an SSH login, `nobody`'s for the
memory module's login claims, which open a session through `su` -- and
WirePlumber, started for `nobody`, failed on its state directory under
`/nonexistent`. Each drop-in of point 4, and one on each socket unit that
starts a service (`pipewire.socket`, `pipewire-pulse.socket`), now opens
with `ConditionUser=!@system` and `ConditionUser=!nobody`: `@system` is
every id up to 999, and systemd 257 does not count `nobody`'s 65534 a
system account, so it is named on its own. A system account's manager
skips them, which is no failure; the claims
`media:sound/not_for_system_accounts/<account>` ask `daemon`'s manager
(`@system`) and `nobody`'s.

**Amended 2026-12-23** (block setidclear,
[decision 0325](0325-no-file-of-an-image-raises-a-privilege.md)): no image
carries `su`. The memory module's login claims, and the media module's
claims asked in an account's login, open their session through
`runuser -l`, whose PAM stack the memory module writes as a login's.

**Amended 2026-12-26** by
[decision 0399](0399-atomos-media-one-media-engine-on-ffmpeg-s-codecs.md)
(the owner, 2026-12-26 22:40 and 22:50, D-20261226-2240 and -2250:
atomos Media in GStreamer's place; Q-650 answered for FFmpeg by the
coordinator's derivation, 23:11). Points 2 to 4, the sound stack and its
confinement, stand. Points 1, 5 and 6 read:

- **Point 1.** The module owns the sound stack, as before, and atomos
  Media's system half with a desktop session: its workers and FFmpeg's
  builds. The engine itself is a library in each program that plays or
  records.
- **Point 5, atomos Media by the consent.** With a desktop session the
  module lays the worker `atomos-media-host` and FFmpeg's royalty-free
  build (`libav*`), with the libraries it links (dav1d, libopus,
  libvorbis, LAME, libvpx, SVT-AV1, libva and libdrm); with `proprietary:
  true` also the `_pool` build (`libav*_pool`) and its worker
  `atomos-media-host-pool`. The VA-API drivers stay the graphics
  categories', under the same consent. Nothing is ranked: the build's
  component list is the allow-list, so the ranks of the decoders R22.18
  never plays through, and their file
  `/etc/environment.d/61-atomos-media.conf`, go, as do GStreamer's sets,
  `gstreamer1.0-pipewire`, `gstreamer1.0-gtk4` and
  `libgtk-4-media-gstreamer`.
- **Point 6, claims:** the sound server's claims stand; GStreamer's
  plugins' claims give way to claims of what point 5 lays by the
  consent, each build and worker by its name, pointed at the desktop
  session's line.

The module keeps GStreamer's sets until the last app's port has left
them; the brief gstreamerexit removes them, their claims and the
environment file, and holds their absence by a hard check. The closure's
figures below are GStreamer's, measured; the brief 01-ffmpegrecipe
measures atomos Media's.

**Amended 2026-12-27** (block sessionunits; D-20261223-0822, by
[decision 0238](0238-apps-are-launched-by-d-bus-activation.md)'s
amendment of the same day): the sound services are units of the system's
manager, not of the person's. Points 4, 5 and 6 and the amendment of
2026-12-22 read:

- **Point 4, each sound service confined.** PipeWire, WirePlumber and the
  PulseAudio server run for each person as `pipewire@<uid>.service`,
  `wireplumber@<uid>.service` and `pipewire-pulse@<uid>.service`, `User=`
  the person in their root-owned session slice, under the system's
  baseline (`atomos_program_manifest`), which a person's manager could not
  lay: the sound cards and the cameras `Video4Linux` serves by
  `DeviceAllow=` (libcamera's devices with roadmap M22.92), a network of its own
  but for WirePlumber's netlink, the person's runtime directory bound in
  and WirePlumber's state the one place of the home it writes. PipeWire
  makes its own sockets; no socket unit starts it, so each unit is
  started again whenever its process ends, a clean exit too
  (`Restart=always`). Debian's user units of
  them, and PipeWire's filter chain, are not unpacked (dpkg's
  `path-exclude`), so no person's manager starts one.
- **The amendment of 2026-12-22.** A system account has no
  `user-runtime-dir@<uid>.service` instance the units are written for:
  the module writes them for each person alone, by the planned user ID,
  and `ConditionUser=` and the claims
  `media:sound/not_for_system_accounts/<account>` go.
- **Point 6, claims.** `media:sound/starts_for_a_person/<person>` is the
  link that starts the person's PipeWire with their first login;
  `hardening:confined/<unit>` scores each unit under its ceiling.
- **Point 5, the ranks.** Where GStreamer's sets are still laid, the
  ranks of the decoders R22.18 never plays through are said in each unit
  of the person's session (`Environment=`, from the one list
  `atomos_program_manifest::SessionEnvironment`), not in
  `/etc/environment.d/61-atomos-media.conf`, which is gone.

**Amended 2027-01-01** (block ffmpegone; the owner's D-20261229-1147-10
and D-20261230-0011-2; [decision
0399](0399-atomos-media-one-media-engine-on-ffmpeg-s-codecs.md) as
amended 2027-01-01): point 5 as amended on 2026-12-26 reads: with a
desktop session the module lays the worker `atomos-media-host` and
FFmpeg's one build (`libav*` under FFmpeg's own names, every codec in it,
those under patent pools among them), with the libraries it links (dav1d,
libopus, libvorbis, LAME, libvpx, SVT-AV1, libva and libdrm); no consent
decides it. There is no `_pool` build, no `libav*_pool` and no worker
`atomos-media-host-pool`. The VA-API drivers stay the graphics
categories'. Point 6 as amended on 2026-12-26 reads: claims of what
point 5 lays, the one build and its one worker, each by its name,
pointed at the desktop session's line. The
amendment of 2026-12-27 stands beside both: its "Point 5, the ranks"
speaks of GStreamer's sets alone, while they are still laid, and its
"Point 6, claims" of the sound services, which keep their claims.

## Context

The atomos Desktop plays and records through GStreamer (R22.18) and has one
sound stack, PipeWire (R18.7, Q-593). Until now the sound server came with
the `audio` hardware category and with the desktop's own list of packages,
twice and unconfined as Debian ships its user units; GStreamer's base and
good sets came with the desktop and the Clocks' alarm service; nothing
installed the bad, ugly or libav sets, the GTK 4 sink or GTK's media
backend; and the codecs under patent pools in those sets waited for the
consent (Q-521, roadmap M3.77).

The research's ME-1 named the set -- base, good, bad, ugly, libav,
PipeWire, GTK 4, GTK's media backend, the VA drivers -- within 130 packages
and 300 MiB over the desktop without it.

## Decision

1. **A module `media`** owns the sound and media stack, decided in one
   place, `atomos_config::media`: the sound stack wherever a person's
   programs make sound -- a desktop session, or a machine whose `hardware`
   names `audio` -- and GStreamer with a desktop session. The `audio`
   category keeps what is the hardware's: ALSA's routing (`alsa-ucm-conf`,
   `alsa-topology-conf`), `alsa-utils` and the firmware.
2. **The sound stack:** `pipewire`, `wireplumber`, `pipewire-pulse` and
   `pipewire-alsa` -- PipeWire's own layers for programs written for
   PulseAudio's protocol and ALSA's default device -- and no JACK layer
   until a program needs one. No other sound server. A project's own
   package list could still add one: `validate` refusing it or warning of
   it, as the risk analysis decides, is roadmap M22.147 (R18.7). (Amended
   2026-12-25, block secondserver: refused, not warned of -- a second
   server opens the sound card where PipeWire's indicator and each app's
   declared capture do not reach, so no machine has one harmlessly, and
   "no other sound stack shipped" leaves nothing to acknowledge.
   `atomos_config::media::OTHER_SERVERS` names the nine packages of
   Debian's release that ship or bring one; a package of them is refused
   where `packages` or a service's `package` names it. `validate` reads no
   archive's index, so one that another package needs, or a step would
   install, is the build's to refuse, before its first step runs and
   again in the finished tree. No claim on the running machine holds it:
   the coordinator's ruling on the block's review (2026-12-25), a
   departure from its brief, which asked for one per package -- the
   build's check of the finished tree reads the package list a claim
   would read a second time.)
3. **One realtime mechanism, the login daemon's grant, and none until it
   is built.** PipeWire asks for realtime scheduling of its audio threads,
   from the person's `RLIMIT_RTPRIO` first, then on RTKit's interface over
   the system bus. Not the `pipewire` group of Debian's package, whose
   realtime priority limit of 95 every program of its members would hold,
   and not a `LimitRTPRIO=` on each person's service manager: any program
   of theirs could then ask that manager for a unit of its own at that
   limit. atomos already grants one thread realtime: the login daemon gives
   the compositor's KMS thread `SCHED_RR` with `SCHED_RESET_ON_FORK` after
   checking the caller's unit and that the thread is the caller's, with
   `RLIMIT_RTTIME` set (R22.47). Roadmap M22.100 extends that grant to
   PipeWire's data threads, for `pipewire.service` of the session active on
   the seat alone, answered on the interface PipeWire asks; no RTKit daemon
   and no polkit (the coordinator, 2026-12-21). The login daemon (M22.16)
   reached develop on 2026-12-21 without R22.47's realtime grant, so the
   grant itself is M22.100's first step; until then PipeWire's threads run at an ordinary
   priority and its quantum is the margin against a missed period.
   `RestrictRealtime=yes` (point 4) filters a service's own calls only, so
   it stays when the grant comes. (Amended by
   [0253](0253-realtime-scheduling-is-granted-by-a-service-of-its-own.md):
   the grant is a program of its own, `atomos-realtime`, the one process
   that holds `CAP_SYS_NICE`, and not the login daemon, which holds no
   capability; built with a desktop session (M22.150). The rest of this
   point stands: one realtime mechanism, answered on RealtimeKit's
   interface, for the sound server of the session in front of a seat alone,
   no RTKit daemon and no polkit, and `RestrictRealtime=yes` kept on the
   sound services -- itself amended by 0253 on 2026-12-30: their realtime
   limit of 0, `LimitRTPRIO=0`, in its place, the same wall set by the
   kernel.)
4. **Each sound service confined.** PipeWire's, WirePlumber's and the
   PulseAudio server's user units carry a drop-in with what a person's
   service manager can lay on a unit that the service lives with
   (`atomos_modules::systemd::UserDaemon`): a user namespace of its own, the
   file system read-only, the person's runtime directory included, but for
   what a service writes there -- the PulseAudio server's own directory,
   `%t/pulse`; PipeWire's sockets are its socket unit's, made by the
   person's manager, and so are the lock files beside them, which PipeWire
   cannot make in a read-only directory but opens there to lock: a drop-in
   on `pipewire.socket` makes them as the sockets are; WirePlumber only
   connects -- the person's service
   manager's own socket hidden (`InaccessiblePaths=-%t/systemd`), the
   session's kernel keyring out of reach, the home read-only and
   WirePlumber's state directory, a private temporary
   directory and System V IPC, the kernel's tunables, modules, logs and
   control groups out of reach, `@privileged` refused, no capability,
   `UMask=0077`, their socket families, an empty network of its own for the
   two that speak unix sockets alone (all but WirePlumber, which hears udev
   over netlink), and `RestrictRealtime=yes`, so that no service takes
   realtime scheduling for itself (since 2026-12-30 a realtime limit of 0
   in its place, [0253](0253-realtime-scheduling-is-granted-by-a-service-of-its-own.md)'s
   amendment of that day). The scores: 6.9 to 7.6 as Debian ships
   the user units, under 2.5 confined (measurement 0157). What a drop-in
   cannot close is the session's bus, `%t/bus`: through it the person's
   service manager still answers a service that asks it to start a unit,
   as it answers any program of the person's, until the bus's own policy
   says otherwise (the broker's, roadmap M22.37).
5. **GStreamer by the consent.** With a desktop session: base, good,
   `gstreamer1.0-pipewire`, `gstreamer1.0-gtk4` (the paintable sink) and
   `libgtk-4-media-gstreamer`; with `proprietary: true` also bad, ugly and
   libav. Debian's bad set depends on x265, OpenH264, FAAD2, libde265 and
   VisualOn's AAC encoder, so it is the consent's whole; without it there
   is no `va` decoding through GStreamer and no MP3 muxing. The VA-API
   drivers stay the graphics categories' (`drivers`), under the same
   consent. The decoders R22.18 never plays through -- libvpx's, which the
   good set carries, and `OpenH264`'s and libde265's of the bad set -- are
   ranked NONE in the person's service manager's environment
   (`GST_PLUGIN_FEATURE_RANK`, `/etc/environment.d/61-atomos-media.conf`),
   and `decodebin3` autoplugs no element of that rank; their encoders keep
   theirs.
6. **Claims:** the sound server starts for a person
   (`media:sound/starts_for_a_person`, which replaces
   `hardware:audio/starts_for_a_user`), each sound service under its ceiling
   (`media:sound/confined/<unit>`, offline as a person's manager reads it),
   and GStreamer's plugins by the consent (`media:gstreamer/<plugin>`),
   each pointed at the line that brought the stack: the desktop session's,
   or the sound card's. Sound played and recorded through a card, under the
   confinement the kernel holds each service to, is the QEMU test's, on a
   machine with an Intel HD Audio card.

## The closure, measured and never gated

Measured over the desktop as it is without the stack -- 292 packages:
Debian's required set, the browser, the desktop's own libraries and the
alarm service, but for what the stack installs -- the stack with every
consented set adds **204 packages and 377.1 MiB**, over ME-1's 130 and
300. The sound stack alone adds 35 packages and 31.2 MiB, the free sets
with it 71 and 63.2 MiB. The research measured its budget over GNOME's
closure, which already held much of what the stack pulls in (ICU, GTK 3,
FFmpeg's neighbours); the atomos Desktop replaced GNOME (2026-12-18). Much
of it is neither codecs nor playback -- the bad set's ONNX runtime with
oneDNN, its GTK 3 sink, FFmpeg's speech synthesis -- and Debian's
packaging admits no smaller set: the bad set is one package with 85
dependencies.

**The owner accepted the size (voice, 2026-12-22):** the closure is
measured and said, never gated, and no cut-down set of the bad plugins is
built. The oracle in `crates/atomos-modules/tests/media_packages.rs` says
what the stack adds, in packages and installed size, and fails only if it
brings RTKit or polkit; the build's summary says each image's packages and
the size of its root file system. What stays is security, not size: the
per-app allow-lists of GStreamer's elements (M22.84) keep the unneeded
plugins out of every app's sandbox, and the decoders R22.18 refuses stay
ranked out of every player's choice.

## Consequences

- A desktop session's image carries the sound server on every target, a
  virtual machine's included; a machine with a sound card and no desktop
  carries it without GStreamer.
- A project that takes nothing proprietary has GStreamer's free sets alone:
  Vorbis, Opus, FLAC and Theora play; no H.264, HEVC or AAC, no VA-API
  decoding through GStreamer, and no VP8, VP9 or AV1 either -- their
  decoders are FFmpeg's and the bad set's, and libvpx's is never played
  through (R22.18, as written on 2026-12-21; whether it admits libvpx is
  the owner's). The warning says so. AV1 without the consent, through
  dav1d's element and an atomos-built `va` plugin: roadmap M22.146.
- Realtime scheduling for PipeWire through the login daemon's grant:
  roadmap M22.100. (Amended by
  [0253](0253-realtime-scheduling-is-granted-by-a-service-of-its-own.md):
  through `atomos-realtime` on a desktop session's machine, M22.150.)
- The sound server and GStreamer's sets leave the `desktop` module's list
  for its apps and the `audio` category's: one module installs each. The
  alarm service's own list still names the base and good sets its bell
  plays through, as what that service needs; one package asked twice
  installs once.
- The per-app plugin allow-lists and the parsing sandbox (R22.19, ME-2,
  ME-16) wait for the sandbox helper (M22.3): roadmap M22.84. The dav1d
  element built by atomos and the rav1d comparison: M22.85. The 1080p60
  software playback of four codecs and the audio-quantum test need a
  player: M22.86. Hardware decoding through VA-API on the test laptop's
  Intel GPU, and sound through its real card, are laptop checks (below).
- **The laptop checks**, step 7 of [the laptop's
  desktop](../planning/the-laptop-desktop.md), on the laptop itself --
  not stage 3's, which runs on the build VM (Q-586), the laptop only
  signing: on its image (`proprietary: true`, `intel_graphics`), `vainfo`
  lists the iHD driver's decode profiles (H.264, HEVC, VP9, AV1 where the
  GPU has them), and GStreamer's registry there holds `vah264dec`,
  `vah265dec`, `vavp9dec` and `vaav1dec` for each, read with
  `gst-inspect-1.0`, which the check brings (`gstreamer1.0-tools` is not
  in the image; `vainfo` is, with the graphics category's VA-API drivers);
  with the player (M22.28), zero CPU copies. And the real card: SOF's card
  with its UCM profile, a tone played to the speakers and one recorded
  from the built-in microphone.

## Not taken

- **The `pipewire` group for people**, and **`LimitRTPRIO=` on the person's
  service manager** (point 3).
- **RTKit**, with polkit of any version: a second realtime mechanism
  beside the login daemon's grant (point 3).
- **`gstreamer1.0-vaapi`**: deprecated upstream for the `va` plugin.
- **Deleting plugins from Debian's packages**: atomos only adds (§12c);
  the cut is per app, in the sandbox, and libvpx's decoders are ranked out
  rather than deleted (point 5).
- **A device list or IP filters on the user units**: a person's manager
  cannot attach the BPF programs they are.
