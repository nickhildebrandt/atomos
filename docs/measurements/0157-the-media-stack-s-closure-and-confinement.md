# 0157 -- The media stack's closure and confinement

**Date:** 2026-12-21
**Question:** What does the desktop's media stack (decision 0220) add to a
desktop session's image -- in packages and installed size, with and
without the project's consent -- against the research's budget of 130
packages and 300 MiB? What does confining PipeWire's three user units buy
in `systemd-analyze security`, what does the kernel hold each running
service to, and does sound still play and record through a card under it?
**Answer:** **The stack with every consented set adds 204 packages and
377.1 MiB** over the desktop without it (292 packages), above the
research's 130 and 300, which were measured over GNOME's closure; much of
it is neither codecs nor playback, and Debian's packaging admits no smaller
set. Without the consent it adds 71 packages and 63.2 MiB, and nothing the
consent's guard refuses; the sound stack alone, 35 and 31.2 MiB.
**Confined, each sound service scores 1.5 to 2.0 instead of 6.9 to
7.6**; under it, on a booted machine with an Intel HD Audio card, a tone
plays through the card and arrives at the sink's monitor at its frequency,
the card records, the idle graph suspends, each service runs as the kernel
holds it -- no new privileges, a system call filter, no capability, a user
namespace of its own, a read-only root and runtime directory (the
PulseAudio server's own directory writable to it alone), the person's
manager's socket hidden, IPC and (but for WirePlumber) network namespaces
of its own -- and a killed PipeWire comes back (QEMU, below). No thread runs at a realtime priority: none is given until the
login daemon's grant reaches PipeWire (roadmap M22.100).

---

## Input

Debian 13 (trixie), as of 2026-12-21: `pipewire` 1.4.2-1, `wireplumber`
0.5.8-2, GStreamer 1.26.2 (`gstreamer1.0-plugins-bad`
1.26.2-3+deb13u4), systemd 257.

## The closure

Measured by the oracle
`the_media_stack_s_closure_is_measured_and_holds_neither_rtkit_nor_polkit`
(`crates/atomos-modules/tests/media_packages.rs`): apt resolves, onto a
machine with nothing installed and without recommends (§15.5), the desktop
without the stack -- Debian's required packages, Chromium with its
languages, the desktop's own libraries -- GTK 4, libadwaita, the
compositor's, the fonts and icons -- and the alarm service's libraries and
bus, but not what the stack installs, which the alarm service asks for
too and which is the stack's to count --
and then the same with the stack, from Debian's own index fetched for the
test.

| Set | Packages added | Installed |
| --- | --- | --- |
| The desktop without the stack | 292 (the base) | -- |
| The sound stack alone (a machine with a sound card and no desktop) | 35 | 31.2 MiB |
| The stack, `proprietary: false` (sound, base, good, PipeWire, GTK 4, GTK's media backend) | 71 | 63.2 MiB |
| The stack, `proprietary: true` (and bad, ugly, libav) | 204 | 377.1 MiB (386,127 KiB) |
| -- the bad set alone, over the free stack | 86 | 217.4 MiB |
| -- libav alone, over the free stack | 64 | 159.4 MiB |
| -- ugly alone, over the free stack | 7 | 3.5 MiB |

The three sets overlap by 24 packages (FFmpeg's libraries among them), so their
sum is more than the whole. The rows but the whole were resolved the same
way with apt on the host's trixie index of the same day.

The largest packages the consent's sets pull in (KiB installed): oneDNN
(`libdnnl3.6`, 43,166) and the ONNX runtime (16,523) for the bad set's
`onnx` plugin; ICU (37,371); Flite (27,558) and codec2 (16,506) for
FFmpeg; x265 (16,788); `libavcodec61` (16,664) and `libavfilter10`
(14,210); the bad set itself (11,984); libplacebo (9,190); SVT-AV1's
encoder (7,839); LAPACK (7,453) -- the ONNX runtime's, as are BLAS and
gfortran. The research's budget (desktop-quality ME-1: 126 packages,
293.2 MiB) was measured over the inventory's GNOME closure of 463 packages,
which held ICU, GTK 3 and much of FFmpeg's neighbourhood already; the
atomos Desktop replaced GNOME on 2026-12-18, and the stack now brings them.

What the bad set needs of what the consent's guard refuses, asked of the
index (`what_a_project_without_consent_takes_holds_nothing_the_guard_refuses`):
`libde265-0`, `libfaad2`, `libopenh264-8`, `libvo-aacenc0`, `libx265-215`.
The free stack's closure holds none of them and nothing of a non-free
component. It does hold `libopencore-amrnb0` and `libopencore-amrwb0`
(plugins-good's AMR elements) and `libvpx` -- neither is on the consent's
list (decision 0118).

The closure is measured and said, never gated: the owner accepted its
size on 2026-12-22 (decision 0220).

## The confinement

Measured by the oracle
`systemd_analyze_scores_the_sound_stack_s_services_under_their_ceilings`
(`crates/atomos-modules/tests/hardened.rs`): `systemd-analyze security
--offline=true` of Debian's unit as it ships (the fixtures in
`tests/fixtures/units/`) and of the same with atomos's drop-in, as the
build writes it. A user unit is scored as its file merged with the drop-in,
as systemd reads the two; `--root` reads no user units.

| Unit | Debian's | Confined | Ceiling |
| --- | --- | --- | --- |
| `pipewire.service` (user) | 6.9 MEDIUM | 1.5 OK | 2.5 |
| `wireplumber.service` (user) | 7.6 EXPOSED | 2.0 OK | 2.5 |
| `pipewire-pulse.service` (user) | 6.9 MEDIUM | 1.5 OK | 2.5 |

The offline score of a user unit counts it as root's; on the machine the
person's manager runs it as the person, and the live score is in the QEMU
section.

## On a booted machine

QEMU (`a_desktop_session_plays_and_records_sound_through_its_card`): the
desktop session's image on the desktop machine's own hardware -- a screen,
3 GiB, two processors -- with an Intel HD Audio controller
(`ich9-intel-hda`) and a line codec (`hda-duplex`) on QEMU's audio backend
`none`: the timing of a card, nothing of the host's sound. `ada` is in no
group that reaches a sound card; the desktop's session logs her in on the
first console at boot. Every line the test prints starts with
`MEASURED 0157`.

The run below is atomos-build2's of 2026-12-21 on develop cb2a09f7e with
the review's fixes staged, exit 0 (167.6 s of test after the build), with
the drop-ins as built. The run before it, on atomos-build8 with the runtime
directory read-only to PipeWire and nothing yet to make its locks, failed:
PipeWire never served (`Could not connect to PipeWire`), as it makes a
lock file beside each socket its socket unit made and could not there;
with the locks made by its socket unit, nothing else changed, it serves.
On develop 84769d98b, with three machines at once on the build VMs and
other lanes' gates beside them, runs failed where a stream was read at a
fixed moment: the card's stream, resumed from the suspended graph, was
still `PREPARED` (opened, not started) at 0.5 s or 1.5 s, or started only
after 2.1 s; once it ran and, half a second later, PipeWire had set it up
again (`SETUP`, its pointer advanced from 439 to 13,224) -- an underrun,
which its threads at an ordinary priority (M22.100) meet where the host is
loaded; and twice a recorder's file held nothing, from runs that kept no
account of the recorder. Each step now waits for its stream to run, within
what an answer of the machine takes (half a minute), says how long that
took -- 106 to 332 ms on six of seven runs, 2,144 ms on the loaded one --
requires the pointer to advance and says, without failing, a stream set up
again between the reads. A recording on a host also running the fuzz stage
held 1.13 s of the 3.4 s its stream ran (the stream itself advancing as
ever): the recorder lost periods. So the file is held to one period of
PipeWire's, 1024 frames, and how much it holds is said -- that no client
misses a period is M22.86's, under M22.100's realtime. Once the monitor
carried the tone at its level, 0.347, but read 964 Hz: counted over the
whole span, silence an underrun left lengthens the time and adds no
crossing. The frequency is now the median interval between two rising
crossings, which such a gap bends once. Where a stream does
not run, the recorder's own
account, the graph and the services' journal are printed. Earlier runs
of the same steps -- the sound services without `KeyringMode=private` and
with WirePlumber's runtime directory writable, `ada` in `audio` on a
machine without a screen -- gave the same sound and the live scores 1.7,
2.2 and 1.7; on that machine no session of hers was on the seat, and
without the group the card stayed closed to her, which is why the test
now runs where the session does.

| Step | What the machine said |
| --- | --- |
| The card is hers by her seat | `id -nG` says `ada` alone; she opens `/dev/snd/pcmC0D0p`; her session `c1` on `seat0`, `tty1`, the user's display, `State=active` |
| The card is the default | WirePlumber's default sink is the card's (`device.api = "alsa"`, the card `HDA Intel`) |
| A tone plays, from an idle graph | The sink's node `"suspended"` and the card's stream `closed` before it; then the kernel's playback stream `RUNNING`, owned by PipeWire (pid 721), its hardware pointer 24,617 then 48,734 half a second later (0.503 s by the kernel's time stamps) -- 24,117 frames, 0.50 s at 48 kHz; the sink's monitor, recorded after, carried **1000.00 Hz at an RMS of 0.3536**, the tone's own (half the full scale) |
| The idle graph suspends | The sink's node `state: "suspended"`, the kernel's stream `closed` |
| The card records | The kernel's capture stream `RUNNING`; **2.901 s** recorded of 3. On develop 84769d98b (three runs, atomos-build8, atomos-build and atomos-build2): `RUNNING` 112 to 113 ms after the recorder started, its hardware pointer advancing 23,600 to 24,100 frames in half a second, 2.99 to 3.01 s recorded |
| As applied | `PrivateUsers=yes`, `ProtectSystem=strict`, `ProtectHome=read-only`, `RestrictRealtime=yes`, `PrivateIPC=yes` on all three; `PrivateNetwork=yes` on PipeWire and its PulseAudio server, `no` on WirePlumber |
| Scored live | `systemd-analyze --user security --threshold=25`: PipeWire **1.5**, WirePlumber **2.0**, the PulseAudio server **1.5**, under the ceiling |
| Held by the kernel | Each: `NoNewPrivs: 1`, `Seccomp: 2`, `CapBnd` and `CapEff` 0, a user namespace mapping `ada`'s user alone (one line, `36398 36398 1`), the root mounted `ro,nosuid`, the runtime directory `/run/user/36398` mounted `ro`, its `pulse` directory `rw` for the PulseAudio server alone (no mount of it for the other two), `systemd` beneath it hidden by a mount, an IPC namespace of its own; a network namespace of its own for PipeWire and its PulseAudio server, the host's for WirePlumber; every thread at `SCHED_OTHER` (policy 0) |
| The journal, read by root | `Started` for each; PipeWire's `mod.rt` in each service saying RTKit is not on the bus (`ServiceUnknown`) and falling back to an ordinary priority -- as decided; nothing refused (`Read-only file system`, `Permission denied`, `Operation not permitted`: none), under each service's read-only runtime directory |
| PipeWire's locks | `pipewire-0.lock` and `pipewire-0-manager.lock` in the runtime directory, regular empty files, made by its socket unit; PipeWire active above, holding them under the read-only runtime directory |
| The session's ranks | The person's manager's environment: `GST_PLUGIN_FEATURE_RANK=vp8dec:NONE,vp9dec:NONE,openh264dec:NONE,libde265dec:NONE` |
| A killed PipeWire | `SIGKILL`; back as a new process (pid 721 became 2341) by its unit's `Restart=on-failure` (`NRestarts=1`), WirePlumber unrestarted; from an idle graph again, the tone at 1000.00 Hz and 0.3536 again |

Oddities read in the journal, each at WirePlumber's own notice level:
PipeWire's libcamera plugin is missing (`pipewire-libcamera` is not
installed; cameras are the Camera's, M22.30); its BlueZ plugins are
missing, and with them the Bluetooth MIDI server fails to start (`can't
create node`) -- Bluetooth is roadmap M22.20's; and, on the earlier runs,
`set_param` on nodes already destroyed while it probed the card at start.

## What it does not show

- Realtime scheduling of PipeWire's threads. RTKit, with Debian's polkit,
  was on an earlier image of this test: it started, shut itself into
  `/proc` and ran its canary, but supervised no thread, as polkit refuses a
  process of no active session (`allow_any=no`) and `ada`'s login over SSH
  has no seat. Neither is taken: realtime is the login daemon's grant,
  extended to PipeWire's data threads with it (roadmap M22.100).
- A real laptop's card, its UCM routing and its firmware, and VA-API
  decoding: laptop checks, step 7 of the laptop's desktop (decision
  0220), not stage 3's.
- That no player autoplugs the decoders R22.18 refuses is asked of the
  manager's environment, which GStreamer reads; no player of the image
  decodes a VP8 stream in the test, as there is no player yet (M22.28).
- Playback of video and the audio quantum under load: roadmap M22.86.
- The per-app allow-lists: roadmap M22.84.
