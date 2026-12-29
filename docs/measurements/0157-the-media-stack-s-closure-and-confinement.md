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
**Amended 2026-12-29:** the project's consent this record weighs is gone
(decision 0118 as amended; the owner, D-20261229-1147-10): every desktop
session carries GStreamer's bad, ugly and libav sets, so the stack a
desktop adds is the row with them, 204 packages and 377.1 MiB as measured
here; the row without them, and the guard it was held to, describe no
image any more. The oracle now measures the whole stack alone.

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

**Amended 2026-12-27** (block sessionunits; D-20261223-0822): the sound
services are units of the system's manager run as each person
(`pipewire@<uid>.service` and its two clients), no drop-in on Debian's
user units, whose files the image no longer unpacks. The same oracle,
`systemd-analyze security --offline=true` of systemd 257 over the unit as
the build writes it, and of Debian's unit read as the system's:

| Unit | Debian's | Confined | Ceiling |
| --- | --- | --- | --- |
| `pipewire@<uid>.service` | 6.9 MEDIUM | 0.8 SAFE | 1.5 |
| `wireplumber@<uid>.service` | 7.6 EXPOSED | 1.2 OK | 1.5 |
| `pipewire-pulse@<uid>.service` | 6.9 MEDIUM | 0.8 SAFE | 1.5 |

The confined units gain what a person's manager could not lay: the
system's baseline, the devices by `DeviceAllow=`, a network of their own
but for WirePlumber's netlink, and the home hidden but for WirePlumber's
state.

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
again between the reads (until 2026-12-23: each stream is now judged over
its window,
[below](#amendment-of-2026-12-23-a-stream-judged-over-its-window)). A
recording on a host also running the fuzz stage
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

## Amendment of 2026-12-23: a stream judged over its window

Two reads of a stream judged a moment, not the stream (QA, 2026-12-22).
On line C's effect the first read found the playback stream in `XRUN`
(`hw_ptr` 6537 past `appl_ptr` 6144), half a second after it ran again;
on qa-5's, PipeWire had set the stream up again between the reads, its
pointer started anew -- 3728, then 2738 -- and the test failed on a
stream that ran, while four processes of the person's were killed for
memory in `user.slice`. PipeWire 1.4.2 recovers from an xrun by stopping,
preparing and starting the stream again (`alsa_recover`); the kernel
stops a stream at an xrun, as PipeWire leaves its stop threshold alone,
and its trigger time changes with each stop and start.

So the test now reads the kernel's status of the stream every 50 ms for
as long as the tone plays, or for the 3 s the card records, from before
the stream opens; tells its runs apart by the trigger time; counts the
frames each run advanced by its own pointer, at least 2 s of them over
the window; counts its xruns -- each stop a reading found, and each run
started anew with none read between -- and holds them to none unless the
guest's memory stalled for at least one quantum of PipeWire's (1024
frames, 21,333 us: a shorter stall cannot by itself cost the card a
period) or the kernel killed for memory within the window. The readings
end with one after the player or recorder ended, so that a run started
anew in the last interval is counted. Beside each window it reads the
guest's pressure stall information of memory and of its processors, the
steal time of its processors, the kills for memory, and PipeWire's own
count of the card's node's xruns (`pw-top`'s `ERR`), and says them; a
failure names the stream, its account and that pressure. An earlier form
read each status with the shell's `read`, which seeks back over what it
read past a line; the seek made the kernel write the file anew, and one
reading's lines tore (`hw_ptr` read as `--- tr=87515`). One `sed` reads it
in one pass. The kernel's own time stamp of the capture stream's pointer
read 0 throughout one run, so a window's time is the guest's boot clock.

Ten runs on atomos-build8, after the unit tests of the account (nine,
QA's two cases among them), each beside the rest of the QEMU tier at
twenty tests at once (the VM's load 0.2 to 3.2 per processor as each
began), 2026-12-23 on develop 1651a1fb2 with the change: all ten passed.

| Of the thirty windows (20 played, 10 recorded) | What they said |
| --- | --- |
| Runs and xruns | one run each, **0 xruns**; PipeWire's count of the card's node, 0 each |
| Frames over the window | playback 139,509 to 145,722 (2.91 to 3.04 s at 48 kHz); capture 143,119 to 146,911 (2.98 to 3.06 s) |
| Readings | 31 to 59 a window: one each 50 to 95 ms |
| The guest's memory | no stall (PSI `some` and `full` 0), nothing killed |
| The guest's processors | a task waited 22 to 1,215 ms of the window for one |
| The host's | steal of 0 to 5,520 ms of the guest's two processors' time over the window |
| The stream's start | `RUNNING` 108 to 323 ms after the player or recorder started |
| The sink's monitor | 1000.00 Hz at an RMS of 0.3507 to 0.3536 |
| Recorded | 2.965 to 3.029 s of 3 |

On the first run of the change, on an unloaded atomos-build8, the same:
one run, no xrun, 144,285 frames played over 2.978 s and 144,720 recorded
over 3.028 s. Under that load no xrun came from the processors -- the
guest's or the host's -- at an ordinary priority, with PipeWire's quantum
of 2048 frames (43 ms) for playback and 1024 for capture as `pw-top` read
it: an xrun on a guest whose memory stalled less than a quantum and killed
nothing is a defect the test reports, never a tolerance. Where the memory
stalled a quantum or more, or something was killed, the xruns are said,
not held; keeping that pressure away is the memory rule's (measurement
0193). The review of the change asked for the quantum: a bound of no stall
at all would have excused every xrun once any task of the guest refaulted
a page.

The review of the change (2026-12-23) and the coordinator's ruling on it
held the count to none unless the guest's memory stalled for at least one
quantum or something was killed, as above; a reading is now also taken
once more after the player or recorder ended; and a reading that cannot be
counted fails naming its stream. What the test counts is called an
interruption since: ten more runs, on line K's top ce1c4a576 with the
change, where the realtime grant (decision 0253) gives PipeWire's data
loops and its PulseAudio server's `SCHED_RR` (the kernel read `policies=0,2`
for both), beside the same tier at twenty tests at once (load 0.3 to 5.0 per
processor as each began), found what the first ten did not:

| Of the thirty windows (20 played, 10 recorded) | What they said |
| --- | --- |
| Runs and interruptions | twenty-nine with one run and none; **one playback window -- the tone after PipeWire's kill, run 4 -- in three runs, interrupted twice**, no stop read in `XRUN`, PipeWire's count of the sink 0; one capture window with PipeWire's count of the source at 2 and the kernel's stream uninterrupted: xruns of PipeWire's graph, cycles that did not finish in time, not the card's |
| The interrupted window | the stream started anew at 90.81 s and 91.70 s of the boot clock, its pointer at 42,603 and 47,196 a reading before -- 2,453 and 1,956 frames still queued, no underrun in sight -- and anew from 0 with 8,192 frames of silence laid before it; the guest's memory unstalled, nothing killed, a task of the guest waiting 731 ms for a processor and the host taking 4,630 ms of the two processors' 6 s; nothing of PipeWire's in the journal at its warning level |
| Frames over the window | playback 144,354 to 152,254 (3.01 to 3.17 s); capture 146,314 to 149,780 (3.05 to 3.12 s) |
| The guest's memory | no stall, nothing killed |
| The guest's processors | a task waited 32 to 737 ms of the window for one |
| The host's | steal of 0 to 4,630 ms over the window |
| The stream's start | `RUNNING` 108 to 542 ms after the player or recorder started |
| The sink's monitor | 1000.00 Hz at an RMS of 0.3483 to 0.3536 |
| Recorded | 2.859 to 3.029 s of 3 |

The interrupted window is a gap a person hears -- the frames the card still
held dropped, silence before the tone goes on -- on a guest whose memory
nothing pressed: the test fails on it as the defect it is, and the bound
stays. Its cause is not yet known: PipeWire 1.4.2 sets a stream up again in
`alsa_recover` (an xrun, which its count would show, or an error state,
which it logs as an error) and when the node is paused and prepared again;
neither left a trace at the journal's default level. Telling which takes
PipeWire's own log at its debug level for `spa.alsa` on a machine as loaded,
a block of its own.

## Amendment of 2026-12-25: interruptions where the host did not run the guest

The interrupted window of run 4 above was misread in two points. PipeWire's
count of the sink, 0, was read by `pw-top -b -n 3`. That reads when a node
joins a driver as well as every second, so its three readings came within
the first tenth of a second of the stream, at 90.03 s of the boot clock at
the latest. The interruptions came at 90.81 s and 91.70 s, so the count said
nothing of them. Second, "no underrun in sight" judged the frames queued a
reading before each interruption. The host took 4.6 s of the window's 6 s,
so that reading said nothing of the moment the card ran dry. PipeWire 1.4.2
logs an xrun (`XRun!`, `node_xrun`) at its info level, which is below the
journal's default warning level. So the journal at that level showed
nothing either.

PipeWire 1.4.2's source (`alsa-pcm.c`, `alsa_recover`) handles a stream the
kernel stopped at an xrun (`-EPIPE`) in this order:

1. It counts the xrun.
2. It drops the stream.
3. It prepares the stream again.
4. It lays silence before the stream (start delay, threshold and headroom).
5. It starts the stream again.

A reading taken between two of these finds the stream running anew, with no
stop in between. WirePlumber 0.5.8 configures a PCI card in a virtual
machine with a period of 1024 frames and a headroom of 2048
(`alsa-vm.conf`). The stream had a buffer of 32,768 frames, and its stop
threshold was the whole buffer. So the kernel stops the stream when the
card reaches PipeWire's pointer. PipeWire kept some 4,096 frames (85 ms)
ahead of the card, at a quantum of 2048 frames, later 1024.

The sound test was run again, its windows read for the steal of each
interruption's interval and for PipeWire's pointer before it (the test's
change of this day). `pw-top` ran from before the stream opened until one
of its intervals after the window. In some runs, PipeWire also logged
`spa.alsa` at its debug level. The data loop's threads were traced by the
guest's own `ftrace` (scheduling, system calls) in two variants: the
image's voluntary preemption, and full preemption (`preempt=full`, which
the kernel confirmed as `Dynamic Preempt: full`). Each set was ten runs,
beside the rest of the QEMU tier at twenty tests at once, as above:

| Set (2026-12-25) | Windows interrupted | Steal in each interrupted window |
| --- | --- | --- |
| debug log, atomos-build13 | 2 of 28 | 0, 0 |
| traced, voluntary preemption, atomos-build13 | 1 of 30 | 2,930 ms |
| traced, full preemption, atomos-build14 (other lanes' load besides, 3.7 a processor) | 4 of 21 | 0; 1,980; 3,870; 1,050 ms |

A run ends at its first failing window, so a set holds fewer than thirty
windows. One run of the third set failed before any window, in building its
image under that load.

Each interruption was an xrun of the card, as PipeWire's log at debug level
said. Mostly this was its `XRun!` line. In one window, its rate limit of one
line in 2 s held that line back after its graph's own late cycles; there,
the log showed the drop, prepare and start of its recovery instead. Where
the readings caught it, the kernel's pointer for PipeWire stood still while
the card's ran on past it. In the two steal-less windows logged at debug
level, PipeWire's main loop and its data loop were both silent for 120 to
140 ms.

The traced one (full preemption, run 1) shows the stall directly. One of
the guest's two processors ran the compositor, at an ordinary priority,
from 70.896 s to 71.001 s of its boot clock. PipeWire's data loop, at
`SCHED_RR` 20, was woken onto that processor at 70.912 s. It ran only at
71.001 s, after the processor's `migration/1`, and the card's xrun came at
71.001 s. Under full preemption, the wakeup's reschedule interrupt preempts
an ordinary task at once, and so does the processor's next tick. The trace
had recorded 105 events on that processor in the 100 ms before, the soft
interrupts of its ticks among them, and none in these 104 ms. A guest
processor that takes neither for 89 ms is one its host did not run, or one
whose kernel held interrupts off that long. The trace recorded no
interrupts, and the host counted no steal: the three steal-less windows are
unexplained.

The hosts were short of memory throughout. Transparent huge pages were
always on, with defragmentation for `madvise` regions such as a guest's
memory, and there was no swap. atomos-build13 counted 334,945 compaction
stalls in its first 1.5 h; atomos-build14 counted 14,000 in 10 s under
this load. A guest processor whose host thread waits in a page fault, in
reclaim or compaction, is running as far as the host knows, and so counts
no steal. That is a question, not an explanation. An A/B of preallocated
guest memory (`-mem-prealloc`) on atomos-build19 was stopped after three
runs, as that host thrashed (load 347 a processor, its ssh unanswered). Its
runs cannot be told apart. The A/B of transparent huge pages on a build
host with nothing else running is a block of its own (hoststalls).

Unloaded, the traced runs had all six windows uninterrupted. The data
loop's wakeup still waited up to 148 ms (full preemption) and 90 ms
(voluntary), each while PipeWire set the stream up, before the card's
stream had started: 58.10 s to 58.24 s, with the stream started at 58.45 s,
and 42.32 s to 42.41 s, with the stream started at 42.49 s. The three
steal-less stalls under load came at such a change of the graph too: the
stream's start (0.1 s before) and, twice, the link of the sink's monitor to
the recorder. With the guest's QEMU in a CPU quota of one processor,
or of 60 % of one, every run was interrupted, and PipeWire's count rose to
21 in one window.

So no setting of the guest's sound stack causes them. A larger headroom than
WirePlumber's 2048 frames for a card in a virtual machine would bridge a
longer stall, at the price of latency. That is a wider bound, and it was not
taken. Two settings were tested and play no part:

- **Preemption:** full preemption did not remove the stalls.
- **The realtime grant (decision 0253):** it plays no part. The data loop
  ran at `SCHED_RR` 20 throughout, under `RLIMIT_RTTIME` of 200,000 us
  soft and hard. It was never demoted and never killed. A thread at any
  priority waits while its processor is not run.

The interruptions are a gap a person hears. That a stream plays without
one is a speed bound, and a QEMU guest cannot hold it: it cannot know
whether its processors were run. So the coordinator revised its ruling of
2026-12-23 on 2026-12-25. In QEMU the test claims that the stream ran,
came back from each interruption and went on. It says each interruption
with its interval, the frames PipeWire was ahead before it and the host's
steal between, and calls one unexplained where the host took less than one
quantum of the guest's processors over it. "No interruption" is the test
laptop's claim under load, run by QA (block streamlaptop, after
soundlaptop's way to ask the laptop). On a machine without a host, only
the machine's own work can hold the data loop's processor, and at
`SCHED_RR` the data loop preempts that work; the laptop's run shows whether
this holds.
