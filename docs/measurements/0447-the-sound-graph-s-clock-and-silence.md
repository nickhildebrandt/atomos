# 0447 -- The sound graph's clock and silence

**Date:** 2026-12-27
**Question:** At which rate, which allowed rates and which quantum should
a desktop's sound graph run (roadmap M22.86; the owner's "the sound stack
rock solid" and "less battery", D-20261224-0540; desktopcompat G10)? What
is a player given that asks for 256 frames, or for 1024, or for nothing
below the default? What does a card cost that follows each stream's rate,
between a 44.1 kHz stream and a 48 kHz one played back to back? And does
anything of the sound stack wake once the card's node is suspended?
**Answer:** **The graph at 48 kHz, its cards opened at that rate alone,
1024 frames where no client asks, and a card's node suspended after 5 s of
silence -- PipeWire 1.4.2's and WirePlumber 0.5.8's own defaults, written
down by the media module and claimed.** Once the card's node is suspended,
no thread of PipeWire, WirePlumber or the PulseAudio server was woken over
10 s, not once, in every run. The node was suspended 5.02 to 5.10 s after the
last stream ended. A player asking for 1024 frames was given 1024 (46.9
cycles a second; PipeWire's data loop woke 95 to 97 times in 2 s), and
`pw-play`'s own ask of 100 ms 2048 (23.4 cycles a second). A player
asking for 256 was given 1024 on the test machine: PipeWire's own
configuration raises its least quantum, `clock.min-quantum`, from 32 to
1024 on a virtual machine (`pipewire.conf`'s `context.properties.rules` on
`cpu.vm.name`), which atomos leaves as it is. **On the test laptop the floor
is 32, and a player asking for 256 was given 256** -- PipeWire's data loop
woken 187.5 times a second, once a cycle -- with no xrun over 60 s of it,
and the suspended graph woke nothing there either; whether 256 plays ten
minutes under load without an xrun is the laptop's claim still
(03-soundclocklaptop). A 44.1 kHz stream and a 48 kHz one played back to back
both reached the card at 48 kHz in one run of its stream, the first
resampled. Let follow each stream's rate, the card was stopped and set up
again between them (two runs): hence the one allowed rate.

---

## Input and hardware

- The tree: train L's pin `dd308a64a9` (develop with soundcontinuity) with
  this block's staged change; each run's below.
- The virtual machine: atomos-cli's QEMU desktop session on its test
  machine's hardware, an Intel HD Audio card (`HDA Intel`, `QEMU Generic`
  codec), two processors, on the build VM each run names.
- The test laptop: HP EliteBook 650 G10, 12 processors, its card Intel's
  SOF on the HD Audio DSP (`sof-hda-dsp`, the speaker
  `alsa_output.pci-0000_00_1f.3-platform-skl_hda_dsp_generic.HiFi__Speaker__sink`,
  `hw:sofhdadsp`), running atomos image 20261226T1812Z (kernel
  6.12.122+deb13), which carries neither drop-in of this block.
- The sound stack as the image carries it: PipeWire 1.4.2 and WirePlumber
  0.5.8 (`pipewire --version`, `wireplumber --version` in the guest),
  Debian 13's.
- Measured on the person's own service manager's units of them, Debian's;
  since the sound block of 2026-12-28 they run as the system's units, one a
  person (`pipewire@<uid>.service`), where the claims `media:sound/clock/<setting>`
  and `media:sound/suspended_after_silence` and this test hold them anew.
- PipeWire's own defaults read on a build VM from
  `/usr/share/pipewire/pipewire.conf`: `default.clock.rate = 48000`,
  `allowed-rates = [ 48000 ]`, `quantum = 1024`, `min-quantum = 32`,
  `max-quantum = 2048`, `quantum-limit = 8192`, each commented out; and the
  rule on `cpu.vm.name` that sets `default.clock.min-quantum = 1024`.

## Method

The QEMU test `a_desktop_session_s_sound_keeps_its_clock_and_wakes_for_no_silence`
(`crates/atomos-cli/tests/acceptance/sound_clock.rs`), as `ada` in her
session on the seat, every value read from the guest itself:

1. **The clock as set:** `pw-config --name pipewire.conf paths` (the
   drop-in among the files PipeWire reads), `pw-metadata -n settings 0`
   (the graph's settings), `wpctl inspect @DEFAULT_AUDIO_SINK@` (the card's
   node's properties).
2. **The quantum a player asks for:** a 3 s tone at 48 kHz played by
   `pw-play --latency 256`, `--latency 1024` and `pw-play` with its own 100
   ms, in that order. `pw-top -b` reads the card's node -- the graph's
   driver -- through the window; the kernel's status of the card's playback
   stream is read every 50 ms (measurement 0157's account of a stream);
   each thread of PipeWire's process is counted from
   `/proc/<pid>/task/<tid>/status` (`voluntary_ctxt_switches`, each a sleep
   it was woken from, and `nonvoluntary_ctxt_switches`) at the start and
   the end of 2 s of the tone.
3. **One rate on the card:** a 44.1 kHz tone and a 48 kHz one, 3 s each,
   played back to back by two `pw-play`s, the card's stream's state and
   rate (`/proc/asound/card0/pcm0p/sub0/status` and `hw_params`) read every
   50 ms on the guest's boot clock.
4. **Silence:** a 1 s tone; the card's stream waited for until the kernel
   says it closed, reading `/proc` alone -- no client of PipeWire's asks
   anything, so that the reading wakes none of the services -- then each
   thread of `pipewire.service`, `wireplumber.service` and
   `pipewire-pulse.service` counted over 10 s; then a tone played from the
   suspended graph, the time to its stream running said.

On the test laptop, the same steps but the back to back, as root over SSH
in a transient unit of the measurement's own, the person's own sound stack
untouched (the coordinator's ruling of 2026-12-27 on the review's finding
1): a PipeWire and a WirePlumber of the measurement's own, run from a
directory under `/run` that is removed at the end, each a transient unit,
with `PIPEWIRE_CONFIG_DIR` and `WIREPLUMBER_CONFIG_DIR` there and a runtime
directory there -- PipeWire's and WirePlumber's own configuration as Debian
ships it (`/usr/share/pipewire`, `/usr/share/wireplumber`; the image has
nothing under `/etc` for either), the two drop-ins of this block word for
word, and a WirePlumber profile of the measurement's own that keeps what
belongs to a person's session out (`inherits = [ policy, audio,
mixin.systemwide-session, mixin.stateless ]`, `monitor.alsa-midi =
disabled`: no D-Bus reservation, no logind, no state written). Silence is
played -- `pw-cat -p --raw --format s16 --rate 48000 --channels 2
--latency <frames> -` from `/dev/zero` -- for 4 s at 256, 1024 and
`pw-cat`'s own 100 ms, counted over 2 s each, then 62 s at 256 counted over
60 s, `pw-top -b` reading the graph throughout; the card's stream is read
from `/proc/asound/card0/pcm0p/sub0/status` every 100 ms, and the threads as
in QEMU. The card's mixer is stored with `alsactl` before and compared
after. It starts only where the card's playback stream reads closed -- the
person's sound stack playing nothing.

The comparison of `default.clock.allowed-rates` is the ignored test
`a_card_following_each_stream_s_rate_measured`: step 3 with the graph's
settings asked at run time to allow 44.1 kHz beside 48 kHz
(`pw-metadata -n settings 0 clock.allowed-rates '[ 44100 48000 ]'`), and
again as shipped.

## The runs

Every run this record cites, on 2026-12-27 (CET). A QEMU run's tree is the
base with the block's index as it stood when the run started (vm-qemu says
`dd308a64a9-dirty`; no fingerprint of the index is recorded), so a run is
named by its form; a laptop run's tree is the index's own (`git
write-tree`).

| Run | Test or step | Where | Tree | From -- to | Exit |
| --- | --- | --- | --- | --- | --- |
| 1 | the QEMU test, first form | atomos-build12 | dd308a64a9 + index, first form | 01:19 -- 01:36 | 101: 256 asked was given 1024, the VM's floor, which the form did not read yet |
| 2 | the QEMU test, the floor read | atomos-build10 | dd308a64a9 + index | 01:37 -- 01:56 | 0 |
| 3 | the QEMU test, the resume asserted | atomos-build10 | dd308a64a9 + index | 02:17 -- 02:27 | 0 |
| 4 | the comparison, first form | atomos-build3 | dd308a64a9 + index | 02:27 -- 02:45 | 0 (its measure of the gap was blind, replaced) |
| 5 | the QEMU test | atomos-build2 | dd308a64a9 + index | 02:48 -- 03:04 | 0 |
| 6 | the comparison, runs counted | atomos-build2 | dd308a64a9 + index | 03:04 -- 03:21 | 0 |
| 7 | the QEMU test, players by `pw-top` | atomos-build11 | dd308a64a9 + index | 03:37 -- 03:55 | 101: both players had one node ID, which PipeWire gives again |
| 8 | the comparison | atomos-build3 | dd308a64a9 + index | 03:55 -- 03:56 | 143, stopped for runs 9 and 10 |
| 9 | the QEMU test, final form | atomos-build7 | dd308a64a9 + index | 03:57 -- 04:17 | 0 |
| 10 | the comparison, final form | atomos-build8 | dd308a64a9 + index | 04:17 -- 04:35 | 0 |
| 11 | the QEMU test, its data loop held to its cycles (REQ-SOUND-4) | atomos-build16 | dd308a64a9 + index | 08:21 -- 08:39 | 0 |
| L1 | the laptop's steps | the test laptop | 819fbad352a7 | 08:12:28 -- 08:14:10 | 0; its `pw-top` readings lost to a fault of the procedure's, its silence's end stamped late, both mended for L2 |
| L2 | the laptop's steps | the test laptop | 819fbad352a7 | 08:15:36 -- 08:17:18 | 0 |
| L3 | the laptop's steps | the test laptop | 819fbad352a7 | 08:17:52 -- 08:19:34 | 0 |

## Results in QEMU

Run 9; run 11, the test in its final form with the data loop held to its
cycles, read the same (data loop 97, 96 and 63 wakeups in 2.02 s at 256,
1024 and 100 ms asked; back to back at 48000 Hz in one run, two players;
suspended 5.10 s after the last stream ended; 0 wakeups of every thread of
the three services over 10.08 to 10.09 s); runs 2, 3 and 5, earlier forms,
read the same quanta, rates and silences (suspended 5.02 to 5.10 s after the
last stream ended, 0 wakeups every time):

| Step | Read |
| --- | --- |
| The clock | `clock.rate` 48000, `clock.allowed-rates` `[ 48000 ]`, `clock.quantum` 1024, `clock.min-quantum` **1024** (the rule on `cpu.vm.name`), `clock.max-quantum` 2048; the drop-in `/etc/pipewire/pipewire.conf.d/61-atomos-clock.conf` read; the card's node `session.suspend-timeout-seconds = "5"`, `api.alsa.period-size = "1024"`, `api.alsa.headroom = "2048"` (WirePlumber's own for a virtual machine) |
| 256 asked | quantum 1024 at 48000 Hz, 46.9 cycles a second; `pw-play` itself shown at 256; the card's stream in one run, no interruption; PipeWire's xrun count 0; PipeWire's threads woken 196 times in 2.03 s (main 96+3, data loop 97+0) |
| 1024 asked | quantum 1024, 46.9 cycles a second; one run, no interruption, xruns 0; woken 233 times in 2.03 s (main 114+23, data loop 95+1) |
| `pw-play`'s own 100 ms | quantum 2048, 23.4 cycles a second; one run, no interruption, xruns 0; woken 141 times in 2.02 s (main 80+10, data loop 48+3) |
| Back to back, as shipped | both players ended 0, each followed the card's node (`pw-top`: one at 44100 Hz, one at 48000 Hz -- PipeWire gave the second the first's freed node ID); the card at 48000 Hz alone through both, in one run of its stream |
| Silence | suspended 5.06 s after the last stream ended, 6.13 s after its player of a 1 s tone was started; then over 10.10 to 10.12 s: PipeWire 0 (main, `module-rt`, data loop), WirePlumber 0 (six threads), the PulseAudio server 0 (three threads); the card's stream still closed after; a tone from the suspended graph running after 124 ms |

The data loop wakes once a cycle: 95 to 97 times in 2 s at 1024 frames
(46.9 cycles a second), 48 at 2048 (23.4). The count's 2 s begin once the
card's stream runs, while `pw-top`'s quantum is its last reading of the
window; where the graph changes its quantum inside the count, the two
describe different spans (run 2's 68 wakeups at 2048 were such a window). Its main thread wakes about as often while a
client plays, since each cycle's client is signalled and answers through
it.

## Results on the test laptop

Runs L2 and L3 (L1 read the same clock and silence):

| Step | L2 | L3 |
| --- | --- | --- |
| The clock | the drop-in read (`pw-config paths`: `61-atomos-clock.conf`); `clock.rate` 48000, `clock.allowed-rates` `[ 48000 ]`, `clock.quantum` 1024, `clock.min-quantum` **32**, `clock.max-quantum` 2048; the speaker's node `session.suspend-timeout-seconds = "5"` | the same |
| 256 asked | quantum **256** at 48000 Hz in every reading; data loop 379 wakeups in 2.02 s (187.6 a second; 187.5 cycles); xruns 0 | quantum 256; 379 in 2.01 s; xruns 0 |
| 1024 asked | quantum 1024; data loop 94 in 2.01 s (46.8 a second); **one xrun** counted on the card's node, between `pw-top`'s first and second reading of the window: as the graph went from 256 frames to 1024 with the card running | quantum 1024; 94 in 2.01 s; xruns 0 |
| `pw-cat`'s own 100 ms | quantum 2048; 47 in 2.01 s (23.4 a second); no further xrun | quantum 2048; 48; xruns 0 |
| 256 for 60 s | quantum 256 in all 63 readings; data loop 11253 wakeups in 60.01 s (**187.5 a second**, its cycles exactly), the main thread as many; **no xrun** over the window | the same counts; no xrun |
| Silence | the card's stream closed **5.11 s** after the last player ended; then over 10.03 s **0 wakeups** of every thread of the measurement's PipeWire (main, data loop) and WirePlumber (main, `gmain`, `pool-spawner`, data loop); a stream from the suspended graph running after 0.22 s | closed 5.11 s after; 0 wakeups over 10.04 s; running after 0.21 s |
| Left as found | both units ended, the mixer as stored before, the person's PipeWire the same processes, the card closed, the directory removed; no input on seat0 during the run (i8042 and the touchpad's interrupts unchanged) | the same |

The one xrun of L2 came where the graph's quantum changed from 256 to 1024
under a running card, and not again in L3; at 256 itself neither run had
one. It is said here, not judged: whether a change of quantum costs an xrun
on this card is 03-soundclocklaptop's to find with the kernel's scheduling
trace, beside the ten minutes under load.

## The comparison of the allowed rates

The ignored test `a_card_following_each_stream_s_rate_measured`, run 6
(run 10, the test's final form, read the same), each case started from a
suspended card, both players ending 0; the card's runs counted by the
kernel's `trigger_time`, a new value being the stream stopped and started
again:

| Allowed rates | The card's rates | Runs of the card's stream | Closed between |
| --- | --- | --- | --- |
| `[ 44100 48000 ]`, asked at run time | 44100, then 48000 | **2**: stopped and set up again at 42.77 s, one reading after the second player started | never read closed |
| `[ 48000 ]`, as shipped | 48000 throughout | **1** | never read closed |

A card let follow each stream's rate stops and sets up its stream again
when the rate changes: what the card held to play is dropped and it starts
anew from silence. That gap was below one reading's 50 ms interval on the
emulated card; on a real codec a restart is where clicks and a cut-off
start come from, and some drivers and Bluetooth links do not follow at all
(`pipewire.conf(5)`). As shipped the card runs on, and the 44.1 kHz stream
is resampled by PipeWire. Hence `[ 48000 ]`: what following buys --
44.1 kHz played without resampling -- is no gain a person hears, and its
cost is a restart of the card at every change of rate. (An earlier form of
the test said the time between the last reading of the first stream and
the first of the second; the card's node is not paused when idle,
`node.pause-on-idle = "false"`, so that time was one reading's interval in
both cases and said nothing. The count of runs replaced it.)

## Conclusion

- **48 kHz, one allowed rate, 1024 frames, 5 s:** each kept, as PipeWire
  and WirePlumber ship it, and written down by the media module
  (`61-atomos-clock.conf`, `61-atomos-silence.conf`) so that the graph keeps
  it when atomos builds PipeWire 1.6.12 and WirePlumber 0.5.21 itself
  (M24.23), and claimed (`media:sound/clock/*`,
  `media:sound/suspended_after_silence`).
- **Silence costs nothing:** with the card's node suspended, none of the
  three sound services woke once in 10 s.
- **A virtual machine's floor:** PipeWire's own rule gives no client less
  than 1024 frames there; atomos keeps it, as a guest's processors are not
  run on time and a smaller period is lost there first (measurement 0157).
- **On hardware, 256 is given:** the floor 32, a player asking for 256
  given 256, no xrun over 60 s of it on the test laptop, the data loop
  woken once a cycle.
- **47 a second is the graph's cycles, not the process:** PipeWire's data
  loop wakes once a cycle -- some 47 times a second at 1024 frames -- and
  its main thread, which answers the clients, about as often again while
  one plays; a client asking for less raises both for as long as it plays
  (187.5 a second at 256). REQ-SOUND-4 holds the data loop to it.

## Not measured here, and where it goes

- **256 frames for ten minutes under load without an xrun:** a speed bound,
  the test laptop's claim (CONTRIBUTING's rule on speed bounds in QEMU),
  queued as 03-soundclocklaptop (after soundlaptop's controller of M22.400):
  under a load of the test world's own -- threads computing on every
  processor, a bounded share of memory, writes to a file of its own -- named
  in its record, never a foreign `stress-ng`; with it, whether a change of
  quantum under a running card costs an xrun (L2's one).
- **`node.slow-resume` against a first syllable cut off:** a property of
  WirePlumber 0.5.19 and newer (desktopcompat's reading; not read here);
  the image's 0.5.8 has none. A cut-off start is the card's codec waking,
  which an emulated card does not show; it goes with M24.23's WirePlumber
  0.5.21 and the laptop.
- **A larger ceiling than 2048 frames** for players that ask for 100 ms
  or more would halve their cycles again: a battery measure on the laptop,
  not taken.
