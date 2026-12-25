# 0363 -- Sound through a plug, a wake and a restart

**Date:** 2026-12-24
**Question:** Does a person's sound go on when a USB sound card is
plugged in and pulled out while a stream plays, when the machine sleeps
and wakes while it plays, and when PipeWire's `PulseAudio` server and its
session manager are restarted under the programs that play (the owner's
"the sound stack rock solid", D-20261224-0540; desktopcompat G4)? And how
long is the silence a person hears at each?
**Answer:** **Yes, at every step but one program's -- the plug once
atomos ranks a plugged-in device above the machine's own.** By its own
ranks WirePlumber 0.5.8 gives a USB card plugged in nothing: it ranks it as
the machine's own card (`priority.session` 1009 both) and keeps the
default no person changed (runs 3 to 9). With the media module's policy
(`61-atomos-plugged-in.conf`, a USB or Bluetooth device's own profiles at
1500; the coordinator's ruling of 2026-12-25) a USB card plugged in with
nobody's choice takes the default and the tone 0.45 to 0.52 s after the
reading before the plug, and pulled out gives it back; a choice made by
hand wins through pulls and plugs (run f1-1). Chosen by hand, a card
takes the tone 0.17 to 0.27 s after the reading before the choice; pulled out, the machine's card plays
it again 0.05 to 0.08 s after the reading before the pull; plugged into
the same port again, the person's choice holds and the tone runs on it
0.45 to 0.46 s after the reading before the plug. A hundred wakes, four
times: each time the card's stream was running again, its sink's monitor
carried the tone and its source ran as it was recorded from, before the
first look after the wake (0.00 to 0.02 s), its pointer moving. The restarts: the native
stream never noticed `pipewire-pulse`'s; the Settings' client was back
2.3 s after it; the Clocks' bell **fell silent** (`pa_stream_writable_size()
failed: Connection terminated`) -- mended, it rings on with the server's
successor 0.33 to 0.47 s after; the Sound Recorder's capture lost its
source -- mended, a source made anew captures 0.47 s after; Chromium's `<audio>` ends in
`AUDIO_RENDERER_ERROR` and tells the page (its `error` event,
`MEDIA_ERR_DECODE`, 1.03 to 1.05 s after), and does not play again by
itself; the page opened anew in the same Chromium, as a person reloads it,
plays. WirePlumber's restart took every stream off
its sink for 0.35 to 0.71 s, after which the successor linked each again.

---

## Input and hardware

- **Hardware:** Azure build VMs `atomos-build13` and `atomos-build19`,
  AMD EPYC 9V45, 64 vCPUs, Linux 6.12.122 (Debian 13 cloud kernel); QEMU
  10.0.13 (Debian's `1:10.0.13+ds-0+deb13u1`), KVM.
- **The machine:** the desktop machine's own hardware (`its_hardware`:
  two processors, 3 GiB, standard VGA), its sound card QEMU's ICH9 Intel
  HD Audio with `hda-duplex`, and for the plug an xHCI controller whose
  last USB 2 port takes QEMU's `usb-audio` over QMP (`device_add`
  `usb-audio,bus=usb.0,port=4,audiodev=sound`; `Sound::HdaAndUsbPort`),
  both cards played into QEMU's `none` backend.
- **The image:** the desktop example's, built from the tree under test:
  Debian 13's PipeWire 1.4.2 and WirePlumber 0.5.8 as `ada`'s user units
  with the media module's drop-ins, `pipewire-pulse` started by its
  socket, Chromium from Debian 13.
- **The tone:** one second of 1000 Hz at half the full scale, 48 kHz, one
  channel of 16-bit samples, played again and again into `pw-cat --raw`
  by a transient unit of `ada`'s (`tone`), with no target of its own.

## Command

```
~/tcc/atomos-coordination/vm-qemu.sh <worktree> -- -p atomos-cli --features qemu \
    --test qemu -- --show-output \
    desktop_session::a_playing_stream_follows_a_usb_sound_card_plugged_in_and_pulled_out \
    desktop_session::a_playing_stream_plays_on_after_each_of_a_hundred_wakes \
    desktop_session::the_sound_services_restarted_under_playing_programs_come_back
```

Every number below is a line of the run that starts with `MEASURED 0363`.

## Method

- **Where the tone plays:** `pw-dump` read whole (`Graph`): the default
  sink as the `default` metadata says it, the sinks the tone's node is
  linked to, each node's state and `priority.session`, and each client's
  program (`application.process.binary`, or `application.id`, which the
  Settings name their client by).
- **When a card plays:** the kernel's status of each card's first playback
  stream (`/proc/asound/card<n>/pcm0p/sub0/status`) read every 0.05 s on
  the guest's boot clock, from the moment the host acts on the machine
  -- the script says it is ready, then QMP plugs or pulls the card --
  until the card that is to play runs at twenty readings in a row, its
  pointer (`hw_ptr`) moving at each, and no reading after its first
  running one finding it not; while the USB card arrives unchosen, the
  machine's card runs at every reading. The time is the first reading that finds it
  running, from the first reading -- taken just before the host acts, so
  it holds the way of the SSH line or the QMP command.
- **A wake:** `systemctl suspend` through logind, QEMU's `SUSPEND`, then
  `system_wakeup` and its `WAKEUP` (QEMU answers the command after the
  machine woke: the event comes before the answer, and both are read);
  then the card's stream state read twice a reading's interval apart, its
  pointer moving between, the sink's node state and one 0.6 s
  recording of the sink's monitor, its tone's frequency and level; then a
  recording from the default source, the card's capture stream's state
  and the source node's state while it records.
- **A program that plays:** a running output stream of its own linked to
  a running sink -- a stream left unlinked runs into nothing; a client of
  its own for the Settings, which only show the page.
- **A restart:** before it, Chromium started anew in a unit of its own and
  every program waited for until it plays; `systemctl --user restart` of
  the unit, its main process read before and after (another, and not 0:
  restarted); then `pw-dump` sixty times about 0.35 s apart -- a program
  is back from the first reading of the last stretch that found it, fewer
  than four readings in a row missing within it; the programs'
  journal (`journalctl -o short-monotonic`) read after; then one second of
  the default sink's monitor and `wpctl get-volume`. After the
  `PulseAudio` server's, the page is opened again in the same Chromium, as
  a person reloads it, and the graph read twenty times.
- **The bounds:** 30 s for the pull and 15 s for a restart are liveness
  bounds -- a speed bound judged in QEMU is none of a person's machine's;
  the times are measured and said, and a speed bound is the laptop's
  claim.

## Results

### The plug under the media module's policy (run f1-1, 2026-12-25)

| Step | What the readings say |
| --- | --- |
| plugged in, nobody's choice | `priority.session` 1009 for the machine's card, 1500 for the USB card; card 1 running 0.520 s after the reading before the plug, the default the USB card's, its monitor 1000.00 Hz at an RMS of 0.3536, volume 0.40; card 0 closed |
| pulled out | card 0 running 0.080 s after the reading before the pull |
| plugged in again, nobody's choice | card 1 running 0.450 s after |
| the machine's card chosen by hand | card 0 running 0.190 s after the choice's reading |
| then the USB card pulled out, and plugged in again | card 0 running at all 60 and all 67 readings, the default its own: the choice wins |
| the USB card chosen by hand | card 1 running 0.180 s after; card 0 closed |
| pulled out | card 0 running 0.070 s after |
| plugged in again | card 1 running 0.450 s after, the choice kept for the device; its monitor carries the tone |
| pulled out at the end | card 0 running 0.070 s after; its monitor 1000.00 Hz at an RMS of 0.3536 |

No break and no standing pointer after a card took the tone. A display's
sound, which the policy leaves at WirePlumber's own rank, QEMU has no card
for; the module's own test holds the policy to it.

### The plug by WirePlumber's own ranks (runs 3, 4, 7 and 9; atomos-build12, atomos-build13 and atomos-build19)

| Step | What the readings say |
| --- | --- |
| plugged in the first time | the USB sink listed, `suspended`; the default and the tone stay on the machine's card, whose stream ran at every one of 68 readings with its pointer moving (run 9); `priority.session` 1009 for both |
| the USB card chosen (`wpctl set-default`) | card 1 running 0.270 s after the reading before the choice (runs 3, 4, 9: 0.170, 0.180, 0.200 s); its sink's monitor 1000.00 Hz at an RMS of 0.3536, volume 0.40 |
| the machine's card left idle | its stream closed 3.56 and 3.65 s later (runs 3, 4); in run 7 already closed at the first look |
| pulled out | card 0 running 0.070 s after the reading before the pull (runs 3, 4, 9: 0.080, 0.070, 0.050 s) |
| plugged into the same port again | the default the USB card's, card 1 running 0.450 s after the reading before the plug (run 4: 0.460 s, run 9: 0.450 s); its monitor carries the tone |
| pulled out again | card 0 running 0.060 s after (run 4: 0.070 s, run 9: 0.080 s); its monitor 1000.00 Hz at an RMS of 0.3536 |

Every run's pointer moved at every reading that found a card running, and
in run 9 no card that took the tone was found not running after it.

Plugged into another port (run 3, before the port was fixed), the same
card was named `...-0000_00_1c.0-2-00` in place of `...-1-00`: WirePlumber
took it for another device and did not restore the person's choice.

### A hundred wakes (runs 3, 4, 7 and 9)

400 of 400 wakes: the card's stream `RUNNING`, the sink's node `running`,
the monitor 1000.00 Hz at an RMS of 0.3536; the stream running 0.000 s
after the first look (median 0.000 to 0.010 s, most 0.020 s) -- the look comes
after the login over SSH, by which time PipeWire had resumed. Run 7 also
recorded from the source at each of its hundred, and run 9 again: the
capture stream `RUNNING` and the source's node `running` every time; run 9
read the playback stream twice a reading's interval apart at each, its
pointer moving all hundred times.

Run f1-2 (atomos-build19, 2026-12-25) also read the volume a person hears
of the card's sink after each wake (`wpctl get-volume`): 100 of 100 at
`Volume: 0.40`, not muted, with the stream, the sink, the tone (1000.00 Hz,
an RMS of 0.3536) and the capture as before; the stream running 0.000 s
after the first look (median 0.000 s, most 0.020 s).

### The restarts

Run 7 (atomos-build13), seconds after the restart was asked, the graph
read 60 times:

| Program | `pipewire-pulse` restarted (process 689, then 4564) | WirePlumber restarted (process 687, then 5399) |
| --- | --- | --- |
| `pw-cat`'s tone (native) | playing at every reading (first 0.05 s) | off its sink at 2 readings, playing again 0.71 s |
| Chromium's `<audio>` | never again; the page told 1.03 s after (`tone error 3 PipelineStatus::AUDIO_RENDERER_ERROR`, then `tone pause`) | (Chromium started anew before) off at 2 readings, playing again 0.71 s |
| the alarm's bell | playing again 0.34 s (rung on by the mend) | playing again 0.71 s |
| the Settings' client | connected again 2.27 s (run 3: 2.27 s, run 4: 2.32 s) | connected throughout (first 0.11 s) |
| the default sink's monitor after | an RMS of 0.3653, volume 0.40 | an RMS of 0.3993, volume 0.40 |

The monitor's frequency after a restart is that of the tone, Chromium's
and the bell's sounds together, and is said, not judged.

Run f1-2 (atomos-build19, 2026-12-25) watched the Sound Recorder's capture
too -- its preferences' level meter, which captures the microphone through
the same `pulsesrc` source a recording does, a `Stream/Input/Audio`
running and fed by the running source: at `pipewire-pulse`'s restart
(process 673, then 4257) it captured again 0.470 s after (missing at one
reading), its journal saying `the level's sound server went, and it is
measured on with its successor: Disconnected: Connection terminated`; at
WirePlumber's (670, then 5058) again 0.712 s after, as every stream. The
others as before: the tone throughout and from 0.71 s, the bell 0.47 and
0.71 s, the Settings 2.33 s and throughout, Chromium's page told 1.13 s
after, the page opened anew played at 19 of 20 readings.

Before the mend (run 4) the bell did not come back after `pipewire-pulse`'s
restart: its pipeline ended on the sink's error. Chromium's log at the
restart: `MixableOutputStream: Error during independent playback`, `pa_operation
is nullptr`, `PipelineStatus::AUDIO_RENDERER_ERROR`.

Run 8 (atomos-build13), the same claim again: `pipewire-pulse` (process
679, then 4710): the tone at every reading, the bell again 0.33 s, the
Settings 2.25 s, Chromium's page told 1.04 s after; WirePlumber (674,
then 5468): every stream off its sink at one or two readings, playing
again 0.35 s, the Settings throughout. **The page opened anew** in the
same Chromium after the `PulseAudio` server's restart (`chromium` run in
`ada`'s manager, which hands it to the browser that runs; exit 0): Chromium
played at 19 of the 20 readings after it, its page saying `tone playing`.
Run 9, the last stretch judged and Chromium's report allowed at the
`PulseAudio` server's restart alone: `pipewire-pulse` (694, then 4627):
the tone throughout, the bell from 0.36 s, the Settings from 2.31 s,
Chromium's page told 1.05 s after, the page opened anew played at 20 of
20 readings; WirePlumber (692, then 5438): every stream from 0.35 s, the
Settings throughout. Run 7 opened it from the SSH login, outside the person's manager, where
`chromium` ended with 1 and no page opened -- so run 4's reading of the
same, "a page opened after the restart plays nothing", was no page
opened at all, and is withdrawn.

**The bell's repeat** (2026-12-26): the bell played each repeat of its
1.02 s sound (`beep-beep.oga`) in a pipeline made anew -- a stream made
anew about every second, its ports' IDs changing each second (`pw-link
-lI` read each second on atomos-build19: 66, 66, 78, 56) -- and
WirePlumber's restart leaves the graph without a sink for about half a
second. On atomos-build12 a repeat began 0.43 s after the restart was
asked: `the bell fell silent: the bell's sound failed as it played:
Failed to connect stream: No such entity`, and the bell never held again
while every other stream did from 0.734 s. In QA's look on 8513385bbc
(atomos-build24) no stream held again until 271.245 s after the restart:
the readings' second `pw-dump` ended only then (the restart's SSH
session lasted from 129.0 to 416.3 s of the boot clock, for readings
that take 21 s), Chromium's page said no `tone waiting` from 128.1 to
411.5 s where it says one each 10.15 s, and the graph came back 0.3 s
after the alarm's five minutes of ringing ended (`atomos-wake` asking for
the next day's wake at 399.99 s), the bell's stream the one thing gone
then. Mended: a sound that is to go on plays in one pipeline for the
whole ring, sought to its start as a segment, and again at each
segment's end, so that it holds one stream from its first sound to its
stop. Held so, the stream the bell made at `pipewire-pulse`'s restart
showed what it was (atomos-build13, the bell's objects read whole):
`autoaudiosink` had taken OpenAL Soft's sink, not `pulsesink` -- a client
of PipeWire's own in the bell's process (`core.name`
`pipewire-ada-2673`, no `client.api`), its node `node.loop.name`
`ALSoftP1`, `media.role` `Game`, `target.object` 52, and no
`application.process.binary` -- where the readings found the bell by its
client alone. Mended too: the bell names `pulsesink`, as the Camera's
shutter does, and stops the pipeline that lost its server before it
makes the successor, so that the lost connection, which `pulsesink`
shares among a program's sinks, is gone first.

## Consequences

- **The bell rings on** (`atomos-clocks-alarms`, `bell.rs`): where its
  sink says it lost its server after it played, the sound is played again
  by a new pipeline, whose `pulsesink` connects to the socket the
  person's manager holds and starts the successor on -- once, until that
  sound reaches its end; a second loss before it, a sink that fails
  before it played, and any other part's failure still silence it.
- **The bell holds one stream while it rings** (`bell.rs`): a sound that
  is to go on loops in its one pipeline by segment seeks, in place of a
  pipeline, and so a stream, made anew for each repeat, which a
  WirePlumber restart could catch without a sink; it plays on
  `pulsesink`, never on whatever sink `autoaudiosink` finds open.
- **The bounds in QEMU are liveness bounds** (offload rules, "a speed
  bound judged in QEMU is liveness only"): the times measured here are
  said, and a bound on them is the laptop's claim (roadmap M22.400).
- **Chromium's audio after a `PulseAudio` server's restart** is Chromium's
  to mend: the element that played is told (its `error` event) and does
  not play again by itself; a page opened anew in the same browser plays.
  Measured, and judged by what it says.
- **The Sound Recorder captures on** (`atomos-sound-recorder`,
  `devices.rs`): a recording's or the level meter's `pulsesrc` that lost
  its server after it sent sound is replaced by one made anew of the same
  microphone, once until that one sends sound, and the recording goes on
  into the same file. Its list of microphones after such a restart is
  measurement 0232's gap, still open (M22.300).
- **WirePlumber's restart is a short silence** for every stream (0.35 to
  0.71 s in QEMU): its links go with it, and its successor links each
  stream again.
- **A sound device plugged in takes the sound** (`atomos-modules`,
  `media.rs`, `61-atomos-plugged-in.conf`): WirePlumber's own rules rank
  a USB or Bluetooth device's own profiles at 1500 (sinks) and 2500
  (sources), above the machine's cards (1009/2009) and BlueZ' own
  (1010/2010); a display's sound (HDMI, `DisplayPort`) keeps its lower
  rank. A choice made by hand outranks both (WirePlumber's stored and
  selected defaults), so no script of ours is needed.
- **A USB card in another port is another device** to WirePlumber 0.5.8:
  a person's choice is kept by the node's name, which holds the port.

## Open

- The laptop's headphone jack (desktopcompat B02, the brief's (b)): no
  claim of the hardware harness can plug a jack, and the kernel's jack
  control is read-only to a program; it needs a person's hand.
- The tone after each of the laptop's wakes and the UCM's EQ/DRC controls
  set after the profile (alsa-ucm-conf #961): the laptop's claims, asked
  by the hardware controller over SSH between the harness's cycles
  (block soundlaptop, M22.400).
- Measurement 0232's gap, a server that ends after the provider started
  leaving the Sound Recorder's list of microphones as it was, stays
  M22.300's; its capture goes on (above).
