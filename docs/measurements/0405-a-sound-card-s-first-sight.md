# 0405 -- A sound card's first sight

**Date:** 2026-12-25
**Question:** alsa-utils' udev rule `90-alsa-restore.rules` writes a note
through a shell as an HD-audio card appears and runs `alsactl restore` for
each card, and its `alsa-restore.service` runs `alsactl restore` again at
boot and `alsactl store` at shutdown (roadmap M4.165). What does a card's
mixer hold, once the person's sound server has it, with that
initialisation and without it -- and so does the rule's work go, or does a
rule without a shell replace it?
**Answer:** **A rule replaces it: `alsactl init` for each card as udev adds
its control device**, written by the drivers module; alsa-utils' rule and
both units are left out by dpkg. On QEMU's Intel HD Audio card nothing
differs: with alsa-utils' rule, without any rule, and with the drivers
module's rule, the card's nine controls are the same once WirePlumber has
the card, at the person's volume and after a tone at full volume, and the
person's volume set before the card was taken away comes back as
WirePlumber's -- PipeWire sets every control ALSA's generic initialisation
sets. But on a card with a UCM profile -- the test laptop's `sof-hda-dsp`
among them -- `alsactl init` is the only program of an image that runs the
profile's boot sequences, its levels and switches and on SOF the DSP's
equaliser, dynamic range and beam-forming data: PipeWire 1.4.2 never asks
alsa-lib for `_boot`. So the initialisation stays, and only its form
changes. alsa-utils' `restore` never had a state to restore -- the
writable layer is memory -- and did `init`'s work after an error, and
Debian's rule cannot be read whole by udev (two `GOTO`s without their
label).

---

## Input

Debian 13 (trixie), as the images take it on 2026-12-25: `alsa-utils`
1.2.14-1, `alsa-ucm-conf` 1.2.14-1, `libasound2t64` 1.2.14-1+deb13u1,
`libspa-0.2-modules` and `pipewire` 1.4.2-1, `wireplumber` 0.5.8-2,
systemd 257.

The machine is the desktop session of the QEMU media test
(`crates/atomos-cli/tests/qemu/desktop_session.rs`), its configuration
naming `hardware: [audio]` beside `desktop`: two processors, 3 GiB, an
ICH9 HD Audio controller with QEMU's `hda-duplex` codec (`HDA:1af40022`,
"QEMU Generic", a line out and a line in, played into QEMU's `none`
backend), on atomos-build13 (AMD EPYC 9V45, KVM).

## How it was measured

`desktop_session::a_sound_card_s_first_sight_measured` (ignored; run with
`--ignored`), run [as a QEMU test is run](README.md#running-a-records-commands):

```text
cargo test --locked -p atomos-cli --features qemu --test qemu -- \
  desktop_session::a_sound_card_s_first_sight_measured --exact --ignored --nocapture
```

One boot, three sights of the same card, every reading on a line that
starts with `MEASURED 0405`:

1. **booted** -- the boot as the image makes it, once WirePlumber has made
   the card's sink the default;
2. **given back, no rule** -- every rule that initialises a card masked by
   a link to `/dev/null` of its name in `/etc/udev/rules.d` and udev told,
   then the card's PCI device unbound from `snd_hda_intel` and bound again:
   the driver probes it anew, and udev applies its rules to its control
   device as at a boot (`udevadm wait --settle /dev/snd/controlC0`);
3. **given back, its rules** -- the rules put back, the card unbound and
   bound again.

At each: `amixer -c 0 contents` (every control, as root),
`wpctl get-volume @DEFAULT_AUDIO_SINK@`, and then a three-second tone at
half the full scale played to the sink at volume 1.0 with its level at the
sink's monitor (the media test's `a_tone_plays_through_the_card`) and the
controls again. Before each return of the card the person's volume is set
to 0.37 through WirePlumber, a value no default has. Beside them: the
state directory and the units (`findmnt`, `systemctl show`), `udevadm
verify` of each rule, `udevadm test --action=add` of the control device,
and the journal of udev, the units and `alsactl`.

Two images, built from the same tree but for this block: **before** (the
drivers module writing no rule, dpkg's filters without alsa-utils' files:
alsa-utils' rule and units as Debian ships them) and **after** (this
block).

A departure from the brief, which asked for a volume change and a reboot:
the card is taken from its driver and given back instead. A reboot of an
atomos machine starts from the image again -- its writable layer is
memory -- so it would show the boot sight again and nothing of a state
kept across it; the return of the card puts the driver's defaults on its
controls and lets udev apply its rules to it as at a boot, within one
session whose WirePlumber state holds the person's volume, and so says
whose each level is. What a boot alone does is the **booted** sight.

## Results

### The state there is to restore

| | before | after |
| --- | --- | --- |
| `/var/lib/alsa` | on `/`, the overlay (memory), empty | -- |
| `alsa-restore.service` | loaded, active, ran at 9.49 s, `ExecMainStatus=99` | not found |
| `alsa-state.service` | loaded, not started (`ConditionPathExists=/etc/alsa/state-daemon.conf`) | not found |
| `/run/udev/alsa-hda-analog-card` | `ALSA_CARD_HDA_ANALOG=0` | -- |

`alsa-restore.service` said: `Cannot open /var/lib/alsa/asound.state for
reading: No such file or directory`, `Found hardware: "HDA-Intel" "QEMU
Generic" ...`, `Hardware is initialized using a generic method`. PipeWire
and WirePlumber started at 11.5 s, after it.

### The rule as udev reads it

| | before (`/usr/lib/udev/rules.d/90-alsa-restore.rules`) | after (`/etc/udev/rules.d/90-atomos-alsa-init.rules`) |
| --- | --- | --- |
| `udevadm verify` | fails: lines 18 and 22 `GOTO="alsa_restore_std" has no matching label, ignoring` (the line dropped), line 26 `LABEL="alsa_restore_go" is unused` | passes (`Success: 1`, `Fail: 0`) |
| Programs `udevadm test` queues for `controlC0` | `/bin/sh -c 'echo ALSA_CARD_HDA_ANALOG=0 >> /run/udev/alsa-hda-analog-card'`, `/usr/sbin/alsactl ... restore 0` | `/usr/sbin/alsactl -E HOME=/run/alsa -E XDG_RUNTIME_DIR=/run/alsa/runtime init 0` |
| Its exit, at boot and at the card's return | 99, 99 (`failed with exit code 99`) | 99, 99 (`failed with exit code 99`) |

Debian's file has `LABEL="alsa_restore_go"` twice and no
`alsa_restore_std`; alsa-utils' own template of 1.2.14 has both. With the
two `GOTO`s dropped, every card falls through into the ACP branch, which
reads the note: on a machine where an HD-audio card with a playback PCM 0
appeared, every later card -- an HDMI card, a USB headset plugged in --
is not initialised, and the HD-audio card is initialised again in its place
while the sound server holds it. Read from the rule and udev's account of
it; QEMU's one card cannot show it.

### The card's controls

QEMU's codec has nine controls: two jacks (`Line Out Phantom Jack`, `Line
Phantom Jack`), `Master Playback Switch` and `Volume` (0 to 74), `PCM
Playback Volume` (0 to 255), `Capture Switch` and `Volume` (0 to 74), and
the two channel maps.

| Sights compared | before | after |
| --- | --- | --- |
| booted (0.40) against given back, its rules (0.37) | 1 of 9 differ: `Master Playback Volume` 51,51 against 49,49 | 1 of 9 differ: `Master Playback Volume` 51,51 against 49,49 |
| given back, no rule (0.37) against given back, its rules (0.37) | 0 of 9 | 0 of 9 |
| booted, after a tone (1.00) against given back, no rule, after a tone | 0 of 9 | 1 of 9 differ: `Playback Channel Map` 0,0 against 3,4 |
| booted, after a tone against given back, its rules, after a tone | 0 of 9 | 1 of 9 differ: `Playback Channel Map` 0,0 against 3,4 |
| given back, no rule, after a tone against given back, its rules, after a tone | 0 of 9 | 0 of 9 |

At volume 1.0 every sight holds `Master Playback Volume` 74,74, `PCM
Playback Volume` 255,255, both switches on and `Capture Volume` 74,74; the
one setting that differs is the person's volume, 0.40 at the boot and 0.37
after it. `Playback Channel Map` is no setting: a read-only control that
says the channel map of the playback stream while one is open (3,4, front
left and right) and 0,0 once PipeWire has closed it, so it says only
whether the sink had been suspended yet when the sight was taken.
WirePlumber's volume after each return of the card is 0.37, the one set
before it (held by the test). The tone's RMS at the sink's monitor is
0.3536 at every sight, half the full scale over the square root of two:
the monitor carries the stream before the card's mixer, so it says that
the tone played, not how loud the card made it; the card's level is its
controls'.

### A card with a UCM profile

Not measured on hardware: the one such card open to the project is the
test laptop's `sof-hda-dsp`, which only QA runs. Read instead, from the
sources of the versions above:

- `alsactl restore` without a state file (`alsactl/state.c`,
  `load_state`) runs `init` for each card with `FLAG_UCM_FBOOT |
  FLAG_UCM_BOOT`, then says `Cannot open ...` and fails -- with 99 on
  QEMU's card, as measured above, its generic initialisation's exit;
  `alsactl init` (`alsactl.c`) runs the same `init` with the same flags.
  `init` (`init_ucm.c`) opens the card's UCM and sets `_fboot` and
  `_boot`, its `FixedBootSequence` and `BootSequence`, and falls back to
  ALSA's database (`/usr/share/alsa/init/00main`) where the card has no
  UCM; that database names two laptop models and otherwise initialises
  "using a generic method" and exits 99.
- alsa-lib's `snd_use_case_mgr_open` (`src/ucm/main.c`) runs no
  sequence; only `snd_use_case_set(..., "_boot")` and `"_fboot"` do.
  PipeWire 1.4.2's ALSA plugin (`libspa-alsa.so`; `spa/plugins/alsa/acp/
  alsa-ucm.c`) never names either.
- alsa-ucm-conf 1.2.14's `sof-hda-dsp.conf` boot sequence sets `Master
  Playback Volume` 60 % and on, `Speaker` and `Headphone Playback Volume`
  60 % and off, `Capture Volume` 60 % (`HDA/init.conf`), `Dmic0 Capture
  Volume` 70 % and on, and runs the DSP's `SofEqBootSetup`,
  `SofDrcBootSetup` and `SofBeamformerBootSetup` for the microphones. The
  levels on a route's path PipeWire sets again as it opens the card; the
  DSP's data nothing else sets.
- alsa-ucm-conf's `HDA-Intel.conf` uses UCM for an HD-audio card only where
  an AMD ACP digital microphone's card exists (`find-card`), and then takes
  the microphone into the HD-audio card's profile: why alsa-utils' rule
  initialises the HD-audio card again when the microphone's card appears.

## Conclusion

The initialisation stays: on a UCM card it is what sets the card's boot
state, the DSP's data among it, and on every other card it costs nothing
PipeWire does not set again. It runs as `alsactl init <card>` from the
drivers module's rule (`crates/atomos-modules/src/drivers.rs`,
`ALSA_INIT_TEXT`), with every card initialised where an AMD ACP digital
microphone's card appears; dpkg leaves out alsa-utils' rule and its two
units (`crates/atomos-modules/src/apt.rs`), which could only restore a
state no atomos machine keeps. On a card ALSA's database does not name and
UCM does not either, as QEMU's, `alsactl init` still exits 99 and udev says
so, as `restore` did. To be confirmed on the test laptop by QA: the rule
runs `alsactl init 0` for `sof-hda-dsp` and exits 0, and the controls the
boot sequence names hold its values before the session's sound server
opens the card.
