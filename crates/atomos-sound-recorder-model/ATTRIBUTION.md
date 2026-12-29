# Attribution

| Upstream | Source | Version | Follows | Licence |
| --- | --- | --- | --- | --- |
| vocalis | git+https://gitlab.gnome.org/World/vocalis | 902c7ee099f63c91d5c8b901987825b869c0fffa | 902c7ee099f63c91d5c8b901987825b869c0fffa | GPL-2.0-or-later |

This crate, the model of the Sound Recorder of the atomos Desktop, is a port
of parts of **GNOME Sound Recorder**, as its `main` branch stands at the
point the manifest follows, where the project is named Vocalis (repository
<https://gitlab.gnome.org/World/vocalis>, formerly
<https://gitlab.gnome.org/GNOME/gnome-sound-recorder>): what upstream
decides without GStreamer, GIO or GTK. `docs/desktop/ports/sound-recorder.md`
says why the port follows `main` rather than the last release. GNOME is
named here as the origin only. Everything that needs GStreamer, GIO or GTK
is the program's (`atomos-sound-recorder`), whose `ATTRIBUTION.md` names
what of upstream the app does not take.

## Licence

GNOME Sound Recorder is licensed GPL-2.0-or-later as a whole (`COPYING`,
`meson.build`, the metainfo's `project_license`). Its files say more
closely: `application.ts`, `recorder.ts`, `utils.ts`, `waveform.ts` and
`window.ts` are LGPL-2.0-or-later, which its section 3 lets be conveyed
under the GPL, version 2 or later; of the other files of `src/`, none
carries a licence header save `main.ts`, which is BSD-3-Clause and which
the port does not take (the program's `main.rs` is the kit's start-up, as every port's). This
crate is GPL-3.0-or-later, as every port of the atomos Desktop is (decision
0103), which both allow; the text is in `LICENSES/GPL-3.0-or-later.txt`.

The files ported here state: `src/utils.ts`, Copyright 2013 Meg Ford;
`src/recorder.ts`, Copyright (c) 2013 Meg Ford; `src/waveform.ts`,
Copyright 2013 Meg Ford, 2020 Kavan Mevada, based on code from Pitivi.

### Authors

As upstream's about dialog names them: Christopher Davis, Meg Ford, Bilal
Elmoussaoui, Felipe Borges and Kavan Mevada (developers); Reda Lazri,
Garrett LeSage, Hylke Bons and Sam Hewitt (artists). Copyright 2013-2019
Meg Ford, 2019-2020 Bilal Elmoussaoui and Felipe Borges, 2024 Christopher
Davis.

## What atomos changed

- A duration's hours count on past 23 and its tenths are one digit; an age
  is counted in calendar days of the person's time zone, not spans of 24
  hours (the port's D5).
- A name that cannot be a file's is refused with the reason before the
  file system is asked, and a recording's file carries its profile's
  extension, which the list does not show (#146, the port's D3).
- The waveform's cache is a binary file of the port's own, held to the
  recording's size and modification time, where upstream kept JSON keyed by
  the name alone (#128).
- A lossy profile has three steps of quality and FLAC one; MP3 is the
  codec's own stream headed by a Xing frame, not an ID3 container
  (decisions 0111 and 0143, measurement 0132); the M4A profile, which no
  setting reaches, is not kept.
- Stopping waits for the encoder's end of stream, a fourth state allowing
  nothing meanwhile; both seeks seek and land within the recording; every
  deletion is pending under a number of its own (#97, #119).
- The list holds only regular, visible files of sound (the port's D9), and
  recordings are kept in `Recordings` in the person's music directory (the
  owner's answer to Q10), where upstream kept them in its own data
  directory.
- Upstream has no tests; the tests here are the port's own, and the rows of
  `tests/fixtures/` name the upstream line each holds.

## Not taken

None.

## Files

- `vocalis:src/utils.ts` -> `src/age.rs` -- `displayDateTime`, its bounds unchanged, the days counted on the calendar: a recording of 23:00 yesterday read as today's (the port's D5, decision 0107)
- `vocalis:src/utils.ts` -> `src/clock.rs` -- `formatTime`, the hours counting on and the tenths one digit: upstream's `Date` wrapped the hours and wrote `5.23` for 523 ms
- own -> `src/command_line.rs`
- `vocalis:src/window.ts` -> `src/deletions.rs` -- the toasts' undo, each deletion pending under a number of its own and every pending one carried out at close: upstream's one handler undid the wrong recording (#97, #119)
- own -> `src/lib.rs`
- `vocalis:src/recordingList.ts` -> `src/listing.rs` -- `sortedInsert`'s order, unchanged; only regular, visible files of sound listed: the folder is the person's music now (the port's D9)
- own -> `src/location.rs` -- where recordings are kept, new in the port (the owner's answer to Q10)
- `vocalis:src/recorder.ts` -> `src/naming.rs` -- `Recorder.start`'s next free name and the file's extension: upstream's files had none, so no other program knew them for sound (#146)
- `vocalis:src/row.ts` -> `src/naming.rs` -- a typed name's check, new in the port: a name that cannot be a file's is refused with the reason before the file system is asked
- `vocalis:src/recorder.ts` -> `src/peaks.rs` -- a level's decibels as a peak, unchanged: `Math.pow(10, peak / 20)`
- `vocalis:src/recording.ts` -> `src/peaks.rs` -- the waveform's cache, in a binary format of the port's own held to the recording's size and time: upstream's JSON keyed by the name alone outlived a rename (#128)
- `vocalis:src/recordingListWidget.ts` -> `src/playback.rs` -- the seek handlers' arithmetic, landing within the recording: a seek forward past the end jumped back to the start
- `vocalis:src/row.ts` -> `src/playback.rs` -- `recording.seek-backward`, which here seeks: upstream's handler was the bare expression `RowState;`
- `vocalis:src/recorder.ts` -> `src/profile.rs` -- `EncodingProfiles` and `AudioChannels`, three steps of quality, MP3 the codec's own stream, M4A not kept: decisions 0111 and 0143, measurement 0132, DQ-2
- `vocalis:src/recorderWidget.ts` -> `src/recorder.rs` -- `RecorderState` and the `recorder.*` actions' enabled states, a fourth state while stopping: the encoder's end of stream is waited for
- own -> `src/text.rs`
- `vocalis:src/waveform.ts` -> `src/waveform.rs` -- `WaveForm.drawFunc`'s geometry, the first visible bar computed and a drag at the very start moving: upstream walked every peak, and moved only `if (this.lastX)`
