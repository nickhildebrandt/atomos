# Attribution

| Upstream | Source | Version | Follows | Licence |
| --- | --- | --- | --- | --- |
| vocalis | git+https://gitlab.gnome.org/World/vocalis | 902c7ee099f63c91d5c8b901987825b869c0fffa | 902c7ee099f63c91d5c8b901987825b869c0fffa | GPL-2.0-or-later |

This crate, the model of the Sound Recorder of the atomos Desktop, is a port
of parts of **GNOME Sound Recorder**, as its `main` branch stands at commit
**902c7ee** (2026-09-03), where the project is named Vocalis (repository
<https://gitlab.gnome.org/World/vocalis>, formerly
<https://gitlab.gnome.org/GNOME/gnome-sound-recorder>). Its last release is
43.beta (2022); `docs/desktop/ports/sound-recorder.md` says why the port
follows `main`. GNOME is named here as the origin only.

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

## Authors

As upstream's about dialog names them: Christopher Davis, Meg Ford, Bilal
Elmoussaoui, Felipe Borges and Kavan Mevada (developers); Reda Lazri,
Garrett LeSage, Hylke Bons and Sam Hewitt (artists). Copyright 2013-2019
Meg Ford, 2019-2020 Bilal Elmoussaoui and Felipe Borges, 2024 Christopher
Davis.

## What was ported, file by file

- `src/utils.ts` (Copyright 2013 Meg Ford) -> `clock` (`formatTime`) and
  `age` (`displayDateTime`).
- `src/recorder.ts` (Copyright (c) 2013 Meg Ford) -> `profile` (the
  encoding profiles and channels), `naming` (the next free name), `peaks`
  (a level's decibels as a peak), `recorder` (the states of
  `src/recorderWidget.ts` and which commands each allows).
- `src/recording.ts` -> `peaks` (the waveform's cache, in a format of the
  port's own).
- `src/recordingList.ts` -> `listing` (the order of the list).
- `src/recordingListWidget.ts` -> `playback` (the seek arithmetic).
- `src/row.ts` -> `naming` (a name's check, new in the port).
- `src/waveform.ts` (Copyright 2013 Meg Ford, 2020 Kavan Mevada; based on
  code from Pitivi) -> `waveform` (where each bar is drawn).
- `src/window.ts` -> `deletions` (the deletions an undo may take back).
- The translatable messages of these files, by (context, msgid) -> `text`.

Upstream has no tests; the tests here are the port's own, and the rows of
`tests/fixtures/` name the upstream line each holds.

## What was left out

Everything that needs GStreamer, GIO or GTK, which is the program's
(`atomos-sound-recorder`).
