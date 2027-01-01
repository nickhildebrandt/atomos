# Attribution

| Upstream | Source | Version | Follows | Licence |
| --- | --- | --- | --- | --- |
| vocalis | git+https://gitlab.gnome.org/World/vocalis | 902c7ee099f63c91d5c8b901987825b869c0fffa | 902c7ee099f63c91d5c8b901987825b869c0fffa | GPL-2.0-or-later |

This crate, the Sound Recorder of the atomos Desktop, is a port of
**GNOME Sound Recorder**, as its `main` branch stands at the point the
manifest follows, where the project is named Vocalis (repository
<https://gitlab.gnome.org/World/vocalis>, formerly
<https://gitlab.gnome.org/GNOME/gnome-sound-recorder>), to Rust.
`docs/desktop/ports/sound-recorder.md` says why the port follows `main`
rather than the last release. GNOME is named here as the origin only; the
product is "Sound Recorder" of the atomos Desktop.

It ports the application in `src/*.ts` -- the application, the window, the
recorder and its page, the recordings and their list, the rows, the
waveform -- to Rust in `src/` (`## Files` names each upstream file and the
module it is in); what decides without GStreamer, GIO or GTK is the sibling
crate `atomos-sound-recorder-model`, which carries its own
`ATTRIBUTION.md`. Upstream's interface definitions `data/ui/window.ui`,
`recorder.ui` and `row.ui` are rewritten as `data/ui/window.ui`,
`recorder_page.ui` and `row.ui` for the port's widgets, and the main menu's
Format and Channel submenus as the preferences, `data/ui/preferences.ui`,
in their words. The stylesheet `data/style.css`, the settings schema, the
desktop entry and the AppStream metainfo are in `data/`; upstream's
`po/*.po`, of `main` and of the last release named Sound Recorder, are kept
by (context, msgid) in this crate's `po/`.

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

Files under another licence than the crate's:

- `data/de.ts13.atomos.SoundRecorder.metainfo.xml.in`: CC0-1.0, as
  upstream's `<metadata_license>` declares (`LICENSES/CC0-1.0.txt`).

### Authors, as upstream lists them

- Developers (the about dialog, `src/application.ts`): Christopher Davis,
  Meg Ford, Bilal Elmoussaoui, Felipe Borges, Kavan Mevada.
- Artists (the same dialog): Reda Lazri, Garrett LeSage, Hylke Bons, Sam
  Hewitt.
- Copyright, as the dialog states it: 2013-2019 Meg Ford, 2019-2020 Bilal
  Elmoussaoui and Felipe Borges, 2024 Christopher Davis.
- Copyright holders named in the headers of `src/*.ts`: Meg Ford (2013;
  `application.ts`, `main.ts`, `recorder.ts`, `utils.ts`, `waveform.ts`,
  `window.ts`), Giovanni Campagna (2013; `main.ts`), Kavan Mevada (2020;
  `waveform.ts`, which names code from Pitivi as its base).
- The translations: the translators named in the header of each upstream
  `po/*.po`, of `main` and of 43.beta.

The about dialog (the kit's) credits upstream's developers and artists as
upstream's own dialog lists them, without their addresses, under "Authors
of GNOME Sound Recorder", and names upstream's copyright as that dialog
states it, its licence (GPL-2.0-or-later) and the port's.

### Icons

The app icons `app.drey.Vocalis.svg` and `app.drey.Vocalis-symbolic.svg`
are renamed for the port's application ID, under `data/icons/`.

The two app icons carry no licence of their own in upstream's tree and are
therefore taken under upstream's GPL-2.0-or-later, and conveyed here under
GPL-3.0-or-later with the rest.

## What atomos changed

- The settings schema keeps upstream's two keys that something reads,
  beside the preferences' quality, microphone and folder; the window's
  size and maximised state are the compositor's to keep (decision 0361),
  and upstream's `window-size` and `window-position`, which nothing reads,
  are not kept.
- The M4A profile, which no setting reaches, is not kept: AAC is a
  patent-pool codec, which the desktop's question DQ-2 is to decide.
- The capture's role and icon go on `pulsesrc`'s own stream properties,
  not the `PULSE_PROP_*` environment: a process that sets its own
  environment once it has threads cannot do so safely.
- The help overlay's place is the kit's shortcuts dialog, built from the
  keys table (R7.4); the format and channels are preferences, as a primary
  menu has no setting (R23.2).
- Recordings are kept in `Recordings` in the person's music directory, or
  the folder the preferences choose, with their profile's extension; the
  preferences choose the microphone and show its level.
- One profile is built: no development profile, its ID, its icon
  (`app.drey.Vocalis.Devel.svg`) or its style class; the rows show
  Adwaita's seek icons, not upstream's own skip icons
  (`skip-back-symbolic.svg`, `skip-forward-symbolic.svg`, R10.3); no GJS
  launcher, no GResource bundle (the templates and the stylesheet are
  compiled in, R5.2), no screenshots and no release history.

## Not taken

- `vocalis:src/main.ts` -- the GJS launcher's `main()`, BSD-3-Clause: the
  program's `main.rs` is the kit's start-up, as every port's.

## Files

- `vocalis:src/application.ts` -> `src/application.rs` -- `Application`, unique as upstream's; the actions and the primary menu the kit's, quitting through the window's close request, the list read after the first frame: R7.1 and R23.2, and a recording in progress is finished rather than ended under the process
- `vocalis:src/application.ts` -> `src/devices.rs` -- the session's source, sink and device provider; the capture's role and icon as `pulsesrc`'s stream properties, not the environment: a program with threads cannot set its environment safely
- own -> `src/journal.rs`
- `vocalis:src/application.ts` -> `src/keys.rs` -- the accelerators, in one table with the shortcuts dialog's, Space and Delete one row each: R7.3, a key has one meaning
- `vocalis:data/ui/help-overlay.ui` -> `src/keys.rs` -- the shortcuts' sections and titles, the dialog built by the kit from the same table: R7.3
- own -> `src/lib.rs`
- own -> `src/main.rs`
- `vocalis:src/row.ts` -> `src/messages.rs` -- the export dialog's title and button, untranslated: the desktop's one message type (CONTRIBUTING §5d rule 28)
- `vocalis:src/window.ts` -> `src/messages.rs` -- the deletion's toast and its Undo, untranslated, the port's failures said beside them: a failure reaches the person as a toast
- `vocalis:data/ui/help-overlay.ui` -> `src/messages.rs` -- the shortcuts' titles and their context, untranslated: the shortcuts dialog is the kit's (R7.4)
- own -> `src/meter.rs` -- a microphone's level while the preferences show it, new in the port (decision 0143)
- `vocalis:src/application.ts` -> `src/places.rs` -- `RecordingsDir` and `CacheDir`; the recordings in the folder the preferences choose, made as each recording starts: upstream's own data directory was out of the person's sight (the port's D2), and a dangling link failed every recording (#164)
- `vocalis:src/recordingListWidget.ts` -> `src/player/imp.rs` -- the player's properties, signal and playbin, as a GTK 4 subclass: `GstPlayer` is deprecated since `GStreamer` 1.20
- `vocalis:src/window.ts` -> `src/player/imp.rs` -- the player's state, as a GTK 4 subclass: one recording at a time is played
- `vocalis:src/recordingListWidget.ts` -> `src/player/mod.rs` -- the play, pause and seek handlers; the position asked on the frame clock while playing: the waveform moves every frame and not at all at rest
- `vocalis:src/window.ts` -> `src/player/mod.rs` -- `GstPlayer`, played through `playbin3` made when first needed: `GstPlayer` is deprecated since `GStreamer` 1.20
- own -> `src/preferences/imp.rs` -- the preferences' rows and meter, new in the port (R23.10, decision 0143)
- `vocalis:data/ui/window.ui` -> `src/preferences/mod.rs` -- the main menu's Format and Channel submenus as an `AdwPreferencesDialog`, with the microphone, the quality and the folder new: a primary menu has no submenu and no setting (R23.2)
- `vocalis:src/recorder.ts` -> `src/recorder/imp.rs` -- the recorder's properties, signals and capture, as a GTK 4 subclass: the view model the recorder page shows
- `vocalis:src/recorder.ts` -> `src/recorder/mod.rs` -- `Recorder`, an explicit pipeline in the profile, quality and channels chosen, stopping waited for to the end of stream, the time from the `level` element's messages: decision 0296 point 6, no `encodebin`, so that a FLAC recording knows its length
- `vocalis:src/recorderWidget.ts` -> `src/recorder_page/imp.rs` -- the page's template children, as a GTK 4 subclass: the template is the port's `data/ui/recorder_page.ui`
- `vocalis:src/recorderWidget.ts` -> `src/recorder_page/mod.rs` -- `RecorderWidget`, the time pulsing by the kit's pulse while paused: the desktop's one pulse, which "reduce motion" stops (R20.6, the port's D10)
- `vocalis:data/ui/recorder.ui` -> `src/recorder_page/mod.rs` -- the page's waveform, time and buttons, written by the port's template: the commands are the window's `recorder.*` actions
- `vocalis:src/recording.ts` -> `src/recording/imp.rs` -- a recording's properties and file, as a GTK 4 subclass: the item the list holds
- `vocalis:src/recording.ts` -> `src/recording/mod.rs` -- `Recording`, made of what the directory's listing said, its name without its profile's extension: no synchronous query and no `Discoverer` per item (#93), the port's D3
- `vocalis:src/recordingList.ts` -> `src/recording_list.rs` -- `RecordingList`, read after the window's first frame, only regular files of sound listed: the folder is the person's music now (the port's D9)
- `vocalis:src/recording.ts` -> `src/recording_list.rs` -- the file operations, durations and waveforms one at a time, a waveform decoded when its row first opens, its cache held to the file and moved with a rename: upstream decoded every recording at once (#96, #128)
- `vocalis:src/row.ts` -> `src/row/imp.rs` -- the row's children, properties, actions and signal, as a GTK 4 subclass: the actions on the class act on the row the focus is in
- `vocalis:src/row.ts` -> `src/row/mod.rs` -- `Row`, the seek back seeking, a name that cannot be a file's refused with the reason, a row being renamed still usable: upstream's seek back did nothing, and the port's D1, D3, D4 and D5
- `vocalis:data/ui/row.ui` -> `src/row/mod.rs` -- the row's name, age, duration, waveform and buttons, written by the port's template: the commands are its `recording.*` actions
- `vocalis:data/app.drey.Vocalis.gschema.xml.in` -> `src/settings.rs` -- the schema's identifier and keys, the format and channels mirrored by enumerations and three keys added: the preferences need them, and the window's size is the compositor's (decision 0361)
- `vocalis:src/waveform.ts` -> `src/waveform/imp.rs` -- the waveform's properties, drawing, drag and keys, as a GTK 4 subclass: a slider for the keyboard and a screen reader
- `vocalis:src/waveform.ts` -> `src/waveform/mod.rs` -- `WaveForm`, drawn as GSK colour nodes in the widget's CSS colour, a slider the arrow keys move: `GtkStyleContext` is deprecated, and upstream's waveform could only be dragged
- `vocalis:src/window.ts` -> `src/window/imp.rs` -- the window's children, properties and actions, as a GTK 4 subclass: the template is the port's `data/ui/window.ui`
- `vocalis:src/window.ts` -> `src/window/mod.rs` -- `Window`, each deletion undone by its own toast, a recording finished before the window goes, suspend held off while recording, the recordings searched: upstream's #97, #119, #109 and #33, R23.4
- `vocalis:src/recordingListWidget.ts` -> `src/window/mod.rs` -- the list box and `rowActivated`, a row being renamed leaving the others to be opened: the port's D1
- `vocalis:data/ui/window.ui` -> `src/window/mod.rs` -- the empty page, the list and the recorder, the header bar's Record and the search bar: R23.4
