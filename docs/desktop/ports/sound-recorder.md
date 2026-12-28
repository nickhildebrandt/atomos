# Porting GNOME Sound Recorder (Vocalis, main at 902c7ee)

The porting specification of `atomos-sound-recorder` and
`atomos-sound-recorder-model` ([the playbook](../porting.md), step 0.2):
which upstream is ported and why, the map of its files to Rust modules, its
windows, settings and translations, what is dropped, and the list of
upstream's bugs and weaknesses the port fixes (**F**) or leaves to a product
decision (**D**). It was written before the first line of the port; the
crates' own documentation says what each module is now, and
`ATTRIBUTION.md` beside each manifest what it ports. Where the port departs
from this plan, the crate's documentation is right and this page is the
record of what was planned.

## 1. Which upstream

GNOME Sound Recorder's last release is **43.beta** (2022-08-07); Debian 13
ships it, which is why the GNOME module of 2026-12-16 struck the app
([decided.md](../../planning/decided.md), "The desktop"). The project did not
stop: its `main` branch was ported to TypeScript, renamed **Vocalis**
(`app.drey.Vocalis`, moved to GNOME World) and carried 136 commits past
43.beta, the last on 2026-09-03 -- libadwaita 1.5's dialogs, the accent
colours, fixes of the export, of deleting and closing, and the translations
of 2023 to 2026. No release was tagged from it.

The port follows `main` at **902c7ee** (2026-09-03), the newest code and the
newest translations, and records the commit in `ATTRIBUTION.md`. 43.beta
would mean porting `GtkFileChooserNative`, `AdwMessageDialog` and code that
`main` has since fixed. The strike of 2026-12-16 was a judgement of Debian's
package (a 2022 beta); a port of the maintained branch is a different object,
and the coordinator assigned it.

The app keeps its generic name, **Sound Recorder** (R1.1): "Vocalis" is a
brand, and 41 of upstream's 63 catalogues still translate the messages that
say "Sound Recorder", against 22 that say "Vocalis".

| | |
|---|---|
| App id | `de.ts13.atomos.SoundRecorder` |
| Domain | `atomos-sound-recorder` |
| Program | `atomos-sound-recorder` |
| Upstream licence | GPL-2.0-or-later (the code), CC0-1.0 (the metainfo) |
| Port's licence | GPL-3.0-or-later (decision 0103) |

## 2. Architecture map

Upstream is 2,240 lines of TypeScript in eleven files, four interface
definitions (658 lines), a stylesheet (29 lines) and no tests. GStreamer does
the recording, the playback, the durations and the waveforms.

| Upstream file (lines) | What it holds | Rust target |
|---|---|---|
| `src/main.ts` (34) | `main()` | app `main.rs` |
| `src/application.ts` (197) | `Adw.Application`: directories, settings, `--version`, actions and keys, about dialog, `PULSE_PROP_*` environment | app `application.rs`, `keys.rs`, `places.rs`, `settings.rs`, `devices.rs` (the session's source, sink and sound server); new in the port: `meter.rs` (a microphone's level), `preferences/`; model `location.rs` and `command_line.rs` (the tree); the session's sources in the shared crate `atomos-microphones` (`choice.rs`, `found.rs`, `server.rs`, `follower/`), which the Camera uses too |
| `src/window.ts` (254) | the window: empty, list or recorder page; the delete toasts and their undo; closing | app `window/`; model `deletions.rs` |
| `src/recorder.ts` (343) | the capture pipeline (`pulsesrc ! audioconvert ! level ! encodebin ! filesink`), the encoding profiles, the next free name, the peaks | app `recorder/` (pipeline), model `profile.rs`, `naming.rs`, `peaks.rs`, `recorder.rs` (states) |
| `src/recorderWidget.ts` (211) | the recorder page: time, waveform, the `recorder.*` actions, the delete question | app `recorder_page/`, `window/` (the question) |
| `src/recording.ts` (252) | one recording: file, name, times, duration (a `Discoverer` each), peaks and their cache, rename, delete, export | app `recording/` (the view model), `recording_list.rs` (durations, waveforms, caches, files); model `peaks.rs` (cache format) |
| `src/recordingList.ts` (117) | the `Gio.ListStore` of recordings: enumeration, directory monitor, sorted insert | app `recording_list.rs`; model `listing.rs` |
| `src/recordingListWidget.ts` (182) | the list box, the player's state into the rows, expanding a row, seeking | app `window/` (the list box), `player/` (`playbin3`); model `playback.rs` |
| `src/row.ts` (340) | one row: name, date, duration, waveform, the `recording.*` actions, rename and export | app `row/`; model `naming.rs` (a name's check) |
| `src/waveform.ts` (237) | a `GtkDrawingArea` drawing peaks with Cairo; dragging to seek | app `waveform/` (the menu buttons' toggles named by the kit's `accessible`); model `waveform.rs` (geometry) |
| `src/utils.ts` (73) | `formatTime`, `displayDateTime` | model `clock.rs`, `age.rs` |
| `data/ui/*.ui` (4) | the window, the recorder page, the row, the help overlay | app `data/ui/window.ui`, `recorder_page.ui`, `row.ui`; the help overlay becomes the kit's shortcuts dialog, `keys.rs` its table |
| `data/style.css` (29) | the time label, the paused blink, large buttons | app `data/style.css` |
| `data/*.gschema.xml.in` | four keys | app `data/de.ts13.atomos.SoundRecorder.gschema.xml` (two keys) |
| `data/*.desktop.in.in`, `*.metainfo.xml.in.in` | the entry and AppStream | app `data/*.desktop.in`, `*.metainfo.xml.in` |
| `data/icons/` | app icons; `skip-back-symbolic`, `skip-forward-symbolic` | the two app icons (`hicolor/scalable` and `symbolic`), renamed; the skip icons see D7 |
| `po/` (63 catalogues) | translations | app `po/` |

The model, `atomos-sound-recorder-model`, holds every decision without a
screen or GStreamer: the clock and age texts, a name's check and the next
free name, the profiles, the peaks and their cache file, the waveform's
geometry, the recorder's states and which commands each allows, the seek
arithmetic, the order of the list and the pending deletions with their
undo. The program holds the GObject view models (`Recorder`, `Recording`,
`RecordingList`, `Player`), GStreamer and the widgets.

## 3. Formats

- **A recording** is a file in the folder the preferences choose,
  `Recordings` in the person's music directory by default (the owner's
  answer to Q10; upstream kept them in `$XDG_DATA_HOME/<id>/`, out of
  sight, D2), named as the person named it with its profile's extension,
  which the list does not show (D3; upstream's had none), in one of four
  profiles: Ogg Opus (the default, `.opus`), FLAC, Ogg Vorbis (`.ogg`),
  MP3 (`recorder.ts:10-50`; the fifth, M4A, no setting can choose and is
  dropped). MP3 is the codec's stream headed by a Xing frame, not upstream's
  ID3 container, which only GStreamer's "bad" plugins mux (decision 0143).
  A recording's type is read back by its content type, and only regular,
  visible files of an audio type are listed (D9). Each lossy profile has
  three steps of quality, FLAC one (measurement 0132).
- **The waveform cache**: upstream writes the peaks as JSON to
  `$XDG_CACHE_HOME/<id>/<name>_data` (`recording.ts:136-137, 170-171`), keyed by the
  recording's name. The port writes its own binary file, which the model
  reads and writes (`peaks::read`, fuzzed): a magic naming the format, the
  recording's size and modification time it was made from, and one byte
  per peak, at most 2^20 peaks (29 hours at 10 a second). A cache made
  from another file than the one now under the name is not used (F11), and
  is decoded anew in silence, as is one not made yet, or one that cannot be
  because a file stands where the caches' directory belongs (the cache's
  write says that cause, once); a cache that is there and cannot be read,
  or is damaged, is decoded anew too and written over, and the journal
  says why at warning. A
  file's time is read from its attributes, not as a date: one dated past
  the calendar's last day (the year 9999) still sorts, and has no age.
- **The clock** (`utils.ts:24-34`): `HH ∶ MM ∶ SS . <small>t</small>`, with
  U+2236 RATIO between the fields, as Pango markup.
- **The age** (`utils.ts:36-73`): the time of day under a day, "Yesterday",
  "%d days ago", "Last week", "%d weeks ago", "Last month", "%d months ago",
  "Last year", "%d years ago", with upstream's day, week (7), month (30) and
  year (365) bounds, counted in calendar days of the local time zone (D5),
  where upstream counted spans of 24 hours.

## 4. Windows and dialogs

| Surface | Widgets | Actions and keys |
|---|---|---|
| Window | `AdwApplicationWindow`, `AdwToolbarView` with a header bar (Record, the main menu), `AdwToastOverlay`, a `GtkStack` of `empty` (`AdwStatusPage`), `recordings` (the list in an `AdwClamp` of 650) and `recorder` | `win.undo`; F10 opens the main menu (`GtkMenuButton:primary`, F21); Space and Delete, the window's own (see the interaction review); the kit's `app.quit` Ctrl+Q, which closes the window through its close request (D11, now the kit's for every app), `app.shortcuts` Ctrl+?, `app.help` F1, `app.preferences` Ctrl+,, `app.about`, `window.close` Ctrl+W |
| Recorder page | the waveform, the time, pause/resume, stop, delete | `recorder.start` R (upstream's Ctrl+R, which is Refresh across the desktop, R23.9; amended 2026-12-28), a key the window carries out itself, as Space and Delete, so that an `r` typed into a name or the search is theirs, `recorder.pause` and `recorder.resume` (Space), `recorder.stop` S, `recorder.cancel` (Delete), undone by the toast as a row's deletion is (upstream's "Delete recording?" alert is gone) |
| Search | `GtkSearchBar` under the header bar with a `GtkSearchEntry`; its toggle (`edit-find-symbolic`) beside the main menu button, hidden at the compact width; a status page "No Results Found" | `win.search` Ctrl+F; typing, through the bar's key capture, while there are recordings and none is being made |
| Row | name, age, the position while the player holds it (D4), duration; revealed: waveform (a spinner while it is read), delete, seek back, play/pause, seek forward, export and rename, or a menu with both where compact | `recording.play`, `recording.pause` (Space), `recording.seek-backward` B, `recording.seek-forward` N, `recording.rename` F2, `recording.delete` (Delete), `recording.export` Ctrl+S, `recording.save` (rename's confirm) |
| Save As (upstream's Export) | `GtkFileDialog` | named Save As, on Shift+Ctrl+S, since 2026-12-28: an act that always asks for a place is Save As (R23.9); the row's button, its menu item, the dialog and the shortcut name it alike |
| Preferences | `AdwPreferencesDialog`, one page: "Microphone" (the combo row "Input Device" of "Default Microphone" and the session's microphones, one chosen and unplugged kept as "… (not connected)" -- the words `atomos-device-presentation`'s, the Camera's and Settings', made by the apps' one call, `Microphones::items` (clarity round 4, K6); "Input Level", a `GtkLevelBar` measured only while the dialog shows); "Recording" ("Preferred Format": Opus, FLAC, Vorbis, MP3; "Quality": Speech, Standard, High, insensitive for FLAC; "Audio Channel": Automatic, Mono, Stereo); "Location" ("Recordings Folder", its path, a button that chooses another in the file chooser and one that restores the default) | `app.preferences` Ctrl+, (the kit's) |
| Shortcuts | the kit's dialog, from the keys table | |
| About | the kit's dialog | |
| Help | the manual's page `desktop/sound-recorder`, installed on the machine, in the default browser (the kit's) | `app.help` F1 |

CSS: `.recorder-time-label` (32pt, weight 300), the paused colour,
`button.large`, `.recording-row`; the paused blink is an `AdwTimedAnimation`
of the time's opacity (D10).

## 5. Settings

`de.ts13.atomos.SoundRecorder`, path `/de/ts13/atomos/SoundRecorder/`:
`audio-profile` (enum `vorbis`, `opus`, `flac`, `mp3`; default `opus`),
`audio-quality` (`speech`, `standard`, `high`; default `standard`),
`audio-channel` (`automatic`, `mono`, `stereo`; default `automatic`),
`microphone` (`(ss)`, the sound server's name of the source and its
description; empty for the system default) and `recordings-folder` (a URI;
empty for the default folder), which the preferences write. Upstream's
`window-size` and `window-position` are read and written by nothing and are
dropped: the compositor keeps every window's place and size (R23.13,
decision 0361).

## 6. Command line

`--version` (`-v`) prints the version and ends. GStreamer is started
first in `main`, before the application (R12.4 as amended 2026-12-25,
decision 0111's amendment, measurement 0347): started on a worker beside
GTK it raced GTK's writes to GLib's unlocked table of value
transformations (measurement 0345). A GStreamer that cannot start is
journaled, and each action that needs it fails and is said. Nothing else;
the application is unique, and a second start presents the first window.

The tree is declared in the model, `atomos-sound-recorder-model`'s
`command_line` (`COMMAND_LINE`, D-20261223-0659-4), and is what the
program will read its words by, as GNU's `getopt_long` reads them and
before the toolkit sees any, once the own application library takes the
hand-over to the first instance (uiapplication1); until then GLib reads
the command line as above. The tree says `atomos-sound-recorder
[OPTION]...`: no option of the Sound Recorder's own and no operand, so
that every launch it takes is an activation, which shows the window.
`--help` is written from the tree, in English as every atomos command
line's help (CLI-074); `--version` prints `atomos-sound-recorder` and the
version and exits 0; a word the tree does not take is refused on standard
error in GNU's words, with status 2. Its unit tests read each word through
it.

What the tree changes, and why: the version is GNU's `--version` alone, as
in every program of atomos, and the app's `-v` is refused; none of
GApplication's own options is taken but `--gapplication-service`, the
switch every app's unit starts it with, which every app's tree takes from
its one declaration beside the help and the version
(`atomos_arguments::APP_SERVICE`, decision 0239): its name is GLib's as
long as GLib reads the words, and the own application library changes that
one declaration (uiapplication1); the help of `--version`, which upstream
did not mark for translation, goes with GLib's option parser, as the help
is the tree's, in English.

## 7. Tests

Upstream has no tests at all. The port writes them:

- the model: unit and property tests of every module, the clock and age
  tables as fixture rows against the upstream functions they port, and a
  fuzz target `read_waveform` for the cache file;
- the program: window tests on the harness's display, with a live test
  source (`audiotestsrc is-live=true`) for the microphone and a silent sink
  for the speakers; the recorder's own tests make a recording through the
  real pipeline in each of the four profiles; reference pictures of the
  empty page, the list, an expanded row and the narrow window, in English,
  in German and in the dark style (upstream's high-contrast style is not
  carried, because atomos offers no high-contrast style or text-size
  setting: the owner, 2026-12-26, D-20261226-1638); accessibility trees of
  those and of the recorder, the delete question, the shortcuts dialog and
  the preferences, the recorder's pictures left out as they would hold a live
  waveform and a clock that never stand still; the empty page and the list
  at 360 by 294 (`tests/golden/empty/narrowest.png`,
  `tests/golden/list/narrowest.png`), their header compact -- Record its
  icon alone with its tooltip and accessible name, the title whole -- and
  the recorder there, with nothing GTK or libadwaita warns of; the primary menu, the key table, the
  breakpoints and the manual's page held to the rulebook's §23 by the test
  kit's checks; the keyboard walk; every failure the
  port says (a file that is no recording, a sink that refuses or is
  missing, a deletion or a cache that cannot be written, a damaged cache,
  a directory that cannot be listed); the command line through the built
  binary.

Not written, and why: an oracle test of the model against upstream's
`formatTime` and `displayDateTime` run under GJS -- the fixture rows name
the upstream line each holds, and Debian ships only 43.beta's compiled
resource, whose functions differ from `main`'s (F20); a fuzz target of the
recorder's states, which the model's property test drives through every
sequence of commands. No window test at a larger text size is made:
atomos offers no text-size setting (the owner, 2026-12-26,
D-20261226-1638).

What waits for the standard of logging (decision 0256, M0.127), named in
M12.93's note: the window test that sees the journal's entry of a damaged
waveform cache, as the window tests' harness keeps no test's journal (the
entry, `sound-recorder-waveform-cache-not-read`, is held by the list's
own tests through a recording journal).

## 8. Translations

Domain `atomos-sound-recorder`. Upstream's 63 catalogues are of mixed
age: many were last updated for 3.38 or 42 and say "Sound Recorder". Each
language's catalogue is taken from `main`'s, completed by 43.beta's for a
message `main`'s lacks (both by context and identifier), translated and not
fuzzy entries only; the translators' e-mail addresses and links are taken
out of the headers and credits. The template has upstream's messages that
the port shows, the kit's eighteen, and the port's own new messages, listed
in `po/untranslated.tsv` (43: the port's 17, the kit's 15 that no Sound
Recorder catalogue translates, "Main Menu", "_About Sound Recorder", the
shortcuts dialog's rows of Ctrl+,, F1 and Ctrl+W, and the six texts of the
window's state in the schema); every language of `po/LINGUAS` translates
them, as R9.5 says.

The preferences' group heading "Recording" has the context `preferences`, its own: upstream has the words only as its shortcuts window's section heading (context `shortcut window`), whose translations, a heading of the same sense, each catalogue gives it too, so that no language loses it.

Where `main` and 43.beta word one message differently ("Delete
recording?" against "Delete Recording?", "Open menu" against "Main Menu"),
the port takes the identifier more catalogues translate: with `main`'s
wording alone, German among others would lack a message and not
ship. "Open menu" names F10 in the shortcuts dialog; the menu button's
tooltip and name are the HIG's "Main Menu" (R23.2), a message new in the
port. The About item is "_About Sound Recorder", with its access key, which
no upstream catalogue has: the 47 translations of "About Sound Recorder"
are given up with it. With these choices `po/LINGUAS` listed **36**
complete languages at the port. *(Amended 2026-12-30, block
desktoplanguages:)* it names the desktop's languages, `atomos_gettext::languages` (D-20261227-2016; R9.5), each translating every
message, the new ones too.

## 9. Dropped, and why

- **The development profile** (`.Devel` id, icon and CSS class): atomos
  builds one profile.
- **The help overlay** (`GtkShortcutsWindow`, deprecated in GTK 4.18): the
  kit's shortcuts dialog, built from the keys table (R7.4).
- **GResource and the GJS launcher**: templates and the stylesheet are
  compiled in (R5.2).
- **The `PULSE_PROP_*` environment** (`application.ts:51-52`): a process
  that sets its own environment is R22.3's; the capture's role and icon go
  on `pulsesrc`'s own `stream-properties`.
- **The M4A profile**: no setting reaches it (the schema's enumeration ends
  at `mp3`). That AAC is a codec under a patent pool does not keep it out:
  every image carries those codecs (decision 0118 as amended).
- **The `window-size` and `window-position` keys**: nothing reads them.
- **Upstream's own skip icons**: R10.3 (D7).
- **The waveform's colours by `lookup_color()`**: they are the widget's
  CSS colour, the bars not yet played fainter by one constant factor; the
  less faint bars of the high-contrast style are not carried
  (D-20261226-1638).

Kept, unlike the plan: **`X-Purism-FormFactor`** in the desktop entry and
the metainfo's form factor, as the Calculator keeps them -- they say the
window fits a phone, which the breakpoint makes true.

## 10. Improvement list

Legend: **F** = fixed without asking (a bug or a weakness, no visible design
change), **D** = a change a person would see, left as upstream has it until
it is decided. Issues are `https://gitlab.gnome.org/World/vocalis/-/issues/N`;
"insp." = found by reading 902c7ee.

### 10.1 Recording

1. **F** Stopping sets the pipeline to `NULL` without an end of stream
   (`recorder.ts:199`): the encoder's last frames are lost and FLAC's
   `STREAMINFO` and MP3's header are never finished, so players show no
   duration (#76). Stop sends EOS and waits for it on the bus, within a
   bound of its own (`FINISHING`); the file is kept when the end of stream
   arrives, or, where it does not within the bound, as far as it was
   written, with every peak measured. The end of stream alone did not
   finish FLAC's: `encodebin` put `flacparse` and `flactag` between
   `flacenc` and the file, and the parser took the encoder's seek back to
   the head for a time and its `STREAMINFO` for a frame that is not one, so
   that every FLAC recording said no length and a player guessed it (the
   recorder's own list now and then guessed none). The pipeline is built
   from the profile's encoder and muxer, and nothing stands between the
   encoder and the file but the muxer.
2. **F** The duration is polled every 100 ms with `timeout_add`
   (`recorder.ts:183`), against R22.4; and the `duration` property is an
   `int` with a maximum of `G_MAXINT16` nanoseconds (`recorder.ts:105`),
   32 microseconds. The port reads the time from each `level` message, its
   `running-time` and its `duration` added, as a `u64`.
3. **F** A failure says nothing: an element that cannot be made throws in
   the constructor, a pipeline error or a missing plugin is only logged
   (`recorder.ts:229-262`), and an absent microphone yields an empty file
   (#33). Every failure reaches the journal whole and the person as a
   toast, and the recorder returns to its idle state.
3a. **F** No microphone, and Record still records: upstream has no device
   monitor at all (902c7ee's `src/` lists no source), so a machine without
   one records an empty file (#33, open since 2017), and #140 ("How do I
   even record?") is the person who met it. The port already followed the
   sources (decision 0143); now a listing with no
   microphone -- nothing, or an output's monitor alone -- and a sound
   server that cannot be followed, since none answers, disable
   `recorder.start`, and an `AdwBanner` under the header bar and both
   Record buttons' tooltips say which of the two it is ("No microphone is
   connected"; "No sound service is running, so no microphone can be
   found"); a microphone plugged in enables it at once. The sources are
   followed once a window opens, over the `PulseAudio` protocol by
   `atomos-microphones`' own connection (decision 0266 as amended
   2026-12-28): the sound server's socket listens from the person's
   `sockets.target`, which every app's unit is ordered after, and the
   first connection starts the server (systemd.socket(5)), so the
   connection waits for it and the microphones are listed on its first
   answer (measurement 0232 measured the same start, 20.6 ms, through
   `pulsedeviceprovider`, the reader before). A server that refuses the
   connection, does not answer within ten seconds, breaks the protocol
   or ends after the start is said once in the journal; the list stays as
   it was and the microphones unlistable until the window opens again
   (M22.300). Before the server has
   listed, Record stays enabled, as nothing says there is no
   microphone (`atomos_microphones::choice::unavailable`). A visible change, made on the
   coordinator's brief of 2026-12-21 (the live demonstration's defect 6).
4. **F** The directories are made once at start-up, and the error
   `EXISTS` is ignored, so a recordings directory that is a dangling link
   fails every recording (#164). The directory is made before each
   recording, and a failure is said.
5. **F** Nothing holds off suspend while recording (#109); the port holds
   the kit's `Writing` inhibitor while a recording runs, paused or not,
   and only then (#163 reports the opposite fault): the session's end and
   sleep, through the session (R23.15, decision 0209) -- a logout
   would lose the recording as a suspend would cut it. While a recording
   plays the window holds `Playing` (the screen's blanking and sleep, the
   owner's rule for media, Q-629), which upstream did not; closing the
   window while it plays asks nothing.
6. **F** A recording in progress when the window closes is cut as in 1;
   the window waits for its end of stream, bounded, before it closes.
7. **F** The waveform's peaks are pushed as strings (`toFixed(2)`,
   `waveform.ts:196`); the port keeps numbers.

### 10.2 Playback and the list

8. **F** `recording.seek-backward` does nothing (`row.ts:215`: the
   handler is the bare expression `RowState;`). It seeks back ten seconds.
9. **F** Seeking forward past the end jumps to the start
   (`recordingListWidget.ts:120-127`); it is clamped to the end.
10. **F** `GstPlayer` is deprecated since GStreamer 1.20; the port plays
    through `playbin3` (R22.18's choice, pending DQ-2, upstream's
    behaviour), its position read on the frame clock while playing so that
    the waveform moves every frame rather than every 100 ms (R20.4). A seek
    of a recording not yet loaded -- a drag on its waveform -- pauses the
    player and is made once the player is paused. GStreamer 1.26's
    `uridecodebin3` starts its source before its `decodebin3` is PAUSED,
    and a stream that reaches the decoder first stalls the play, unsaid
    (measurement 0123); the player brings the decoder to PAUSED as the
    source is set up.
11. **F** The waveform cache is keyed by the name and not moved on rename
    (#128), so a renamed recording is decoded again and its old cache stays
    behind; a new recording under the old name would get the old waveform.
    The cache moves with the name and carries the size and time of the file
    it was made from.
12. **F** Deleting moves the cache file into the person's trash
    (`recording.ts:153-154`); it is deleted.
13. **F** Every row decodes its file in real time on creation to make its
    peaks (`fakesink sync=true`, `recording.ts:214-222`), all at once at
    start-up (#96): an hour of recordings takes an hour of CPU in parallel.
    Peaks are made only when a row is first expanded, one recording at a
    time, as fast as the decoder runs; the decoder's messages come through
    a signal watch, which, unlike a bus watch, cannot be refused; the
    list's close aborts a reading under way and stops a decoding.
14. **F** A recording whose peaks cannot be made spins forever (#82, #153);
    it shows an empty waveform and can still be played.
15. **F** Each recording starts a `Discoverer` of its own at start-up, a
    thread each, and the list waits on synchronous `query_info` calls on the
    main thread (`recording.ts:65-92`, #93). The durations are discovered
    one recording at a time, in order, each by a synchronous discoverer on
    a worker thread; the file's times come from the enumeration's own
    `FileInfo`. One asynchronous discoverer for the list was tried first:
    stopping it while it discovers (`gst_discoverer_stop` on the main
    thread, as closing the window must) deadlocks in GStreamer 1.26 --
    measured, one window test in three hung, a backtrace showed the wait.
15a. **F** A recording deleted from its directory by anything but the app
    stays listed: upstream follows moves alone (`recordingList.ts`). The
    port follows deletions too; and a recording that the first listing
    read while it was still being written is listed once when it is kept,
    and leaves the list when it is cancelled -- also where the directory
    was made after the window opened, which the list makes before it
    watches it, and where the listing read the file before it left
    (measurement 0123).
16. **F** Undo after two deletions restores the wrong recording: one undo
    handler for the last toast, and toasts told apart by title
    (`window.ts:205-230`, #97). Each toast undoes its own deletion, and
    puts the recording back in its place by time, whatever was undone or
    added in between.
17. **F** Closing while an undo toast shows starts the trash calls and the
    process ends before they finish (#119, #97). The application is held
    until every pending deletion is done.
18. **F** A rename that fails marks the entry red and says nothing
    (`row.ts:275-277`, R11.3): the reason is said in the entry's tooltip and
    as the entry's `Invalid` state, and a name that cannot be a file name
    (empty, `.`, `..`, a `/`, over 255 bytes) is refused before the file
    system is asked.
19. **F** `recording.export` uses `GtkFileChooserNative` (deprecated); and
    `Recording.save` ignores a failed copy (`recording.ts:157-168`). The
    port uses `GtkFileDialog`, and a failed export is a toast.
20. **F** `formatTime` builds a `Date` from the nanoseconds, so 24 hours
    wrap to 0, and writes the milliseconds divided by 100 as a fraction
    (`1.23` for 123 ms) where a digit of tenths is meant
    (`utils.ts:25-33`). Hours count on, and tenths are one digit.
21. **F** `win.open-primary-menu` (F10) toggles a state nothing reads
    (`window.ts:129-136`), so F10 opens nothing. The menu button is
    `primary`, which GTK opens by F10 itself.
21a. **F** Exporting over a file the file dialog already let the person
    replace fails (`recording.ts:157-168`, `copy_async` with `NONE`); the
    port copies with `OVERWRITE`.
21b. **F** A recording that cannot be played is neither logged nor said:
    nothing handles `GstPlayer`'s `error` (`window.ts:88-93`). It reaches
    the journal and a toast, as every failure of the port does.

### 10.3 Accessibility and look

22. **F** Icon-only buttons are named by their tooltips alone (R11.1);
    each gets its accessible label (the tooltip's message). A
    `GtkMenuButton`'s inner toggle button (GTK 4.18) is named by its menu
    button through `LabelledBy`, so that no button of the window is
    unnamed in its accessibility tree.
23. **F** The player's waveform is a drawing area a pointer drags; no key
    reaches it (R11.4). It is a focusable slider (role `Slider`, its value
    the position) moved by the arrow keys, Home and End.
24. **F** The waveform draws with Cairo and `lookup_color()` /
    `get_style_context()` (deprecated in GTK 4.10); the port draws with
    GSK nodes in `snapshot`, its colours from CSS.
25. **F** `AdwSqueezer` (deprecated in libadwaita 1.4) chooses between the
    buttons and the menu; an `AdwBreakpoint` on the window does it.
26. **F** `GtkSpinner` gives way to `AdwSpinner` (libadwaita 1.6), the
    GNOME look.
27. **F** A row's Save button, which ends a rename (`row.ui`), asks for
    `emblem-ok-symbolic`, which neither Adwaita 48.1 nor the port holds:
    GTK draws its missing-image icon there. The port asks for
    `object-select-symbolic`, Adwaita's check mark (block uiiconpack,
    2026-12-27, whose test finds every icon the applications ask for).

### 10.4 Decisions for the owner

| | Upstream's behaviour, kept | Recommendation |
|---|---|---|
| D1 | After a recording stops, its row opens in rename mode and nothing else (deleting, playing) works until the name is confirmed (#131, #155) | done (step 4): a row being renamed plays, pauses, exports and is deleted; its seek and rename keys, letters and F2, stay the name's, and Space and Delete typed into it are text; another row opened ends the rename as Escape does |
| D2 | Recordings live in the app's data directory, invisible in Files (#146, #94, #114) | superseded by the owner (Q10, 2026-12-20): `Recordings` in the music directory, changeable in Preferences (step 4) |
| D3 | Recording files have no extension (#146) | done (step 4): the profile's extension, hidden in the list and kept by a rename; a new recording takes no number another format's file already shows, and a rename no name another file of the folder shows -- another format's, or one whose deletion is pending |
| D4 | No playback position or time is shown (#111, #112) | done (step 4): the position beside the duration, dimmed, while the player holds the recording, paused too |
| D5 | The age shows the time of day for anything under 24 hours, so 23:00 yesterday reads as today | done (step 4): calendar days of the local time zone, counted by the row on jiff's calendar (decision 0107) |
| D6 | No input device can be chosen; the session's default is used (#18, #105) | superseded by the owner (2026-12-20): Preferences chooses the microphone, the session's default first (step 4) |
| D7 | Upstream draws its own "10 s back/forward" icons; R10.3 allows no app icon inside the window without a GResource, so the port shows Adwaita's `media-seek-backward/forward-symbolic` | amend R10.3 to let an app install its own symbolic action icons beside its app icons |
| D8 | A recording's name is not written into its metadata (#87) | deferred (decision 0143): GStreamer re-tags Vorbis, FLAC and MP3 without re-encoding, but has no such element for Ogg Opus, the default; a title written for some formats and stale for others is worse than none, and with D3 and the music folder the file name is the title every player shows |
| D9 | Every file in the recordings directory is listed, a text file or a directory too, and shows an empty waveform | done (step 4): only regular, visible files of an audio content type |
| D10 | The paused clock blinks by upstream's own CSS animation (`clocks-blink`, its own `cubic-bezier` curve, endless while paused), against R20.5's "no easing of its own" | done (step 4): an `AdwTimedAnimation` of the time's opacity, ease-in-out, a second each way, paused while the page is hidden and off where animations are |
| D11 | Quit closes the window, as upstream's did, so that a recording ends and pending deletions finish; R7.1 lets an app replace `app.quit` only for a "Close All?" question | done: the kit's `app.quit` closes every app's windows through their close request (R7.1), and the port's own handler is gone |

## 11. Interaction review

The app against the rulebook's §23 and against upstream `main`'s current
layout (902c7ee, as `research/desktop-unification-strands/hig.md` read it on
2026-12-20), steps 1 and 4 of the desktop's unification. Renewed at each GNOME
release (R23.14).

| Pattern | Upstream `main` | The port now | Departure, and why |
|---|---|---|---|
| Header bar (R23.1) | Record (suggested, icon and label) at the start, the title, the main menu at the end | the same; at the compact width Record is its icon alone, its tooltip and accessible name "Record", and the title "Sound Recorder" is whole at 360 pixels, where the labelled button cut it to "Sound …" | The labelled, suggested Record button stays: the app's single defining action, which §23.1 allows. While a recording runs the header bar hides, as upstream's |
| Primary menu (R23.2) | Audio Profile ▸ and Channels ▸ submenus of radio items, then Keyboard Shortcuts and "About Vocalis"; tooltip "Open menu" | the kit's standard group alone: _Preferences, _Keyboard Shortcuts, _Help, _About Sound Recorder; tooltip and accessible name "Main Menu", `open-menu-symbolic`, `primary` (F10) | Fixed. No Windows group: the owner wants no New Window and no tabs. The format and the channels are Preferences (R23.10); the radio actions `win.audio-profile` and `win.audio-channel` are gone |
| Keys (R7.3, R23.9) | an accelerator per action, Space and Delete each given to several actions, which GTK tried in turn; no F1, no Ctrl+, | one table of the kit's type, a row per key: the common keys with the kit's (Ctrl+Q, Ctrl+W, Ctrl+?, F1, Ctrl+,, F10), the recorder's and the recording's. Space and Delete are rows without an action that the window carries out itself, before any widget sees the key: the recorder where a recording runs, else the row the focus is in, else the key goes on to the focused widget, so that a space typed into a name stays a space | Fixed |
| Breakpoints (R23.7) | an `AdwSqueezer` (deprecated) chose between a row's buttons and a menu | the desktop's compact width (`atomos_layout::Breakpoint::Compact`), `max-width: 400sp` (was `450sp`): below it an open row's Export and Rename fold into "More Options" and Record shows its icon alone: the breakpoint hides the labelled button and shows an icon button of the same action in its place, in the template alone. A test holds the options unfolded and Record labelled, fitting, at 401, 450 and 600 pixels, and at 360 the options folded, Record an icon with its tooltip and accessible name, and the title not ellipsized, on the empty page and the list | Fixed |
| Smallest size (R23.7) | the window asked for 480 pixels of height | 360 by 294. The recorder's page gave its waveform and clock a box of 230 pixels, which with the buttons and margins asked for 344: the waveform now takes the height the window has, so the page works at 294 (about 110 pixels of waveform) and the waveform is taller in a larger window. The empty page, the list and the recorder are held to 360 by 294 with no warning | Fixed; the taller waveform is a visible change from upstream |
| Search (R23.4) | none | a `GtkSearchBar` under the header bar: Ctrl+F, typing anywhere in the window (the bar's key capture) and an `edit-find-symbolic` toggle beside the main menu button, while there are recordings and none is being made, and closed as a recording starts; the rows whose name holds every word of the text, in any order, case and accents aside by the desktop's one matching (`atomos-matching`, decision 0205; 2026-12-22), a rename followed whether its row shows or not; "No Results Found" where none does. Held at 780 and 360 pixels by pictures | At the compact width the toggle hides: beside Record, the main menu and the close button it cut the title to 90 pixels, against R23.7's whole title; Ctrl+F and typing still search there. R23.1 and R23.7 cannot both hold at 360 pixels for an app with a labelled action and a search |
| Long work (R23.5) | none | none | None needed: a recording's encoding is the recording itself, and the operations indicator is for work that outlasts a second |
| Dialogs (R23.8) | "Delete recording?" alert before a recording in progress is deleted | no alert: Delete ends the recording at once, the file kept until its toast goes, and the toast's Undo lists it (the design's §2.8) | Fixed (step 4); amended 2026-12-28 (actvocabulary): the row's button is Move to Trash, the catalogue's act, and the toast says “%s” moved to trash in real quotation marks, as Files does, for upstream's `"%s" deleted` |
| Preferences (R23.10) | none | `AdwPreferencesDialog`: "Microphone" (the source and its level), "Recording" (format, quality, channels), "Location" (the folder); every choice written at once (decision 0143) | The design's level meter on the empty page (§5.3) is in the preferences instead: one on the empty page would capture the whole time the window is open, show the session's microphone indicator and cost power |
| Help (R23.11) | no Help item, no help pages | F1 and the menu's Help open the manual's page `desktop/sound-recorder`, installed on the machine, in the default browser, offline; no online help address anywhere in the crates | Fixed: help is new for this app |
| About (R23.12) | upstream's dialog, GPL-2.0 by its `license-type` link | the kit's dialog: Nick Hildebrandt, the atomos website, upstream's developers and artists credited, upstream's copyright and licence (GPL-2.0-or-later) beside the port's (GPL-3.0-or-later), GStreamer's libraries, every licence offline | Fixed |
| Window state (R23.13) | `window-size` and `window-position` in the schema, read and written by nothing | none of the app's: the compositor keeps every window's place and size (decision 0361) | Fixed |
| Tabs, New Window (R23.3) | none | none | None: the owner wants neither |
