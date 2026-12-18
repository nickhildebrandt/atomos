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
| `src/application.ts` (197) | `Adw.Application`: directories, settings, `--version`, actions and keys, about dialog, `PULSE_PROP_*` environment | app `application.rs`, `keys.rs`, `places.rs`, `settings.rs`, `devices.rs` (the session's source and sink) |
| `src/window.ts` (254) | the window: empty, list or recorder page; the delete toasts and their undo; closing | app `window/`; model `deletions.rs` |
| `src/recorder.ts` (343) | the capture pipeline (`pulsesrc ! audioconvert ! level ! encodebin ! filesink`), the encoding profiles, the next free name, the peaks | app `recorder/` (pipeline), model `profile.rs`, `naming.rs`, `peaks.rs`, `recorder.rs` (states) |
| `src/recorderWidget.ts` (211) | the recorder page: time, waveform, the `recorder.*` actions, the delete question | app `recorder_page/`, `window/` (the question) |
| `src/recording.ts` (252) | one recording: file, name, times, duration (a `Discoverer` each), peaks and their cache, rename, delete, export | app `recording/` (the view model), `recording_list.rs` (durations, waveforms, caches, files); model `peaks.rs` (cache format) |
| `src/recordingList.ts` (117) | the `Gio.ListStore` of recordings: enumeration, directory monitor, sorted insert | app `recording_list.rs`; model `listing.rs` |
| `src/recordingListWidget.ts` (182) | the list box, the player's state into the rows, expanding a row, seeking | app `window/` (the list box), `player/` (`playbin3`); model `playback.rs` |
| `src/row.ts` (340) | one row: name, date, duration, waveform, the `recording.*` actions, rename and export | app `row/`; model `naming.rs` (a name's check) |
| `src/waveform.ts` (237) | a `GtkDrawingArea` drawing peaks with Cairo; dragging to seek | app `waveform/`, `accessible.rs`; model `waveform.rs` (geometry) |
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

- **A recording** is a file in `$XDG_DATA_HOME/de.ts13.atomos.SoundRecorder/`
  named as the person named it, without an extension (upstream's choice,
  D3), in one of four profiles: Ogg Vorbis, Ogg Opus (the default), FLAC,
  MP3 (`recorder.ts:10-50`; the fifth, M4A, no setting can choose and is
  dropped). A recording's type is read back by its content type.
- **The waveform cache**: upstream writes the peaks as JSON to
  `$XDG_CACHE_HOME/<id>/<name>_data` (`recording.ts:136-137, 170-171`), keyed by the
  recording's name. The port writes its own binary file, which the model
  reads and writes (`peaks::read`, fuzzed): a magic, a version, the
  recording's size and modification time it was made from, and one byte
  per peak, at most 2^20 peaks (29 hours at 10 a second). A cache made
  from another file than the one now under the name is not used (F11). A
  file's time is read from its attributes, not as a date: one dated past
  the calendar's last day (the year 9999) still sorts, and has no age.
- **The clock** (`utils.ts:24-34`): `HH ∶ MM ∶ SS . <small>t</small>`, with
  U+2236 RATIO between the fields, as Pango markup.
- **The age** (`utils.ts:36-73`): the time of day under a day, "Yesterday",
  "%d days ago", "Last week", "%d weeks ago", "Last month", "%d months ago",
  "Last year", "%d years ago", with upstream's day, week (7), month (30) and
  year (365) bounds.

## 4. Windows and dialogs

| Surface | Widgets | Actions and keys |
|---|---|---|
| Window | `AdwApplicationWindow`, `AdwToolbarView` with a header bar (Record, the main menu), `AdwToastOverlay`, a `GtkStack` of `empty` (`AdwStatusPage`), `recordings` (the list in an `AdwClamp` of 650) and `recorder` | `win.undo`; F10 opens the main menu (`GtkMenuButton:primary`, F21); `win.audio-profile`, `win.audio-channel` (the menu's radio items, the settings' own actions); `app.quit` Ctrl+Q, whose handler the app replaces to close its windows, as upstream's did (see 10.4, D11); the kit's `app.shortcuts` Ctrl+?, `app.about`, `window.close` Ctrl+W |
| Recorder page | the waveform, the time, pause/resume, stop, delete | `recorder.start` Ctrl+R, `recorder.pause` and `recorder.resume` Space, `recorder.stop` S, `recorder.cancel` Delete |
| Delete question | `AdwAlertDialog` "Delete recording?" | Resume (default, close), Delete (destructive) |
| Row | name, age, duration; revealed: waveform (a spinner while it is read), delete, seek back, play/pause, seek forward, export and rename, or a menu with both where narrow | `recording.play`, `recording.pause` Space, `recording.seek-backward` B, `recording.seek-forward` N, `recording.rename` F2, `recording.delete` Delete, `recording.export` Ctrl+S, `recording.save` (rename's confirm) |
| Export | `GtkFileDialog` | |
| Shortcuts | the kit's dialog, from the keys table | |
| About | the kit's dialog | |

CSS: `.recorder-time-label` (32pt, weight 300), the paused blink
(`clocks-blink`), `button.large`, `.recording-row`.

## 5. Settings

`de.ts13.atomos.SoundRecorder`, path `/de/ts13/atomos/SoundRecorder/`:
`audio-profile` (enum `vorbis`, `opus`, `flac`, `mp3`; default `opus`) and
`audio-channel` (`stereo`, `mono`; default `stereo`). Upstream's
`window-size` and `window-position` are read and written by nothing and are
dropped.

## 6. Command line

`--version` (`-v`) prints the version and ends. GStreamer starts on a
worker thread after the window's first frame, as the list is read, since
its registry is a file read (R12.4); a recording or playback asked for in
the moment before it has started waits for it. A GStreamer that cannot
start is journaled, and each action that needs it fails and is said. Nothing else; the
application is unique, and a second start presents the first window.

## 7. Tests

Upstream has no tests at all. The port writes them:

- the model: unit and property tests of every module, the clock and age
  tables as fixture rows against the upstream functions they port, and a
  fuzz target `read_waveform` for the cache file;
- the program: window tests on the harness's display, with a live test
  source (`audiotestsrc is-live=true`) for the microphone and a silent sink
  for the speakers; the recorder's own tests make a recording through the
  real pipeline in each of the four profiles; reference pictures of the
  empty page, the list, an expanded row and the narrow window, in English
  and German, dark and high contrast; accessibility trees of those and of
  the recorder, the delete question and the shortcuts dialog, whose
  pictures would hold a live waveform and a clock that never stand still; the keyboard walk; every failure the
  port says (a file that is no recording, a sink that refuses or is
  missing, a deletion or a cache that cannot be written, a directory that
  cannot be listed); the command line through the built binary.

Not written, and why: an oracle test of the model against upstream's
`formatTime` and `displayDateTime` run under GJS -- the fixture rows name
the upstream line each holds, and Debian ships only 43.beta's compiled
resource, whose functions differ from `main`'s (F20); a fuzz target of the
recorder's states, which the model's property test drives through every
sequence of commands; and a window test at 1.5 times the text size, which
the Calculator has not either (R11.6).

## 8. Translations

Domain `atomos-sound-recorder`. Upstream's 63 catalogues are of mixed
age: many were last updated for 3.38 or 42 and say "Sound Recorder". Each
language's catalogue is taken from `main`'s, completed by 43.beta's for a
message `main`'s lacks (both by context and identifier), translated and not
fuzzy entries only; the translators' e-mail addresses and links are taken
out of the headers and credits. The template has upstream's messages that
the port shows, the kit's two, and the port's own new messages, listed in
`po/untranslated.tsv` (17).

Where `main` and 43.beta word one message differently ("Delete
recording?" against "Delete Recording?", "Open menu" against "Main Menu"),
the port takes the identifier more catalogues translate: with `main`'s
wording alone, German among others would lack a message and not
ship. "Open menu" is reused for the menu button's tooltip and name, where
upstream had "Main Menu". With these choices `po/LINGUAS` lists **36**
complete languages; the product question of new messages, which keep every
other language out, is the Calculator's (M12.7).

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
  at `mp3`), and AAC is a patent-pool codec, which DQ-2 is to decide.
- **The `window-size` and `window-position` keys**: nothing reads them.
- **Upstream's own skip icons**: R10.3 (D7).
- **The waveform's colours by `lookup_color()`**: they are the widget's
  CSS colour; `AdwStyleManager:high-contrast` only makes the bars not yet
  played less faint.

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
   written, with every peak measured.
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
4. **F** The directories are made once at start-up, and the error
   `EXISTS` is ignored, so a recordings directory that is a dangling link
   fails every recording (#164). The directory is made before each
   recording, and a failure is said.
5. **F** Nothing holds off suspend while recording (#109); the port asks
   the session to inhibit suspend while a recording runs, and only then
   (#163 reports the opposite fault).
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
    player and is made once the player is paused.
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
    and leaves the list when it is cancelled.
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

### 10.4 Decisions for the owner

| | Upstream's behaviour, kept | Recommendation |
|---|---|---|
| D1 | After a recording stops, its row opens in rename mode and nothing else (deleting, playing) works until the name is confirmed (#131, #155) | let the row be played and deleted without confirming the name |
| D2 | Recordings live in the app's data directory, invisible in Files (#146, #94, #114) | keep them there; add "Show in Files" once Files is ported |
| D3 | Recording files have no extension (#146) | give them their profile's extension, hidden in the list |
| D4 | No playback position or time is shown (#111, #112) | show the position beside the duration while playing |
| D5 | The age shows the time of day for anything under 24 hours, so 23:00 yesterday reads as today | use calendar days |
| D6 | No input device can be chosen; the session's default is used (#18, #105) | keep it: the session's audio settings choose |
| D7 | Upstream draws its own "10 s back/forward" icons; R10.3 allows no app icon inside the window without a GResource, so the port shows Adwaita's `media-seek-backward/forward-symbolic` | amend R10.3 to let an app install its own symbolic action icons beside its app icons |
| D8 | A recording's name is not written into its metadata (#87) | write the title tag on rename |
| D9 | Every file in the recordings directory is listed, a text file or a directory too, and shows an empty waveform | list only files whose content type is audio |
| D10 | The paused clock blinks by upstream's own CSS animation (`clocks-blink`, its own `cubic-bezier` curve, endless while paused), against R20.5's "no easing of its own" | keep the blink, as libadwaita's `AdwTimedAnimation` with the HIG's curve, paused when the window is hidden |
| D11 | Quit closes the window, as upstream's did, so that a recording ends and pending deletions finish; R7.1 lets an app replace `app.quit` only for a "Close All?" question | amend R7.1: an app may replace `app.quit`'s handler to close its windows through their own close request; or move that into the kit for every app |
