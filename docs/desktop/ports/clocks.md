# Porting GNOME Clocks 51.0

The porting specification of `atomos-clocks` and `atomos-clocks-model`
([the playbook](../porting.md), step 0.2): the map of upstream's files to
Rust modules, the formats, the windows, the settings, the translations,
what is dropped, and the list of upstream's bugs and weaknesses the port
fixes (**F**) or leaves to a product decision (**D**). It was written from
the 51.0 release (tag `51.0`, 2026-09), its `NEWS` back to 48.0 and its
open issues before the first line of the port; the crates' own
documentation says what each module is now, and `ATTRIBUTION.md` beside
each manifest what it ports. Where the port departs from this plan, the
crate's documentation is right and this page is the record of what was
planned.

## 1. Architecture map

### 1.1 Upstream structure (51.0)

- One Vala program, `src/` (5,214 lines of Vala and 368 of C), its
  interface definitions in `data/ui/` (22 GtkBuilder files, 2,224 lines),
  a stylesheet (`data/css/gnome-clocks.css`), seven in-window symbolic
  icons (`data/gtk/icons/`), 22 alarm sounds and the timer's sound
  (`data/resources/sounds/`), compiled into a GResource.
- Upstream requires libadwaita 1.8 (`AdwShortcutsDialog`) and GTK 4.15.
- Dependencies beyond GTK and libadwaita: **libgweather 4** (the location
  database, the sunrise and sunset of the standalone page),
  **geocode-glib and GeoClue 2** (the automatic "current location"
  clock), **gnome-desktop 4** (`GnomeWallClock`, the minute tick), **ICU**
  (`unumf_*`, the "Alarm set for … from now" toast's duration).
- Global state upstream: the `WallClock` singleton (the time, the zone,
  the 12/24-hour format, read synchronously from the Settings portal on
  the main thread), the application's list of sent notifications.
- Upstream has **no tests**: `meson.build` declares none and the tree has
  no test directory. Every test of the port is the port's own.

### 1.2 File -> Rust module map

| Upstream file (lines) | Content | Rust target | Notes |
|---|---|---|---|
| src/main.vala (30) | `setlocale`, `textdomain`, application name | app `main.rs`, `application::run` | no `setlocale`, no `textdomain` (R9.1) |
| src/application.vala (177) | `Clocks.Application`: `--version`, `app.stop-alarm`/`snooze-alarm`/`add-location`, search provider and Shell world clocks on D-Bus, notification list, accelerators | app `application.rs`, model `command_line.rs` (the tree) | D-Bus services dropped (§8); `app.add-location` dropped with them |
| src/window.vala (367) | window: panels, `set-page`, navigation, standalone and ringing subpages, help, about, window state | app `window/` | help and about from the kit (R23.11, R23.12), the window's size from the compositor (R23.13); the face written when it changes (F12) |
| src/header-bar.vala (68), data/ui/header-bar.ui | header bar with the "new" button and the view switcher | app `window.ui` | folded into the window's template: the bar's two properties were the window's |
| src/clock.vala (38) | `PanelId`, `Clock` interface (`button_mode`, `new_label`, `activate_new`, `escape_pressed`) | app `panel.rs` | a Rust enum over the four faces (R6.3: no GObject interface of our own) |
| src/utils.vala (510) | `time_to_hms`, `get_time_difference_message`, `ceil_time_span`, `WallClock`, `Weekdays`, `Bell`, `list_model_contains` | model `clock_face.rs` (time text), `difference.rs`, `span.rs`, `weekdays.rs`; app `clock/` (wall and boot time on the kernel's timers), `zones.rs` (zones read off the main thread), `bell.rs` (the sound chooser's preview; the alarms' bell is the alarm service's) | decision 0110; F5, F6 |
| src/cutils.c (186) | ICU duration formatting; first weekday from `nl_langinfo` | model `span.rs` (catalogue messages, no ICU); app `locale.rs` | §2.5 |
| src/twilight.c (182) | sunrise/sunset at four corrections (the sunrise equation) | `atomos-places` `sun.rs` | replaced by the solar elevation (F1-F3) |
| src/geocoding.vala (152) | GeoClue + geocode-glib -> nearest GWeather city | **dropped** | GeoClue is not used; the automatic clock comes back on the portal's Location (M12.67), served by atomos's own location service, `atomos-location` (Q-592, Q-630's P-1 to P-4, decision 0201; §8) |
| src/world-item.vala (451) | `World.Item`: names, sun state, sunrise/sunset labels, day label, offset, serialisation | model `world.rs`; `atomos-places` (the place, `sun.rs`); app `world_item/` | |
| src/world-face.vala (174), world-face.ui | list of world clocks, sorted by standard offset | app `world_face/` | F38 |
| src/world-row.vala (98), world-row.ui | `AdwActionRow` per clock | app `world_row/` | a `GtkListBoxRow` in the one row shape (decision 0267) |
| src/world-standalone.vala (66), world-standalone.ui | one clock large, with sunrise and sunset | app `world_standalone/` | |
| src/world-location-dialog.vala (189), -row.vala (70), .ui | the search for a city | app `location_dialog/`, `location_row/`, `location_item/`; `atomos-places` `search.rs` | F9-F11 |
| src/world-shell-world-clocks.vala (82) | `org.gnome.Shell.ClocksIntegration` | app `provider.rs`, the desktop shell's interfaces instead (decision 0262) | §8 |
| src/search-provider.vala (189) | GNOME Shell search provider | **dropped** | §8 |
| src/alarm-item.vala (386) | `Alarm.Item`: time, days, ring time, state machine, serialisation | model `alarm.rs`, `record.rs`; app `alarm_item/` | F6, F14, F16, F19 |
| src/alarm-face.vala (221), alarm-face.ui | list, toast, setup and edit | app `alarm_face/` | |
| src/alarm-row.vala (127), alarm-row.ui | row: name, time, repeats, switch, delete | app `alarm_row/` | |
| src/alarm-setup-dialog.vala (354), .ui | new and edit dialog, duplicate banner | app `alarm_setup/` | F17; the AM/PM toggle of `widgets.vala` is its template's button |
| src/alarm-day-picker-row.vala (186), .ui | seven day toggles | app `day_picker_row/` | |
| src/alarm-ringing-panel.vala (90), .ui | the full-window ringing page | app `ringing_panel/` | F15 |
| src/alarm-sound-model.vala (127), sound.vala (45), sound-chooser*.vala (161), .ui | the 22 sounds, the chooser page | model `sound.rs`; app `sound_chooser/`, `sound_row/`, `sound_item/` | sounds by name (F19) |
| src/stopwatch-face.vala (301), -laps-row.vala (92), -lap.vala (34), .ui | stopwatch, laps | model `stopwatch.rs`, `moment.rs`, `export.rs`; app `stopwatch_face/` (the list), `stopwatch_row/`, `stopwatch_page/`, `stopwatch_item/`, `stopwatches.rs` (the file), `lap_item/`, `lap_row/` | F20, F21, F39, D22 |
| src/timer-item.vala (218) | countdown state machine on a 100 ms poll | model `timer.rs`; app `timer_item/` | F7, F8, F23-F25 |
| src/timer-face.vala (194), -row.vala (183), -setup.vala (136), -setup-dialog.vala (52), .ui | timers list, setup, dialog | app `timer_face/`, `timer_row/`, `timer_setup/`, `timer_setup_dialog/` | the setup only inside the dialog, which also names, colours and edits a timer (decision 0267) |
| -- | the one overview: the rows' shape, deletion with Undo, the selection, the label colours, a stopwatch's dialog | app `overview.rs`, `selection/`, `colour.rs`, `stopwatch_setup_dialog/`; the kit's `empty_state/` and `colour.rs`; the palette `atomos-palette`'s `Accent` | new in the port (decision 0267, §9.8) |
| src/widgets.vala (151) | `ContentStore`, `AmPmToggleButton` | `gio::ListStore` directly; the toggle in `alarm_setup.ui` (a button over a stack, `setup.toggle-period`) | one user, no widget of its own |
| data/ui/shortcuts-dialog.ui | `AdwShortcutsDialog` (libadwaita 1.8) | app `keys.rs` and the kit's dialog (R7.4) | F27 |
| data/css/gnome-clocks.css (127) | stylesheet | app `data/style.css` | `.hidden` dropped with the automatic clock |
| data/gtk/icons/*.svg (7) | in-window icons | app `data/resources/icons/scalable/actions/` in the app's GResource | decision 0109 |
| data/sounds/ | 22 alarm sounds (FLAC) and `complete.oga` | app `data/resources/sounds/*.oga` in the GResource | encoded once as upstream's build does |
| data/*.gschema.xml.in, .desktop.in.in, .metainfo.xml.in.in | data | app `data/` | §4 |
| po/ (83 languages) | catalogues | app `po/` | §7 |

## 2. Formats

### 2.1 Clock text (utils.vala:178-199)

`format_time`: `%H:%M` (24-hour) or `%I:%M %p` (12-hour), seconds
`%H:%M:%S`/`%I:%M:%S %p` where asked; every `:` replaced by U+200E LEFT-TO-RIGHT
MARK and U+2236 RATIO, and in 12-hour form the space before the period
replaced by U+2009 THIN SPACE. `%I` pads with a zero (`07`), as upstream.
The period's name (`%p`) is the locale's; the port reads it from GLib's
`%p` of 01:00 and 13:00 and hands it to the model (§10).

### 2.2 Time difference (utils.vala:47-75)

Offset `d` hours (local minus there, may be fractional): `0` ->
"Current timezone"; positive -> "%s hour behind"/"%s hours behind",
negative -> "… ahead", the count `|trunc(d)|`, the number written `%.0f`,
`%.1f` where `2d` is whole, else `%.2f`, in the locale's radix.

### 2.3 Days (utils.vala:247-472)

A set of ISO weekdays (1 = Monday). Label: none -> nothing; one ->
"Mondays"…; all -> "Every Day"; Monday-Friday -> "Weekdays"; Saturday and
Sunday -> "Weekends"; otherwise the locale's abbreviations from the first
weekday on, joined by ", ". Serialised as `ai`.

### 2.4 Settings records (alarm-item.vala:294-372, timer-item.vala:57-90)

Upstream stores alarms and timers as `aa{sv}` with snake-case keys and
compatibility fallbacks (`active`, a missing `sound_uri`, an alarm named
"Alarm"). The port keeps `aa{sv}`, the GNOME idiom for a list of records,
with kebab-case keys like every other name of its schema, and no
fallbacks (no compatibility before 1.0):

| Record | Key | Type | Meaning |
|---|---|---|---|
| alarm | `id` | s | a 128-bit identifier, hexadecimal |
| alarm | `name` | s | the name, possibly empty |
| alarm | `colour` | s | the name's colour, one of libadwaita's nine accent colours by its name (`blue` ... `slate`); absent for none (new in the port, the owner, 2026-12-22) |
| alarm | `hour`, `minute` | x | the wall-clock time |
| alarm | `days` | ax | ISO weekdays it repeats on |
| alarm | `ring-time` | s | RFC 3339 instant of the next ring, absent when off |
| alarm | `snooze-minutes`, `ring-minutes` | x | one of 1, 5, 10, 15, 20, 30 |
| alarm | `sound` | s | a sound's name (`toys`, `silent`) |
| timer | `duration` | x | seconds, 1 to 359,999 |
| timer | `name` | s | the title, possibly empty |
| timer | `colour` | s | the title's colour, one of libadwaita's nine accent colours by its name (`blue` ... `slate`); absent for none (new in the port, the owner, 2026-12-22) |
| stopwatch | `id` | s | a 128-bit identifier, hexadecimal |
| stopwatch | `name` | s | the name, possibly empty |
| stopwatch | `colour` | s | the name's colour, one of libadwaita's nine accent colours by its name (`blue` ... `slate`); absent for none (new in the port, the owner, 2026-12-22) |
| stopwatch | `state` | s | `reset`, `running` or `stopped` |
| stopwatch | `counted` | x | nanoseconds counted before it last started; stopped, all it counted |
| stopwatch | `started-boot` | s | running only: the boot it last started in, the kernel's UUID |
| stopwatch | `started` | x | running only: nanoseconds since that boot it last started at |
| stopwatch | `started-wall` | s | running only: RFC 3339 instant it last started at, to the nanosecond |
| stopwatch | `laps` | ax | the laps' nanoseconds, the oldest first, 10,000 at most |

Every number is an `x`, 64 bits, so that a span is kept to the
nanosecond and no value is cut on its way through a 32-bit `i`. The
stopwatches are state, not settings: they are kept in
`$XDG_STATE_HOME/atomos-clocks/stopwatches`, the `GVariant` normal form of
an `aa{sv}` of these records, at most 100, read after the window is shown
and written half a second after a change settles and as the program ends
(decision 0138, section 4). A running stopwatch counts on from the moment
it started: by the time since boot within its boot, and by the wall clock
across a reboot, never below what it counted. A file not in the normal
form is refused whole and left as it is until the stopwatches change.

A record that does not read (a key of the wrong type, an hour out of
range, an unknown sound) is left out and said to the journal; the rest
are kept. The reading is a parser of untrusted input (R18.2) and is
fuzzed.

World clocks upstream are GWeather's serialised locations (a variant of
name, code, coordinates). The port stores `as`: each clock's location
identifier (§2.6).

The alarms and timers are not settings: they are the alarm service's
(decision 0138), which keeps them in `$XDG_STATE_HOME/atomos-clocks/alarms`
and says them on the session bus as these records, a timer's with its
state too (`atomos-clocks-interface`); the schema holds no key of them.

### 2.5 The duration of the "Alarm set" toast (cutils.c:24-155)

Upstream 50 formats with ICU's `unit/day-and-hour-and-minute
unit-width-full-name`; 49 and earlier concatenated "%s day"/"%s hour"/
"%s minute" with a translated " and " (upstream bug #336: a sentence made
of pieces). The port takes ICU's approach without ICU: each unit is a
whole phrase of upstream 49's catalogue (`ngettext ("%s hour", "%s hours")`,
translated in 49's catalogues), and two or three phrases are joined by a
list pattern whose order the translator owns ("%1$s, %2$s",
"%1$s, %2$s, %3$s", context "Units of a duration"), as ICU's full-width
unit format joins them ("1 hour, 30 minutes"). The span is rounded up to
the minute (utils.vala:91-96).

### 2.6 The location table (libgweather 4.4.4, `Locations.xml`)

libgweather's database has 9 regions, 245 countries, 254 states, 4,348
cities and 2 named time zones. A city's zone is its own `tz-hint`, else
its state's, else its country's; every city has one. The port takes the
cities and the named zones, not the 4,009 weather stations, into
`data/locations.tsv` of `atomos-places`, which the Weather reads too
(decision 0206): one row per place, its English name
and its message context as libgweather's catalogue knows them, its
state's and country's, its zone and coordinates. Two rows of
libgweather's are exact duplicates (Evreux, France; Zwolle, Netherlands)
and are taken once; one longitude libgweather has wrong (beyond 180
degrees) is corrected by the oracle test's errata. A place's identifier is
`<ISO country>/<state>/<name>` (`US/Oregon/Portland`, `DE/Berlin/Berlin`), or
libgweather's code for a named zone (`@UTC`, `@AoE`): readable, stable
across releases of the table, and unique (a test holds it). The table is
regenerated by an oracle test from Debian's `/usr/share/libgweather-4/Locations.xml`
with `ATOMOS_BLESS=1` (decision 0108).

Names are shown in the user's language through libgweather's own
catalogue domain, `libgweather-4.0-locations`, by the same context and
identifier libgweather looks them up with (decision 0108). *(Amended
2026-12-31, decision 0459 point 2: their translations are taken into an
atomos domain at build by the build's messages step and looked up there, none
read at run time; built by roadmap M22.820.)*

## 3. Windows and dialogs

| Window or dialog | Widgets | Actions and keys | CSS |
|---|---|---|---|
| Window (`AdwApplicationWindow`, hide on close) | `AdwToastOverlay`, `AdwNavigationView` with the main page (`AdwToolbarView`, `AdwHeaderBar` with "+" at its start and the select toggle before the primary menu, `AdwViewSwitcher`, `AdwViewStack` of four faces, `AdwViewSwitcherBar` below 600 sp, and while a face selects the "N Selected" title and a `GtkActionBar` of Select All and Delete; below 400 sp also the stopwatch's time smaller), the standalone page, the ringing page; 360 by 294 at the least | `win.select-all` Ctrl+A, `win.delete-selected` Delete, `win.new` (no key: Ctrl+N is New Window across the desktop, 2026-12-28), `win.navigate-forward` Ctrl+Alt+Page Down, `win.navigate-backward` Ctrl+Alt+Page Up, `win.set-page` Alt+1…4, Escape, F10, the kit's `app.help` F1, `app.quit` Ctrl+Q, `window.close` Ctrl+W, `app.shortcuts` Ctrl+?, `app.about` | |
| World face | the kit's empty state (No World Clocks, Add World Clock), `GtkListBox.boxed-list` of rows | row activation opens the standalone page, or selects | `.clock-time` pill, `.none/.night/.astro/.naut/.civil/.day` |
| World row (`GtkListBoxRow`) | the one row shape: check, place, time pill, day and offset, delete | `world.remove` | `.overview-time` |
| Standalone page (`AdwBreakpointBin`) | header with title and subtitle, the time large (small below 400 sp), the day, sunrise and sunset | Escape pops | `.clocks-standalone-label`, `-small`, `.clocks-secondary-standalone-label` |
| Location dialog (`AdwDialog`) | a plain header with its close button, the search entry the dialog's full width, three status pages, result rows; no Cancel, no Add | a result chosen adds its place and closes the dialog; Escape closes it | |
| Alarm face | the kit's empty state (No Alarms, Add Alarm), rows | Enter on a row edits, or selects | |
| Alarm row (`GtkListBoxRow`) | the one row shape: check, swatch and title, time, repeats, switch, delete | `alarm.remove` | `.active`, `.overview-time`, `.coloured`, `.colour-swatch` |
| Alarm setup (`AdwDialog`, navigation view) | banner, hour and minute spin buttons, AM/PM toggle, day picker, name entry, colour row, sound row, ring and snooze combo rows, remove row; the sound chooser page | | `.clocks-alarm-setup-time`, `.clocks-ampm-toggle-button` |
| Ringing page | time, name, Stop, Snooze | `app.stop-alarm(s)`, `app.snooze-alarm(s)` | `.clocks-ringing-label`, `.clocks-ringing-title`, `.large-button` |
| Stopwatch face | the list of stopwatches (the one row shape: check, swatch and name, time, count of laps, Lap, Start/Pause, delete), the kit's empty state (No Stopwatches, Add Stopwatch) | `win.new` opens the stopwatch's dialog, Escape (pauses all), `stopwatch.remove` | `.overview-time` |
| Stopwatch dialog (`AdwDialog`) | Cancel and Add (Done when editing), name entry, colour row | `stopwatch-dialog.cancel`, `stopwatch-dialog.add` | |
| Stopwatch page (`AdwNavigationPage`) | h:m:s.d labels, Lap/Reset and Start/Pause round buttons under the time, the laps below, the fastest and the slowest marked from three laps; menu Edit, Copy Laps, Export Laps (`GtkFileDialog`; no entry ends in an ellipsis, R23.6), Delete (toast with Undo) | `stopwatch.primary`, `stopwatch.secondary`, `stopwatch.edit`, `stopwatch.copy-laps`, `stopwatch.export-laps`, `stopwatch.delete`; Escape pauses, then leaves, and never resets (amended 2026-12-28 by the desktop's one key table, R23.9: Escape leaves or cancels, and never destroys; upstream's Escape reset a paused stopwatch and lost its laps), and Reset offers Undo Reset in a toast that gives the time and the laps back while the stopwatch was neither started nor reset since; a start or a newer Reset takes the toast away (`overview::offer_undo_titled`, `stopwatch_item::Reset`) | `.stopped-/running-/paused-stopwatch`, `.lap-time`, `.compact` below 400 sp |
| Timer face | the kit's empty state (No Timers, Add Timer), or the list of timers | Escape pauses all; a row's activation opens Edit Timer, or selects | |
| Timer row | the one row shape: check, swatch and name, countdown, the whole duration, Reset while paused, Start/Pause, delete | `timer.remove` | `.overview-time`; pause blink by `adw::TimedAnimation` |
| Timer setup dialog | Cancel and Start (Done when editing); the setup (quick start, spin buttons), name entry, colour row; editing, the name and the colour alone | `timer-dialog.cancel`, `timer-dialog.start` | `.clocks-spinbutton`, `.clocks-timer-label` |
| Shortcuts dialog | the kit's (R7.4) | | |
| About dialog | the kit's | | |

## 4. Settings schema

`de.ts13.atomos.Clocks`, path `/de/ts13/atomos/Clocks/`, domain
`atomos-clocks`. Upstream's child schema `org.gnome.clocks.state.window`
is folded into the one schema, as the Calculator's is:

| Key | Type | Default | Upstream |
|---|---|---|---|
| `world-clocks` | `as` | `[]` | `world-clocks` `aa{sv}` |
| `alarms` | `aa{sv}` | `[]` | same, keys of §2.4 |
| `timers` | `aa{sv}` | `[]` | same |
| `panel` | enum `world`, `alarm`, `stopwatch`, `timer` | `world` | `state.window.panel-id` |

Upstream's `state.window.size` and `state.window.maximized` are not
ported: the compositor keeps every window's place and size (R23.13,
decision 0361), and the window opens at its template's 870 by 690.

`geolocation` is dropped with the automatic location (§8).

The clock format (12- or 24-hour) is the desktop's:
`org.gnome.desktop.interface` `clock-format`, opened through the kit
(R8.2) and followed live; where that schema is missing, 24-hour. Upstream
asked the Settings portal synchronously on the main thread first; a D-Bus
question waits for the amendment of decision 0041 (R14.2).

## 5. Command line

`--version` (`-v`) prints `atomos-clocks <version>` and exits 0, as
upstream's prints `Clocks 51.0`. GApplication's own options remain; the
bus starts the Clocks by their own unit, which runs them as a
`GApplication` service, `--gapplication-service` (decision 0239 as amended
on 2026-12-25): started for the alarm service's `Activate`, they show
their window. Before anything, `main` starts GStreamer, which GTK's media
files ring the sound chooser's previews through, and the alarm service's
`main` its own, for its bells (`atomos_gstreamer`; R12.4 as amended
2026-12-25, measurement 0347), with the types that write GLib's unlocked
table of value transformations as they are first used, so that no
streaming thread of GStreamer's writes it beside GTK (measurement 0345).
The alarm service shows the Clocks by D-Bus activation
(`atomos-activation`), never by a command line.

The tree is declared in the model, `atomos-clocks-model`'s `command_line`
(`COMMAND_LINE`, D-20261223-0659-4), and is what the program will read its
words by, as GNU's `getopt_long` reads them and before the toolkit sees
any, once the own application library takes the hand-over to the first
instance (uiapplication1); until then GLib reads the command line as
above. The tree says `atomos-clocks [OPTION]...`: no option of the Clocks'
own and no operand, so that every launch it takes is an activation, which
shows the window. `--help` is written from the tree, in English as every
atomos command line's help (CLI-074); `--version` prints `atomos-clocks`
and the version and exits 0; a word the tree does not take is refused on
standard error in GNU's words, with status 2. Its unit tests read each
word through it.

What the tree changes, and why: the version is GNU's `--version` alone, as
in every program of atomos, and the app's `-v` is refused; none of
GApplication's own options is taken but `--gapplication-service`, the
switch every app's unit starts it with, which every app's tree takes from
its one declaration beside the help and the version
(`atomos_arguments::APP_SERVICE`, decision 0239): its name is GLib's as
long as GLib reads the words, and the own application library changes that
one declaration (uiapplication1).

## 6. Tests

Upstream has none. The port's:

| Target | Kind | What |
|---|---|---|
| model unit tests | unit | every function of every module |
| model `tests/*.rs` | integration and property | the formats of §2 as fixture rows; the alarm and timer state machines over time, zone changes and DST; the stopwatch's laps; the records' reading |
| `atomos-places` `tests/places.rs`, `tests/sun.rs` | integration and property | search ranking and folding; sunrise and sunset against the U.S. Naval Observatory's published table (fixture rows with their source) |
| `atomos-places` `tests/oracle.rs` | oracle | the zones' offsets against `zdump` (tzdata); the location table regenerated from libgweather's `Locations.xml` |
| `fuzz/targets/check_clocks_records.rs` | fuzz | the records of §2.4 |
| `fuzz/targets/read_places_table.rs` | fuzz | the table of §2.6, the world clock identifiers, and a search query |
| app `tests/window.rs` (`harness = false`) | window | every face, page and dialog constructed, driven by actions and keys, drawn and compared, its accessibility tree held, nothing unnamed, the keyboard walk; dark and German (upstream's high-contrast style is not carried and no large-text test is made, because atomos offers no high-contrast style or text-size setting: the owner, 2026-12-26, D-20261226-1638); the system clock's refusals |
| app unit tests | unit | the clock's timers and zone file, the zones' reading, the bell, the locale's words |
| app `tests/translations.rs` | golden | the template made from the sources; catalogues, `LINGUAS`, `untranslated.tsv` |

## 7. Translations

- Domain `atomos-clocks`. Upstream's 83 catalogues (`po/LINGUAS`) are taken
  over by context and identifier.
- The messages of the dropped parts go with them: the search provider's,
  "Current location" (the automatic clock), the geolocation key's summary
  and description, the Help page's link.
- The duration's unit phrases ("%s day", "%s hour", "%s minute") come back
  from upstream 49's catalogues (§2.5); the list patterns are new.
- Location names are not this domain's: libgweather's catalogue
  translates them (§2.6), taken into an atomos domain at build *(amended
  2026-12-31, decision 0459 point 2; roadmap M22.820)*.
- The kit's messages -- its menu items, the about dialog's notices and
  licence names, the help's toasts -- are this domain's too (R9.4).
  `_Keyboard Shortcuts`, `_Help` and `translator-credits` keep upstream's
  translations; every language of `po/LINGUAS` translates the rest, as
  R9.5 says.
- 39 of the 83 languages were complete and shipped at the port; since
  2026-12-30 `po/LINGUAS` names the desktop's languages, `atomos_gettext::languages` (D-20261227-2016; R9.5), each complete. The schema's description
  of `world-clocks`, "List of world clocks to show.", is 51.0's own message,
  and 51.0's catalogues translate it in 79 languages. The port's catalogues
  had left it untranslated, the one schema description written over several
  lines, and so had kept every language out of `LINGUAS` from the port
  until the fix of 2026-12-21, which took the 79 translations over.

## 8. Dropped, and why

- **The automatic "current location" clock** (`geocoding.vala`, GeoClue,
  geocode-glib, the `geolocation` key): the owner's R1.4, no location
  service. With it go upstream issues #152, #248, #318, #408 and #467.
  Upstream's World page with no clock shows a globe and **Add World
  Clock…** and nothing of the time (`world-face.ui`, read from GNOME
  Clocks 48.0's resource as Debian ships it): the automatic clock was what
  showed the time there. The port's empty page showed the machine's own
  time and weekday from 2026-12-21 (the block of the desktop session's test
  machine, after the live demonstration); since decision 0267 every empty face is the kit's
  one empty state -- icon, "No World Clocks", "Add World Clock" -- by the
  owner's word of 2026-12-22, and the machine's time is the desktop shell's top
  bar's.

  Since the owner's P-1 to P-4 (2026-12-20) atomos has a location service
  of its own ([decision 0201](../../decisions/0201-the-location-service.md));
  the clock comes back on the portal's Location with M12.67, never on
  GeoClue.
- **The GNOME Shell search provider** (`search-provider.vala`, the
  `.search-provider.ini`) and **`org.gnome.Shell.ClocksIntegration`**
  (`world-shell-world-clocks.vala`), with `app.add-location`: there is no
  GNOME Shell. The Clocks are the desktop shell's provider instead
  ([decision 0262](../../decisions/0262-apps-contribute-to-the-shell-as-declared-providers.md),
  `provider.rs`): each world clock a date-menu entry
  (`de.ts13.atomos.DesktopShell.DateMenu1`), its city and zone, whose time the desktop
  shell draws; each stopwatch that runs or holds a count a live item
  (`de.ts13.atomos.DesktopShell.LiveItems1`) with the application's actions
  `pause-stopwatch`, `start-stopwatch` and `reset-stopwatch`; the timers,
  ringing alarms and the next alarm are the alarm service's live items.
  Each live item carries the label colour the person gave its stopwatch,
  timer or alarm (`colour`, decision 0262 amended 2026-12-23), so that the
  top bar marks it as its row here is marked. A search of the
  world clocks' places is not served yet (M22.52).
- **The Settings portal** for the clock format: a D-Bus question (R14.2);
  GSettings is read instead (§4).
- **`gnome-desktop`'s `GnomeWallClock`**: a `timerfd` with
  `TFD_TIMER_CANCEL_ON_SET`, as R21.1 asks of the desktop shell's clock.
- **ICU**: the duration is formatted from catalogue messages (§2.5).
- **The Mallard help** (`help/`): F1 and the primary menu's Help, the
  kit's `app.help`, open the Clocks' page of the atomos manual installed on
  the machine (`/usr/share/doc/atomos/html/desktop/clocks.html`), offline,
  in the default browser; where it is not installed, a toast says so
  (R23.11). No online page is opened, and none is named in the metainfo.
- **The Devel profile**, `.devel` style, the Flatpak and Snap manifests,
  the screenshots, the release history.

## 9. Improvement list

Legend: **F** = fixed without asking (a bug), **D** = a change a person
sees, which needs a product decision; upstream's behaviour is kept until it
is decided. "#N" = <https://gitlab.gnome.org/GNOME/gnome-clocks/-/issues/N>,
"insp." = by reading 51.0.

### 9.1 Time and the sun

1. **F** `twilight.c`'s seasons are wrong: `is_in_north_summer` tests
   `6 >= month && month <= 8` (true for January to June) and
   `is_in_north_winter` `1 >= month + 1` (never true), so the polar test
   misjudges most of the year (insp., twilight.c:39-56).
2. **F** Two different solar algorithms: the row's colour from
   `twilight.c`'s sunrise equation, the standalone page's sunrise and
   sunset from libgweather's `sun.c`; the colour changes minutes away from
   the time printed. One computation, NOAA's solar position (Meeus), for
   both; the row's state is the sun's elevation now (day above -0.833°,
   civil above -6°, nautical above -12°, astronomical above -18°), which
   is exact at the poles where rise and set do not exist (insp.).
3. **F** The sunrise equation truncates the day number to an `int` and
   drops whole days when converting (`modf`), then patches a sunset
   before its sunrise by adding a day (twilight.c:85, world-item.vala:299);
   sunrise and sunset are computed as instants of the place's own date.
4. **F** A new `GWeather.Info` is made for every clock every minute
   (world-item.vala:378) and the whole list redrawn (world-face.vala:83);
   the sun's times are computed once per place and day, and a row changes
   only what changed.
5. **F** The wall clock is read from the Settings portal **synchronously
   on the main thread** at start (utils.vala:205, R12.4). The clock format
   is GSettings' (section 4); the zone file, the world clocks' zones and
   the search results' zones are read off the main thread (`zones.rs`),
   the window shown before they are.
6. **F** An alarm rings at the instant computed in the zone it was set in:
   after the zone changes, a 07:00 alarm rings at the old zone's 07:00
   (#375). Active alarms are rescheduled from their wall-clock time when
   the zone changes, the first change being the start's, from UTC to the
   zone read.
7. **F** A countdown or a stopwatch stops while the machine sleeps:
   `GLib.Timer` counts `CLOCK_MONOTONIC` (#283, #394). Both count
   `CLOCK_BOOTTIME`, and the timer's end is a `timerfd` on it, which fires
   on resume.
8. **F** A running timer polls every 100 ms, also with the window hidden
   (timer-item.vala:116; #245, R22.5). It wakes once a second only while
   its row is shown, and otherwise once, at its end.

### 9.2 World clocks

9. **F** The search returns the first twelve cities **in the database's
   order** that contain the text, so "Lon" may not find London (#146,
   world-location-dialog.vala:154-187): results are ranked (the name in
   the reader's language holds every word of the text, then the English
   name, then the country; within each by the desktop's one score -- the
   name's start, a word's start, its inside, the shorter name first;
   decision 0205) before twelve are taken.
10. **F** A search for "Sao Paulo" does not find the city whose name carries a tilde: only the
    English name is folded to ASCII (#192); the text and every name are
    folded alike by the desktop's one folding (`atomos-matching`, decision
    0205: Unicode's compatibility caseless match, marks removed).
11. **F** London can be added twice, and "Santa Cruz de Tenerife" comes
    back as another place after a restart (#329, #288): GWeather's
    serialised variant is matched loosely; the port identifies a place by
    its identifier (§2.6).
12. **F** The window's size and panel are kept with `settings.delay()`
    and written only when the window closes (window.vala:97,140): lost on
    a crash. The panel is written when it changes (R8.3); the window's size
    is the compositor's, which keeps every window's (R23.13).
13. **D** The order is taken when a clock is added (world-face.vala:44,
    then at the moment the face was made); a list open across a change of
    offset keeps its old order. Kept; a re-sort at each zone transition is
    possible.

### 9.3 Alarms

14. **F** An alarm is due when `now > ring_time`, strictly, at the minute
    tick (alarm-item.vala:259); due at `now >= ring_time`.
15. **F** Removing an alarm while it rings leaves the ringing page with
    dead buttons (#416, #373): the page follows the alarm's removal.
16. **F** The alarm's sound is a file URI (`sound_uri`); a sound moved by a
    new version no longer matches (#449). Stored by name (§2.4).
17. **F** "You already have an alarm for this time" refuses an alarm at the
    same time on other days (#367): a duplicate is one that would ring at
    the same minute on some day: the same time and overlapping days, a
    one-time alarm counting as every day.
18. **F** Upstream's `delete` of a ringing alarm never stops the bell
    (alarm-face.vala:99, the bell stops only on a state change); removing
    a ringing alarm stops its bell and withdraws its notification.
19. **F** Each alarm makes a `GtkMediaFile` and a notification when its
    name is set, also while it is only edited (alarm-item.vala:183); made
    when it rings.

### 9.4 Stopwatch and timer

20. **F** A lap's delta is computed against "the lap before" fetched as
    item 1 of the list when the row is made (stopwatch-face.vala:70), wrong
    for every row the list box makes again; the model keeps each lap's
    delta.
21. **F** Laps are `double` seconds, written through `floor(d*100)/100`
    and `(int)(r*10)`, which writes 0.3 s as `2` (stopwatch-laps-row.vala:25);
    integer nanoseconds (`Duration`) throughout.
22. **D** The stopwatch is not kept across a restart (#427). Kept, a
    running one counting on (§2.4; decision 0138, section 4). Done.
23. **F** A timer can ring more than once, or again after it ended
    (#407, #382: the bell's media stream outlives its timer); one bell per
    ring, stopped when the timer is reset, deleted or restarted.
24. **F** The pause blink stops when the row's position changes by sorting
    (#334): the blink follows the timer's state, not the row.
25. **F** The setup's carry from seconds and minutes to hours parses with
    `int.parse`, which overflows on a long number (timer-setup.vala:108);
    bounded to 99:59:59.
26. **D** A running timer is not kept across a restart (#224, #294). Kept,
    and done: the timers are the alarm service's (decision 0138), which
    keeps every timer, a running one counting on by the boot clock within
    its boot and by the wall clock across a reboot, and rings it whether
    Clocks runs or not. Clocks shows them (`alarm_service.rs`) and counts
    a running one's countdown from the end the service says.

### 9.5 Keys, accessibility, application

27. **F** The shortcuts dialog lists Escape as "Pause All" under Stopwatch
    and "Reset" under Timer (shortcuts-dialog.ui:96-110); the faces do the
    opposite (stopwatch-face.vala:282, timer-face.vala:181). Each title is
    put under the section whose face does it.
28. **F** The world row's and the alarm row's delete buttons, the timer
    row's icon buttons and the header's "new" button are named by their
    tooltips alone (R11.1); each has an accessible label.
29. **F** A missed alarm is shown in red only (alarm-row.vala:110): the
    text says "missed" and the row's `Invalid` state is set (R11.3).
30. **F** The duration of the "Alarm set for … from now" toast comes from
    ICU through `setlocale (LC_TIME, NULL)` (cutils.c:84); without ICU, its
    phrases are the catalogue's (§2.5).
31. **D** Alarms ring only while Clocks runs (#1, #161, #177); upstream
    keeps running hidden after the window is closed. Done by decision
    0138: the alarm service, `atomos-clocks-alarms`, one per person and
    started with the session or by the bus, keeps the alarms and timers,
    rings them, sends their notifications and asks the wake broker to wake
    a sleeping machine for the next one (#100, #293; the broker's
    `CLOCK_BOOTTIME_ALARM` timer). Clocks is only their
    face: it reads them on the bus (`Get`, then every `Changed`), asks
    every change a person makes of the service, shows the ringing page of
    an alarm the service says rings, and says in a toast when a change was
    not made. Its window still hides on close, as upstream's; nothing
    rings in it any more. Without a service on the bus Clocks shows no
    alarms and no timers. The notifications are no longer withdrawn as the
    window becomes active: they are the service's, and its interface has
    no call for it.
32. **D** The location search shows at most twelve results (#146); kept,
    now ranked (F9).
33. **D** "Current timezone" for a clock at the local offset (#371). Kept.
34. **D** A ringing alarm's notification is of `high` priority and may
    disappear (#274); `urgent` keeps it. Kept.

### 9.6 Robustness

35. **F** Upstream crashes on null locations, missing sounds and dead
    windows (#346, #368, #376, #325; `(Item) a` casts throughout); the port
    has no path that unwraps.
36. **F** A record of the wrong type in the settings aborts upstream's
    `(int32) val` casts (alarm-item.vala:306); the port's reader refuses
    the record and keeps the rest (§2.4).

### 9.7 Found while porting

37. **F** The "Alarm set for ... from now" toast comes at every change of an
    alarm's ring time (alarm-face.vala:79), also when the alarm sets itself
    again after it was missed or the zone changed, which nobody asked about;
    it comes when a person sets, edits, switches on or snoozes an alarm.
38. **F** The world clocks are sorted by the zones' **standard** offsets
    (world-face.vala:50), so in summer a zone with daylight saving sorts
    after one an hour ahead of it, out of the order of the differences
    the rows show; sorted by the offset in force.
39. **F** The laps are unbounded (stopwatch-face.vala:144), a row each;
    a stopwatch held at Enter grows without end. At most 10,000 laps
    (`stopwatch::LAP_LIMIT`), after which Lap does nothing.
40. **F** At 360 px the stopwatch's time, 70 px digits (gnome-clocks.css),
    asks for 363 px: it runs past both edges of the stopwatch, and since
    the view stack is as wide as its widest face, it widens every face, which
    libadwaita warns of ("AdwToastOverlay … exceeds … width: requested
    363 px, 360 px available") -- not the bottom view switcher, as had been
    supposed. Below 400 sp the window makes the stopwatch `compact`, which
    draws the time a fifth smaller (56 px, the tenths 40 px).

### 9.8 One overview (decision 0267)

41. **D** The four faces had four shapes (an action row, the time above
    or below its title, the controls beside or below the row). One row
    shape for all four: check, texts (title, time, line), controls,
    delete; a world clock, an alarm, a stopwatch or a timer opened by its
    row's activation.
42. **D** Only alarms and world clocks were deleted from their rows, at
    once and for good. Every face deletes from its rows and by GNOME's
    selection mode, in one counted toast whose Undo brings back what it
    deleted.
43. **D** The faces' empty pages differed, and the timers' showed the
    setup. One empty state, the kit's; the quick start inside the add-timer
    dialog; "Add Alarm", "Add World Clock" without upstream's ellipsis,
    translated as upstream's were, without it (`atomos_gettext`'s
    ellipsis transform).
44. **D** A stopwatch was named on its page, a timer by a title entry on
    its row. Both are named, and coloured, in dialogs like the alarm's;
    the timer row's title entry is gone.
45. **D** The location dialog's Cancel and Add, and its search bar under
    the header: a full-width search entry, a result chosen adds and
    closes, as the owner's brief asks after GNOME Clocks main (whose
    sources were not read; decision 0267).
46. **D** Label colours for alarms, stopwatches and timers (R23.16), kept
    in the records (§2.4) and the stopwatches' file.
47. **D** The fastest and the slowest lap marked from three laps
    (`stopwatch::extremes`); an alarm's bell fades in over 30 s (the
    alarm service's `bell::loudness`).

### 9.9 Found in review

48. **F** The sound chooser's preview stayed marked as playing after its
    stream failed, its failure said to the journal alone (archreview
    R31-10): the bell asked only whether its sound had ended, and GTK's
    `gtk_media_stream_gerror` pauses a failed stream without ending it.
    The bell keeps no state beside its stream and reads the stream's error
    itself (`Bell::is_ringing`); it tells whoever rang it once, as the
    stream fails, and the chooser drops the mark and says in a toast of
    its page that the sound could not be played (R13.2).

## 10. The model's API

The model, `atomos-clocks-model`, knows no GLib: the program hands it the
time, the zone and the locale's words.

- `text`: `Text` (a message -- the desktop's one `atomos_gettext::Message`,
  its context, identifier and plural -- with its count and values, which
  may be texts themselves, or a literal), and `messages()` listing every
  message the model can return.
- `locale::Words`: the periods' names, the weekdays' abbreviations and
  names, the first weekday and the radix, as the program reads them.
- `clock_face`: the clock text of §2.1 in either format.
- `difference`: the text of §2.2.
- `span`: the duration of §2.5.
- `weekdays::Weekdays`: the set of §2.3, its label and its numbers.
- `world`: a place's time, offset, day ("Today", "Tomorrow",
  "Yesterday") and labels.
- `alarm`: the alarm, its next ring in a zone, its state machine (ready,
  ringing, snoozing, missed), its conflicts; `sound::Sound`, the 22
  sounds and silence; `record`: the records of §2.4 read and written.
- `timer`, `stopwatch`: the two state machines over boot time.

The places and the sun are `atomos-places`', which the Weather reads too
(decision 0206): at its root the table of §2.6, its places, identifiers
and the ranked search by the desktop's one matching (decision 0205); `atomos_places::sun` the elevation, the
state of §9 F2 (its CSS class, `SunState::word`), and a day's rise and
set.

## 11. Against the rulebook

| Rule | State |
|---|---|
| R16.1 budgets | held (measurement 0104, against Debian's GNOME Clocks 48): the start equal within the runs' spread, the memory smaller in every run, with both renderers |
| R22.9 budgets | exceeded on this machine with the default renderer (545.8 ms, 151.5 MiB), as by upstream (545.5 ms, 161.0 MiB); inside with Cairo (110.3 ms, 39.1 MiB); the verdict waits for reference hardware (DQ-8) |
| R20.3, R22.12 fluidity | no fluidity harness exists yet (DQ-7); the reference interactions will be the stopwatch running and scrolling the world clocks |
| R22.14, R22.15 sandbox | its app profile is laid with every section at the closed end ([the app profile](../app-profile.md)); no right in it and no seccomp list until the sandbox (M22.3) |
| R22.18 media | the sound chooser's preview plays through `GtkMediaFile`, GTK's GStreamer backend, as upstream; the alarms' and timers' bell is the alarm service's, a GStreamer pipeline of its own; the playback stack is `[pending DQ-2]` |

## 12. Interaction review

The Clocks against the rulebook's §23 and against upstream's main
(gnome-clocks `cb6f572`, 2026-12-04, as
`research/desktop-unification-strands/hig.md` read it), 2026-12-20 (R23.14).

| Pattern | The Clocks | Upstream main | State |
|---|---|---|---|
| Header (R23.1) | start: "+" on every face, named by its tooltip in upstream's words (Add World Clock, New Alarm, New Stopwatch, New Timer); centre: the view switcher, the title "Clocks" below 600 sp, "N Selected" while a face selects; end: the select toggle, insensitive on a face without items, and the primary menu | the same (`header-bar.ui`), none on the stopwatch | kept; the select toggle new (decision 0267) Known break, 2026-12-28: R23.6 says "Add Alarm", "Add Stopwatch", "Add Timer" for an item put in a list; the words follow in 05-desktoplanguages (`~/tcc/offload-logs/actvocabulary-addendum-05-desktoplanguages.md`) |
| Primary menu (R23.2) | the kit's standard group alone: Keyboard Shortcuts, Help, About Clocks; no Preferences, no New Window, no tabs (the owner, 2026-12-20). The template's menu is empty; the kit fills it | Keyboard Shortcuts, Help, About Clocks | kept; a test holds it to the rules (`menu::violations`) |
| Keys (R23.9) | the kit's table type: F1 `app.help`, F10, Ctrl+?, Ctrl+W, Ctrl+Q, Ctrl+Alt+Page Down and Up, Alt+1 to 4, and Escape per face | `win.help` F1; Ctrl+W unlisted; Ctrl+N added a clock, an alarm, a stopwatch or a timer | fixed: `win.help` is the kit's `app.help`, Ctrl+W is listed; a test holds the table to the rules (`keys::violations`); amended 2026-12-28: Ctrl+N is New Window across the desktop (R23.2, R23.9), which the Clocks have not, so `win.new` has no key and the four rows of one action are gone (one action, one row) |
| Widths (R23.7) | the window `max-width: 600sp` (narrow: the switcher to the bottom bar), `max-width: 400sp` (compact: also the stopwatch's time smaller, F40); the standalone page `max-width: 400sp`; 360 by 294 at the least | `max-width: 600sp` | fixed: no face asks for more than 360 by 294, nothing warns there, and each has its picture (`tests/golden/<face>/narrowest.png`) |
| Search (R23.4) | the location dialog's search entry; the world clock list has none | the same | departure: type-to-search on the world clock list (design §2.4) waits for a later step |
| Long work (R23.5) | none: no work of the Clocks outlasts a second | none | kept |
| Dialogs (R23.8) | the location, alarm setup, timer setup and stopwatch dialogs, `AdwDialog`s; every deletion offers Undo in its toast | the same, deletions without Undo | fixed (decision 0267) |
| States (R23.6) | every empty face the kit's empty state, its button opening the "+" button's dialog | a status page per face, the timers' setup | fixed (decision 0267) |
| Preferences (R23.10) | none: the clock format is the desktop's | none | kept |
| Help (R23.11) | the kit's `app.help`: the manual's page on the machine, offline | `help:gnome-clocks` in Yelp | fixed (§8) |
| About (R23.12) | the kit's dialog: atomos and its developer, GNOME Clocks 51.0's developers as its about dialog lists them, its copyright and GPL-2.0-or-later, the port's GPL-3.0-or-later | upstream's own | fixed |
| Window state (R23.13) | none of the app's: the compositor keeps every window's place and size (decision 0361); Ctrl+Q closes the window through its close request, which hides it, and then quits | `state.window`, delayed to the close | fixed (§4) |
| Stopwatch | several stopwatches in a list; each one's page with the controls under the time, lap copy and export, kept across a restart | one stopwatch; Start and Lap as text pills at the bottom edge | departure, done: the owner, 2026-12-20; design §5.2; decision 0138, section 4 |
