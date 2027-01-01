# Attribution

| Upstream | Source | Version | Follows | Licence |
| --- | --- | --- | --- | --- |
| gnome-clocks | git+https://gitlab.gnome.org/GNOME/gnome-clocks | 51.0 | 51.0 | GPL-2.0-or-later |

This crate, the Clocks of the atomos Desktop, is a port of **GNOME Clocks**
(<https://apps.gnome.org/Clocks/>, repository
<https://gitlab.gnome.org/GNOME/gnome-clocks>) to Rust. GNOME is named here
as the origin only; the product is "Clocks" of the atomos Desktop.

What it takes of upstream:

- **Code**: the application in `src/*.vala` and `src/cutils.c` -- the
  window, the world clocks, the alarms, the stopwatch, the timers, the sound
  chooser, the dialogs and the command line -- ported to Rust in `src/`.
- **Interface definitions**: `data/ui/*.ui`, kept as GtkBuilder XML in
  `data/ui/`; `header-bar.ui` folded into the window's.
- **Assets**: the stylesheet `data/css/gnome-clocks.css` as `data/style.css`,
  without the `.hidden` class (only the automatic location used it); the
  app icons `org.gnome.clocks.svg` and `org.gnome.clocks-symbolic.svg` under
  `data/icons/`; the seven in-window icons of `data/gtk/icons/` and the
  sounds of `data/sounds/` under `data/resources/`, compiled into
  `data/resources/clocks.gresource` (decision 0109).
- **Data**: the settings schema, the desktop entry and the AppStream
  metainfo, in `data/`.
- **Translations**: upstream's `po/*.po`, whose messages this crate's `po/`
  keeps by (context, msgid).

The engine -- the clock text, the time differences, the weekdays, the
alarm, timer and stopwatch state machines and the settings records -- is
ported in the sibling crate `atomos-clocks-model`, which carries its own
`ATTRIBUTION.md`. The table of places the world clocks are chosen from,
taken from libgweather's `Locations.xml`, its search and the sunrise and
sunset are in `atomos-places`, which the Weather reads too and which
carries its own as well. The alarms and timers are rung by the alarm
service, `atomos-clocks-alarms`, and what the two programs share is
`atomos-clocks-interface`; each carries its own record.

## Licence

GNOME Clocks is licensed GPL-2.0-or-later (`LICENSE.md`, `meson.build`'s
`license`, the headers of `src/*`: "either version 2 of the License, or (at
your option) any later version"); its about dialog says GPL 2.0.
`src/twilight.c` alone says `GPL-3.0-or-later`. This crate takes all of it
under **GPL-3.0-or-later**, as the "or later" of upstream's licence allows,
and as decision 0103 requires of every crate that ports GNOME; the text is
in `LICENSES/GPL-3.0-or-later.txt`.

### Authors, as upstream lists them

- Developers (the about dialog, `src/window.vala`, and `AUTHORS.md`, which
  names the same people as having designed and implemented gnome-clocks):
  Alex Anthony, Paolo Borelli, Allan Day, Piotr Drąg, Emily Gonyer, Evgeny
  Bobkin, Maël Lavault, Seif Lotfy, William Jon McCann, Eslam Mostafa,
  Bastien Nocera, Volker Sobek, Jakub Steiner, Bilal Elmoussaoui, Zander
  Brown.
- Copyright, as the about dialog states it: © 2011 Collabora Ltd.;
  © 2012-2013 Collabora Ltd., Seif Lotfy, Emily Gonyer, Eslam Mostafa, Paolo
  Borelli, Volker Sobek; © 2019-2020 Bilal Elmoussaoui & Zander Brown et al.
- Copyright holders named in the headers of `src/*.vala` and `src/*.c`:
  Paolo Borelli (2013, 2014), Evgeny Bobkin (2013), Bilal Elmoussaoui
  (2020), Zander Brown (2020), Matyáš Hronek (2020), Adrien Plazas (2025),
  and Manuel Genovés (2020, `src/twilight.c`, ported to C by Zander Brown).
- The app icon: the GNOME Design Team, as its metadata names it. The
  symbolic app icon and the seven in-window icons name no author; they are
  upstream's.
- The sounds: their authors, listed under [Sounds](#sounds).
- The translations: the translators named in the header of each upstream
  `po/*.po`.

`AUTHORS.md` also credits a "daytime" photograph by "lohengrin_net"
(CC BY 2.0); the tree followed no longer carries it, and this crate takes
nothing of it.

### Files under another licence than the crate's

- `data/de.ts13.atomos.Clocks.metainfo.xml.in`: CC0-1.0, as upstream's
  `<metadata_license>` declares (`LICENSES/CC0-1.0.txt`).
- The alarm sounds and the timer's sound under `data/resources/sounds/`, and
  `data/resources/clocks.gresource` in so far as it holds them: each under
  its own licence, below.

### Icons

Upstream's tree declares no licence for its icons beyond the project's
(`CREDITS` lists sounds only), and they are taken under the project's
licence, as the Calculator's are. The scalable app icon,
`data/icons/hicolor/scalable/apps/de.ts13.atomos.Clocks.svg`, keeps the
embedded metadata of the Adwaita Icon Template it was drawn from, which
names the GNOME Design Team and CC-BY-SA-4.0. Read as that licence, the
icon is shared on its terms, its attribution kept in the file and here, and
an adaptation of it may be licensed GPLv3, with which Creative Commons
declared CC BY-SA 4.0 one-way compatible (8 October 2015). The symbolic app icon's metadata names the
Gnome Symbolic Icon Theme and no licence; the seven in-window icons carry
no metadata.

### Sounds

The 22 alarm sounds and the timer's sound, as upstream's
`data/sounds/CREDITS` lists them; the alarms' own Vorbis comments say the
same. The alarm sounds are upstream's FLAC files encoded to Ogg Vorbis with
`oggenc --serial 0`, the command upstream's build runs
(`data/resources/make-sounds.sh`): a change of format alone, which CC BY 4.0
(section 2(a)(4)) and CC BY 3.0 (section 3) allow without making an adapted
work. `complete.oga` is upstream's file as it is.

| Sound | Author | Source | Licence |
|---|---|---|---|
| `beep-beep` | Tim/corsica_s | <https://freesound.org/s/67091> | CC-BY-4.0 |
| `bird` | unfa | <https://freesound.org/s/186024/> | CC0-1.0 |
| `bonfire` | Jordan Daniel Mills | <https://freesound.org/s/108803/> | CC0-1.0 |
| `boudoir` | skylar.mianlind | <https://freesound.org/s/649404/> | CC-BY-4.0 |
| `bouncing` | Berivan Kilavuz | <https://freesound.org/s/262995/> | CC0-1.0 |
| `cautious-steps` | ImATaco | <https://freesound.org/s/709041/> | CC-BY-4.0 |
| `chirping` | djfroyd | <https://freesound.org/s/366490/> | CC-BY-3.0 |
| `class-act` | knzz.io | <https://freesound.org/s/784519/> | CC-BY-4.0 |
| `crossing-bell` | WeenyBeany | <https://freesound.org/s/737301/> | CC-BY-4.0 |
| `daydreaming` | MarcosPurziani | <https://freesound.org/s/537172/> | CC0-1.0 |
| `digitone` | Jakub Steiner | upstream's own | see below |
| `enchanting` | jerry.berumen | <https://freesound.org/s/762108/> | CC-BY-4.0 |
| `glass-bell` | zozu | <https://freesound.org/s/100358/> | CC0-1.0 |
| `guitar` | Valentin Sosnitskiy | <https://freesound.org/s/568315/> | CC-BY-4.0 |
| `jolly` | Jerry Berumen | <https://freesound.org/s/762117/> | CC-BY-4.0 |
| `mystery` | PhonosUPF | <https://freesound.org/s/488154/> | CC0-1.0 |
| `ping-ping` | Mattias "Mattix" Lahoud | <https://freesound.org/s/445058/> | CC0-1.0 |
| `school-bell` | melokacool | <https://freesound.org/s/613690/> | CC0-1.0 |
| `sonar` | assembly.diskette | <https://freesound.org/s/696022/> | CC0-1.0 |
| `sparkling` | nlux | <https://freesound.org/s/622773/> | CC-BY-4.0 |
| `tingling` | beckmen | <https://freesound.org/s/705172/> | CC0-1.0 |
| `toys` | Thirsk | <https://freesound.org/s/120968/> | CC-BY-3.0 |
| `complete` (the timer) | Dr. Richard Boulanger et al | <http://www.archive.org/details/Berklee44v11> | CC-BY-3.0 |

`digitone` is the one sound `CREDITS` gives no source or licence for: its
author is one of upstream's developers, and it is taken as part of the
program, under the program's licence. The licence texts are in
`LICENSES/CC-BY-3.0.txt`, `LICENSES/CC-BY-4.0.txt` and
`LICENSES/CC0-1.0.txt`.

## What atomos changed

- The alarms and timers are the alarm service's (decision 0138), which
  keeps them, rings them and wakes the machine for them while the Clocks are
  closed; the Clocks show them and ask the service for every change.
- The four faces share one row shape, a selection mode and deletion with
  Undo; alarms, stopwatches and timers carry a label colour; a person keeps
  several stopwatches, each named in a dialog and kept across a restart
  (decision 0267, decision 0138).
- The Clocks are the desktop shell's provider (decision 0262): their world
  clocks are date-menu entries, their running stopwatches live items, and
  their search provider is declared by the desktop entry's `Implements=`.
- The clock format is read from GSettings, not asked of the Settings
  portal on the main thread; the wall clock is a `timerfd` cancelled when
  the time is set, not `gnome-desktop`'s `GnomeWallClock`; the duration of
  the "Alarm set" toast is written from catalogue messages, without ICU.
- The window's size is the compositor's to keep, and the face shown is
  written when it changes; help and about are the kit's, and so is the
  shortcuts dialog, built from the Clocks' table of keys.
- The stylesheet drops its high-contrast rule (`@media (prefers-contrast:
  more)`, a bold time): atomos offers no high-contrast style (the owner's
  decision D-20261226-1638).
- `widgets.vala`'s `ContentStore` is a `gio::ListStore` used directly; its
  AM/PM toggle is a button of the alarm dialog's template.
- The empty `data/sounds/silent` is not carried: silence needs no file.

## Not taken

- `gnome-clocks:build-aux/` -- the Flatpak manifests: atomos builds its programs one way, into its own image
- `gnome-clocks:data/appdata/` -- the screenshots: they show upstream's window, not this one
- `gnome-clocks:data/org.gnome.Clocks.Source.svg` -- the icon's source drawing: the crate carries the drawn icons
- `gnome-clocks:data/org.gnome.clocks.search-provider.ini.in` -- GNOME Shell's registration of a search provider: the desktop shell finds the Clocks' provider by their desktop entry's `Implements=` (decision 0262)
- `gnome-clocks:data/org.gnome.clocks.service.in` -- the D-Bus service file: the bus starts the Clocks by their own unit, as a `GApplication` service (decision 0239)
- `gnome-clocks:data/sounds/silent` -- an empty file: silence needs no file
- `gnome-clocks:gnome-clocks.doap` -- the project's description for GNOME's infrastructure: the manifest declares the upstream instead
- `gnome-clocks:help/` -- the Mallard help: F1 opens the Clocks' page of the atomos manual installed on the machine (R23.11)
- `gnome-clocks:src/geocoding.vala` -- the automatic "current location" clock over GeoClue and geocode-glib, with the `geolocation` key: no location service yet; the clock comes back on the portal's Location, served by `atomos-location` (decision 0201, M12.67), never on GeoClue
- `gnome-clocks:src/twilight.c` -- the sunrise equation that coloured a clock: replaced by `atomos-places`' sun, one computation of the sun's elevation for the colour and the sunrise and sunset (the porting record's F1 to F3)
- `gnome-clocks:src/world-shell-world-clocks.vala` -- GNOME Shell's `org.gnome.Shell.ClocksIntegration`: there is no GNOME Shell; the Clocks give the desktop shell their world clocks as date-menu entries (`src/provider.rs`, decision 0262)

## Files

- `gnome-clocks:src/alarm-face.vala` -> `src/alarm_face/imp.rs` -- `Alarm.Face`'s template children and state as the face's subclass: gtk-rs splits a GObject type into its type and its subclass
- `gnome-clocks:data/ui/alarm-face.ui` -> `src/alarm_face/imp.rs` -- the template the subclass binds, laid out anew: its empty page is the kit's empty state (decision 0267)
- `gnome-clocks:src/alarm-face.vala` -> `src/alarm_face/mod.rs` -- the list of alarms, sorted by time, its dialogs and the "Alarm set" toast; the alarms the service's, toasted only for a person's change: decision 0138, F37
- `gnome-clocks:data/ui/alarm-face.ui` -> `src/alarm_face/mod.rs` -- the face's pages the code switches between, in the one shape of the four lists: decision 0267
- `gnome-clocks:src/alarm-item.vala` -> `src/alarm_item/imp.rs` -- `Alarm.Item`'s properties as the item's subclass: gtk-rs splits a GObject type into its type and its subclass
- `gnome-clocks:src/alarm-item.vala` -> `src/alarm_item/mod.rs` -- the alarm as the window shows it; its state machine the model's, every change asked of the alarm service: decision 0138
- `gnome-clocks:src/alarm-row.vala` -> `src/alarm_row/imp.rs` -- `Alarm.Row`'s template children as the row's subclass: gtk-rs splits a GObject type into its type and its subclass
- `gnome-clocks:data/ui/alarm-row.ui` -> `src/alarm_row/imp.rs` -- the template the subclass binds, in the one row shape: decision 0267
- `gnome-clocks:src/alarm-row.vala` -> `src/alarm_row/mod.rs` -- the row's title, time, days, switch and delete; accessible names, a missed alarm said in words: F28, F29
- `gnome-clocks:data/ui/alarm-row.ui` -> `src/alarm_row/mod.rs` -- the row's widgets the code fills, with a swatch and a check: decision 0267
- own -> `src/alarm_service.rs` -- Clocks' client of the alarm service (decision 0138)
- `gnome-clocks:src/alarm-setup-dialog.vala` -> `src/alarm_setup/imp.rs` -- `Alarm.SetupDialog`'s template children and actions as the dialog's subclass: gtk-rs splits a GObject type into its type and its subclass
- `gnome-clocks:data/ui/alarm-setup-dialog.ui` -> `src/alarm_setup/imp.rs` -- the template the subclass binds, with a colour row: decision 0267
- `gnome-clocks:src/widgets.vala` -> `src/alarm_setup/imp.rs` -- `AmPmToggleButton` as the template's button and the action `setup.toggle-period`: one user, so no widget of its own
- `gnome-clocks:src/alarm-setup-dialog.vala` -> `src/alarm_setup/mod.rs` -- the new and edit dialog, its time in the desktop's clock format; a conflict only for the same minute on a shared day: F17
- `gnome-clocks:data/ui/alarm-setup-dialog.ui` -> `src/alarm_setup/mod.rs` -- the fields the dialog reads and fills: the colour row new (decision 0267)
- `gnome-clocks:src/widgets.vala` -> `src/alarm_setup/mod.rs` -- the half of the day the AM/PM toggle switches: the toggle is the template's button, not a widget
- `gnome-clocks:src/application.vala` -> `src/application.rs` -- the unique application, its command line, its stop, snooze and add-location actions; no Shell world clocks service, the kit's settings, about and help: decisions 0262, R23.11, R23.12
- `gnome-clocks:src/window.vala` -> `src/application.rs` -- the about dialog's developers and copyright (`on_about_activate`): the kit's about dialog names upstream as the origin
- `gnome-clocks:src/utils.vala` -> `src/bell.rs` -- `Utils.Bell` through GTK's media stream; made when something rings, its state read off the stream: F19, F23, R31-10
- own -> `src/binding.rs`
- `gnome-clocks:src/utils.vala` -> `src/clock/imp.rs` -- `Utils.WallClock`'s properties and signals as the clock's subclass: gtk-rs splits a GObject type into its type and its subclass
- `gnome-clocks:src/utils.vala` -> `src/clock/mod.rs` -- `Utils.WallClock`'s time, format and tick; no singleton, no `GnomeWallClock`, a fixed clock for the tests: decision 0331, R21.1
- own -> `src/colour.rs` -- the label colours (decision 0267)
- `gnome-clocks:src/alarm-day-picker-row.vala` -> `src/day_picker_row/imp.rs` -- `Alarm.DayPickerRow`'s template children as the row's subclass: gtk-rs splits a GObject type into its type and its subclass
- `gnome-clocks:data/ui/alarm-day-picker-row.ui` -> `src/day_picker_row/imp.rs` -- the template the subclass binds: as upstream's, its toggles named by the day's name
- `gnome-clocks:src/alarm-day-picker-row.vala` -> `src/day_picker_row/mod.rs` -- the seven day toggles from the locale's first weekday; a set of days in place of a property per weekday: one value to hand the model
- `gnome-clocks:data/ui/alarm-day-picker-row.ui` -> `src/day_picker_row/mod.rs` -- the toggles the code fills and reads: as upstream's
- own -> `src/journal.rs`
- `gnome-clocks:src/application.vala` -> `src/keys.rs` -- the application's accelerators, in one table with their titles: R7.3
- `gnome-clocks:src/window.vala` -> `src/keys.rs` -- the window's own keys, Escape, F10 and Alt+1 to Alt+4, written out: R23.9
- `gnome-clocks:data/ui/shortcuts-dialog.ui` -> `src/keys.rs` -- the shortcuts dialog's sections and titles; Escape put under the face that does it, the dialog the kit's: F27, R7.4
- `gnome-clocks:src/stopwatch-lap.vala` -> `src/lap_item/imp.rs` -- `Stopwatch.Lap`'s properties as the item's subclass: gtk-rs splits a GObject type into its type and its subclass
- `gnome-clocks:src/stopwatch-laps-row.vala` -> `src/lap_item/imp.rs` -- the properties the lap row's texts bind to: computed once on the item, not by the row
- `gnome-clocks:src/stopwatch-lap.vala` -> `src/lap_item/mod.rs` -- a lap's number and duration, its difference kept by the model: F20
- `gnome-clocks:src/stopwatch-laps-row.vala` -> `src/lap_item/mod.rs` -- the texts the lap row computed; the fastest and the slowest marked: decision 0267
- `gnome-clocks:src/stopwatch-laps-row.vala` -> `src/lap_row/imp.rs` -- `Stopwatch.LapsRow`'s template children as the row's subclass: gtk-rs splits a GObject type into its type and its subclass
- `gnome-clocks:data/ui/stopwatch-laps-row.ui` -> `src/lap_row/imp.rs` -- the template the subclass binds: as upstream's
- `gnome-clocks:src/stopwatch-laps-row.vala` -> `src/lap_row/mod.rs` -- the row's duration, difference and number; the texts the item's: F20, F21
- `gnome-clocks:data/ui/stopwatch-laps-row.ui` -> `src/lap_row/mod.rs` -- the labels the row styles, red when slower, the accent when faster: as upstream styles them
- own -> `src/lib.rs` -- the crate's root
- `gnome-clocks:src/utils.vala` -> `src/locale.rs` -- the periods' names and the weekdays' names read through GLib's `%p`, `%a` and `%A`: the model knows no locale and is handed them
- `gnome-clocks:src/cutils.c` -> `src/locale.rs` -- `clocks_cutils_get_week_start` and the radix, read by the kit with `nl_langinfo`: decision 0331
- `gnome-clocks:src/world-location-dialog.vala` -> `src/location_dialog/imp.rs` -- `World.LocationDialog`'s template children as the dialog's subclass: gtk-rs splits a GObject type into its type and its subclass
- `gnome-clocks:data/ui/world-location-dialog.ui` -> `src/location_dialog/imp.rs` -- the template the subclass binds, laid out anew: a full-width search entry, no Cancel and no Add (decision 0267)
- `gnome-clocks:src/world-location-dialog.vala` -> `src/location_dialog/mod.rs` -- the search over the table of places, twelve results at most, ranked and folded; a result chosen adds and closes: F9, F10, F11, decision 0267
- `gnome-clocks:data/ui/world-location-dialog.ui` -> `src/location_dialog/mod.rs` -- the entry, the status pages and the results the code switches: the layout of decision 0267
- `gnome-clocks:src/world-location-dialog.vala` -> `src/location_item/imp.rs` -- `World.ClockLocation`'s properties as the item's subclass: gtk-rs splits a GObject type into its type and its subclass
- `gnome-clocks:src/world-location-dialog-row.vala` -> `src/location_item/imp.rs` -- the properties the result row's texts bind to: computed once on the item
- `gnome-clocks:src/world-location-dialog.vala` -> `src/location_item/mod.rs` -- `World.ClockLocation`: a place found, chosen or with a clock already, by its identifier: F11
- `gnome-clocks:src/world-location-dialog-row.vala` -> `src/location_item/mod.rs` -- the texts the row computed, the place's name, country, zone and difference: names through libgweather's catalogue (decision 0108)
- `gnome-clocks:src/world-location-dialog-row.vala` -> `src/location_row/imp.rs` -- `World.LocationDialogRow`'s template children as the row's subclass: gtk-rs splits a GObject type into its type and its subclass
- `gnome-clocks:data/ui/world-location-dialog-row.ui` -> `src/location_row/imp.rs` -- the template the subclass binds: as upstream's
- `gnome-clocks:src/world-location-dialog-row.vala` -> `src/location_row/mod.rs` -- the result's row and its check mark: as upstream's, a place with a clock marked and not chosen again (F11)
- `gnome-clocks:data/ui/world-location-dialog-row.ui` -> `src/location_row/mod.rs` -- the labels the row binds: as upstream's
- `gnome-clocks:src/main.vala` -> `src/main.rs` -- the program's start; no `setlocale`, no `textdomain`, the libraries' messages in the journal: R9.1, decision 0256
- `gnome-clocks:src/alarm-face.vala` -> `src/messages.rs` -- the "Alarm set for %s from now" toast's message: kept byte for byte so that upstream's translations apply
- `gnome-clocks:src/alarm-setup-dialog.vala` -> `src/messages.rs` -- the alarm dialog's titles and its Done: kept byte for byte so that upstream's translations apply
- `gnome-clocks:src/stopwatch-face.vala` -> `src/messages.rs` -- the stopwatch's buttons, Start, Pause, Lap, Resume and Clear: kept byte for byte so that upstream's translations apply
- `gnome-clocks:data/ui/shortcuts-dialog.ui` -> `src/messages.rs` -- the shortcuts dialog's titles in its context; Escape's titles under the face that does it: F27
- own -> `src/overview.rs` -- the one shape of the four lists (decision 0267)
- `gnome-clocks:src/clock.vala` -> `src/panel.rs` -- `PanelId` and the `Clock` interface as one enum over the four faces: no GObject interface of the program's own (R6.3)
- own -> `src/places.rs` -- `atomos-places`' table, read once
- own -> `src/provider.rs` -- the desktop shell's live items and date-menu entries (decision 0262), in place of `src/world-shell-world-clocks.vala`
- own -> `src/resources.rs` -- the compiled resource of upstream's icons and sounds (decision 0109)
- `gnome-clocks:src/alarm-ringing-panel.vala` -> `src/ringing_panel/imp.rs` -- `Alarm.RingingPanel`'s template children as the page's subclass: gtk-rs splits a GObject type into its type and its subclass
- `gnome-clocks:data/ui/alarm-ringing-panel.ui` -> `src/ringing_panel/imp.rs` -- the template the subclass binds: as upstream's
- `gnome-clocks:src/alarm-ringing-panel.vala` -> `src/ringing_panel/mod.rs` -- the ringing page, its Stop and Snooze the application's actions; dismissed however the alarm stops ringing: F15
- `gnome-clocks:data/ui/alarm-ringing-panel.ui` -> `src/ringing_panel/mod.rs` -- the time, name and buttons the page fills: as upstream's
- `gnome-clocks:src/search-provider.vala` -> `src/search_provider.rs` -- `org.gnome.Shell.SearchProvider2` for the time at a place, its results by identifier, its activation `add-location`; served by the desktop shell's declaration: decision 0262
- `gnome-clocks:src/application.vala` -> `src/search_provider.rs` -- the ten seconds a service instance waits after its last call: upstream's, renewed by each search
- own -> `src/selection/imp.rs` -- a face's selection (decision 0267)
- own -> `src/selection/mod.rs` -- a face's selection (decision 0267)
- `gnome-clocks:data/org.gnome.clocks.gschema.xml.in` -> `src/settings.rs` -- the schema's keys the program reads and writes; one schema without the window's state, each key written as it changes: R8.3, F12, decision 0361
- `gnome-clocks:src/sound-chooser.vala` -> `src/sound_chooser/imp.rs` -- `SoundChooser`'s template children as the page's subclass: gtk-rs splits a GObject type into its type and its subclass
- `gnome-clocks:data/ui/sound-chooser.ui` -> `src/sound_chooser/imp.rs` -- the template the subclass binds, with a toast overlay: a failed preview is said (R31-10)
- `gnome-clocks:src/alarm-sound-model.vala` -> `src/sound_chooser/imp.rs` -- the list of sounds the page holds: the sounds by name (F16)
- `gnome-clocks:src/sound-chooser.vala` -> `src/sound_chooser/mod.rs` -- choosing a sound and its preview; collated in the user's language, a failed preview no longer marked as playing: R31-10
- `gnome-clocks:data/ui/sound-chooser.ui` -> `src/sound_chooser/mod.rs` -- the silent choice and the list the code fills: as upstream's
- `gnome-clocks:src/alarm-sound-model.vala` -> `src/sound_chooser/mod.rs` -- `Alarm.SoundModel`'s list of sounds, the sounds the model's by name: F16
- `gnome-clocks:src/sound.vala` -> `src/sound_item/imp.rs` -- `Sound`'s properties as the item's subclass: gtk-rs splits a GObject type into its type and its subclass
- `gnome-clocks:src/sound.vala` -> `src/sound_item/mod.rs` -- a sound's name, whether it is chosen and plays: the sound named by its word, not a file's URI (F16)
- `gnome-clocks:src/sound-chooser-row.vala` -> `src/sound_row/imp.rs` -- `SoundChooserRow`'s template children as the row's subclass: gtk-rs splits a GObject type into its type and its subclass
- `gnome-clocks:data/ui/sound-chooser-row.ui` -> `src/sound_row/imp.rs` -- the template the subclass binds: as upstream's
- `gnome-clocks:src/sound-chooser-row.vala` -> `src/sound_row/mod.rs` -- the row's marks and its accessible states, `selected` and `checked`: as upstream sets them
- `gnome-clocks:data/ui/sound-chooser-row.ui` -> `src/sound_row/mod.rs` -- the marks the row shows: as upstream's
- `gnome-clocks:src/stopwatch-face.vala` -> `src/stopwatch_face/imp.rs` -- the face's template children and state as its subclass: gtk-rs splits a GObject type into its type and its subclass
- `gnome-clocks:src/stopwatch-face.vala` -> `src/stopwatch_face/mod.rs` -- the stopwatch's face and its Escape; a list of several stopwatches, kept across a restart: the owner's request, decision 0138
- `gnome-clocks:src/stopwatch-face.vala` -> `src/stopwatch_item/imp.rs` -- the face's stopwatch state as the item's subclass: one item for each of several stopwatches
- `gnome-clocks:src/stopwatch-face.vala` -> `src/stopwatch_item/mod.rs` -- a stopwatch's time, state and laps; its state machine the model's on the time since boot: F7, decision 0138
- `gnome-clocks:src/stopwatch-face.vala` -> `src/stopwatch_page/imp.rs` -- the face's template children and actions as the page's subclass: gtk-rs splits a GObject type into its type and its subclass
- `gnome-clocks:data/ui/stopwatch-face.ui` -> `src/stopwatch_page/imp.rs` -- the template the subclass binds: the time and the laps, the controls under the time and a menu
- `gnome-clocks:src/stopwatch-face.vala` -> `src/stopwatch_page/mod.rs` -- one stopwatch's page, its Lap, Reset, Start and Pause and its Escape; copy, export, a compact time: the owner's request, decision 0267, F40
- `gnome-clocks:data/ui/stopwatch-face.ui` -> `src/stopwatch_page/mod.rs` -- the labels and buttons the page drives: laid out as the timers' round buttons
- own -> `src/stopwatch_row/imp.rs` -- a row of the list of stopwatches, new in the port
- own -> `src/stopwatch_row/mod.rs` -- a row of the list of stopwatches, new in the port
- own -> `src/stopwatch_setup_dialog/imp.rs` -- the stopwatch's dialog (decision 0267)
- own -> `src/stopwatch_setup_dialog/mod.rs` -- the stopwatch's dialog (decision 0267)
- own -> `src/stopwatches.rs` -- the stopwatches' file (decision 0138)
- `gnome-clocks:src/timer-face.vala` -> `src/timer_face/imp.rs` -- `Timer.Face`'s template children as the face's subclass: gtk-rs splits a GObject type into its type and its subclass
- `gnome-clocks:data/ui/timer-face.ui` -> `src/timer_face/imp.rs` -- the template the subclass binds: the kit's empty state in place of the setup (decision 0267)
- `gnome-clocks:src/timer-face.vala` -> `src/timer_face/mod.rs` -- the list of timers and its Escape; the timers the service's, added by a dialog: decision 0138, decision 0267
- `gnome-clocks:data/ui/timer-face.ui` -> `src/timer_face/mod.rs` -- the face's pages the code switches between: the quick starts moved into the dialog (decision 0267)
- `gnome-clocks:src/timer-item.vala` -> `src/timer_item/imp.rs` -- `Timer.Item`'s properties as the item's subclass: gtk-rs splits a GObject type into its type and its subclass
- `gnome-clocks:src/timer-item.vala` -> `src/timer_item/mod.rs` -- a timer's title, countdown and state; counted on the boot clock, woken only at its end and its next change: F7, F8, F23, decision 0138
- `gnome-clocks:src/timer-row.vala` -> `src/timer_row/imp.rs` -- `Timer.Row`'s template children as the row's subclass: gtk-rs splits a GObject type into its type and its subclass
- `gnome-clocks:data/ui/timer-row.ui` -> `src/timer_row/imp.rs` -- the template the subclass binds, in the one row shape: decision 0267
- `gnome-clocks:src/timer-row.vala` -> `src/timer_row/mod.rs` -- the row's countdown, Start, Pause and Reset; the title the dialog's, the pulse following the timer's state: F24, F28, decision 0267
- `gnome-clocks:data/ui/timer-row.ui` -> `src/timer_row/mod.rs` -- the widgets the row fills, its controls beside it: decision 0267
- `gnome-clocks:src/timer-setup.vala` -> `src/timer_setup/imp.rs` -- `Timer.Setup`'s template children as the setup's subclass: gtk-rs splits a GObject type into its type and its subclass
- `gnome-clocks:data/ui/timer-setup.ui` -> `src/timer_setup/imp.rs` -- the template the subclass binds: as upstream's
- `gnome-clocks:src/timer-setup.vala` -> `src/timer_setup/mod.rs` -- the quick starts and the fields; the carry bounded at 99:59:59: F25
- `gnome-clocks:data/ui/timer-setup.ui` -> `src/timer_setup/mod.rs` -- the spin buttons and quick starts the code reads: as upstream's
- `gnome-clocks:src/timer-setup-dialog.vala` -> `src/timer_setup_dialog/imp.rs` -- `Timer.SetupDialog`'s template children as the dialog's subclass: gtk-rs splits a GObject type into its type and its subclass
- `gnome-clocks:data/ui/timer-setup-dialog.ui` -> `src/timer_setup_dialog/imp.rs` -- the template the subclass binds, with a name and a colour: decision 0267
- `gnome-clocks:src/timer-setup-dialog.vala` -> `src/timer_setup_dialog/mod.rs` -- the dialog that adds a timer; it also names, colours and edits one: decision 0267
- `gnome-clocks:data/ui/timer-setup-dialog.ui` -> `src/timer_setup_dialog/mod.rs` -- the rows the dialog fills and reads: in the shape of the alarm's dialog (decision 0267)
- `gnome-clocks:src/window.vala` -> `src/window/imp.rs` -- `Window`'s template children and key bindings as the window's subclass: gtk-rs splits a GObject type into its type and its subclass
- `gnome-clocks:data/ui/window.ui` -> `src/window/imp.rs` -- the template the subclass binds, with a selection's header and action bar: decision 0267
- `gnome-clocks:src/header-bar.vala` -> `src/window/imp.rs` -- the header bar's two properties, the window's own: the bar folded into the window's template
- `gnome-clocks:data/ui/header-bar.ui` -> `src/window/imp.rs` -- the header bar's children in the window's template: the bar folded into it
- `gnome-clocks:src/window.vala` -> `src/window/mod.rs` -- the faces, the navigation, the standalone and ringing pages; the face written as it changes, the size the compositor's: F12, R23.13
- `gnome-clocks:data/ui/window.ui` -> `src/window/mod.rs` -- the stack, the switchers and the pages the window drives: as upstream's, with the selection mode (decision 0267)
- `gnome-clocks:src/header-bar.vala` -> `src/window/mod.rs` -- the "+" button and the view switcher, set by the window: the bar folded into the window
- `gnome-clocks:data/ui/header-bar.ui` -> `src/window/mod.rs` -- the header's widgets the window sets: the bar folded into the window's template
- `gnome-clocks:src/world-face.vala` -> `src/world_face/imp.rs` -- `World.Face`'s template children as the face's subclass: gtk-rs splits a GObject type into its type and its subclass
- `gnome-clocks:data/ui/world-face.ui` -> `src/world_face/imp.rs` -- the template the subclass binds: its empty page the kit's empty state (decision 0267)
- `gnome-clocks:src/world-face.vala` -> `src/world_face/mod.rs` -- the world clocks sorted by the offset in force, kept by identifier; no automatic clock: F11, F38, R1.4
- `gnome-clocks:data/ui/world-face.ui` -> `src/world_face/mod.rs` -- the face's pages the code switches between: the one shape of the four lists (decision 0267)
- `gnome-clocks:src/world-item.vala` -> `src/world_item/imp.rs` -- `World.Item`'s properties as the clock's subclass: gtk-rs splits a GObject type into its type and its subclass
- `gnome-clocks:src/world-item.vala` -> `src/world_item/mod.rs` -- a world clock's time, day, difference, sunrise and sunset; read by the model, only what changed told, the sun once a day: F4
- `gnome-clocks:src/world-row.vala` -> `src/world_row/imp.rs` -- `World.Row`'s template children as the row's subclass: gtk-rs splits a GObject type into its type and its subclass
- `gnome-clocks:data/ui/world-row.ui` -> `src/world_row/imp.rs` -- the template the subclass binds, in the one row shape: decision 0267
- `gnome-clocks:src/world-row.vala` -> `src/world_row/mod.rs` -- the row's place, time, day and difference; a list row in place of an `AdwActionRow`, its delete named: F28, decision 0267
- `gnome-clocks:data/ui/world-row.ui` -> `src/world_row/mod.rs` -- the labels the row fills: the time in a pill coloured by the sun (decision 0267)
- `gnome-clocks:src/world-standalone.vala` -> `src/world_standalone/imp.rs` -- `World.Standalone`'s template children as the page's subclass: gtk-rs splits a GObject type into its type and its subclass
- `gnome-clocks:data/ui/world-standalone.ui` -> `src/world_standalone/imp.rs` -- the template the subclass binds: as upstream's, smaller below 400 sp
- `gnome-clocks:src/world-standalone.vala` -> `src/world_standalone/mod.rs` -- one clock on its own page, its texts bound to the item: the page holds only the item
- `gnome-clocks:data/ui/world-standalone.ui` -> `src/world_standalone/mod.rs` -- the labels bound in the template: as upstream's
- own -> `src/zones.rs` -- the zones read off the main thread (R12.4)
