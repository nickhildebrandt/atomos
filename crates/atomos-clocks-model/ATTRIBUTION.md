# Attribution

| Upstream | Source | Version | Follows | Licence |
| --- | --- | --- | --- | --- |
| gnome-clocks | git+https://gitlab.gnome.org/GNOME/gnome-clocks | 51.0 | 51.0 | GPL-2.0-or-later |

This crate, the engine of the Clocks of the atomos Desktop, is a port of the
engine of **GNOME Clocks** (`src/`; repository
<https://gitlab.gnome.org/GNOME/gnome-clocks>) to Rust. Its places -- the
table of places of **libgweather** and their search -- and the sun at a
place are in the crate `atomos-places`, which the Weather reads too and
which carries its own `ATTRIBUTION.md` (decision 0206): `src/twilight.c`
and libgweather's `libgweather/gweather-sun.c`, and
`src/world-location-dialog.vala`'s search, are named there. GNOME is named
here as the origin only.

The translatable messages of the files below, by (context, msgid), with
their comments for translators, are in `text`; the duration's unit phrases
("%s day", "%s hour", "%s minute") come from `src/utils.vala` of GNOME
Clocks 49.0. Upstream has no tests; every test of this crate is the port's
own.

## Licence

GNOME Clocks is licensed GPL-2.0-or-later (`LICENSE.md` and the header of
every source file). This crate is GPL-3.0-or-later, as every crate of the
atomos Desktop that ports GNOME is (decision 0103); the text is in
`LICENSES/GPL-3.0-or-later.txt`.

### Copyright of the files ported

The copyright lines of each upstream file's header, as upstream writes
them:

- `src/utils.vala`: Copyright (C) 2013 Paolo Borelli
- `src/cutils.c`: Copyright (C) 2013 Paolo Borelli
- `src/world-item.vala`: Copyright (C) 2013 Paolo Borelli
- `src/alarm-item.vala`: Copyright (C) 2013 Paolo Borelli; Copyright (C)
  2020 Zander Brown
- `src/alarm-row.vala`: Copyright (C) 2013 Paolo Borelli; Copyright (C)
  2020 Zander Brown
- `src/alarm-setup-dialog.vala`: Copyright (C) 2013 Paolo Borelli;
  Copyright (C) 2020 Zander Brown
- `src/alarm-sound-model.vala`: Copyright (C) 2025 Adrien Plazas
- `src/timer-item.vala`, `src/timer-row.vala`, `src/timer-setup.vala`:
  Copyright (C) 2013 Paolo Borelli; Copyright (C) 2020 Bilal Elmoussaoui
- `src/stopwatch-face.vala`, `src/stopwatch-laps-row.vala`,
  `src/stopwatch-lap.vala`: Copyright (C) 2013 Paolo Borelli; Copyright
  (C) 2020 Bilal Elmoussaoui

## What atomos changed

- The engine knows no GLib, draws nothing, rings nothing and speaks no
  D-Bus: the program (`atomos-clocks`) and the alarm service
  (`atomos-clocks-alarms`) hand it the time, the zone and the locale's
  words and show what comes back.
- The timer and the stopwatch count the time since boot, which goes on
  while the machine sleeps; a stopwatch's laps are whole nanoseconds, each
  with its own difference (F7, F20, F21).
- The records are read as untrusted input and refused whole where they do
  not read, with no fallbacks for upstream's older keys (F36).
- The duration of the "Alarm set" toast is written from catalogue phrases
  without ICU (the porting record, section 2.5).
- The alarm service's schedule, the moments kept on both clocks, the
  export of a stopwatch's laps and several stopwatches kept across a
  restart are new (decision 0138).

## Not taken

None.

## Files

- `gnome-clocks:src/alarm-item.vala` -> `src/alarm.rs` -- `Alarm.Item`'s alarm and state machine; due at its ring time, set again when the zone changes, no "Alarm" fallback: F6, F14, no compatibility before 1.0
- `gnome-clocks:src/alarm-row.vala` -> `src/alarm.rs` -- the title its row shows (`Alarm.Row.update`): the row's text decided by the engine
- `gnome-clocks:src/alarm-setup-dialog.vala` -> `src/alarm.rs` -- the durations the dialog offers, and a conflict only for the same minute on some day: F17
- `gnome-clocks:src/utils.vala` -> `src/clock_face.rs` -- `WallClock.format_time`, written from the time's numbers and the locale's periods: the engine knows no `GDateTime`
- `gnome-clocks:src/alarm-setup-dialog.vala` -> `src/clock_face.rs` -- the hour of the alarm's dialog in either format (`set_from_alarm`, `apply_to_alarm`): one place for the conversion
- own -> `src/command_line.rs`
- `gnome-clocks:src/utils.vala` -> `src/difference.rs` -- `get_time_difference_message`, its count the whole hours as upstream's: written in the locale's radix, handed in
- own -> `src/export.rs` -- a stopwatch's laps as a table and a CSV file
- own -> `src/lib.rs` -- the crate's root
- `gnome-clocks:src/utils.vala` -> `src/locale.rs` -- the periods' and weekdays' names upstream read itself: read by the program and handed in, the engine knows no locale
- `gnome-clocks:src/cutils.c` -> `src/locale.rs` -- the first weekday from `nl_langinfo`: read by the program and handed in
- own -> `src/moment.rs` -- a moment on both of the machine's clocks (decision 0138)
- `gnome-clocks:src/alarm-item.vala` -> `src/record.rs` -- an alarm's `serialize` and `deserialize`, with kebab-case keys and its state: refused whole where it does not read (F36)
- `gnome-clocks:src/timer-item.vala` -> `src/record.rs` -- a timer's `serialize` and `deserialize`, with its state kept: a running timer survives a restart (D26)
- own -> `src/schedule.rs` -- the alarm service's schedule (decision 0138)
- `gnome-clocks:src/search-provider.vala` -> `src/search.rs` -- the places a query asks the time of; a query in words or naming a zone, from the one table of places: decision 0262
- `gnome-clocks:src/alarm-sound-model.vala` -> `src/sound.rs` -- `Alarm.SoundModel`'s sounds, named by word rather than a file's URI: F16
- `gnome-clocks:data/ui/sound-chooser.ui` -> `src/sound.rs` -- the silent choice: silence a sound of its own, needing no file
- `gnome-clocks:src/utils.vala` -> `src/span.rs` -- `ceil_time_span`: as upstream's, rounded up to the minute
- `gnome-clocks:src/cutils.c` -> `src/span.rs` -- `clocks_cutils_format_time_span` without ICU, each unit a counted catalogue phrase joined by a list pattern: no sentence of translated pieces (section 2.5)
- `gnome-clocks:src/stopwatch-face.vala` -> `src/stopwatch.rs` -- `Stopwatch.Face`'s state machine over the time since boot, several stopwatches kept: F7, D22, decision 0138
- `gnome-clocks:src/stopwatch-lap.vala` -> `src/stopwatch.rs` -- the lap, in whole nanoseconds with its own difference: F20, F21
- `gnome-clocks:src/stopwatch-laps-row.vala` -> `src/stopwatch.rs` -- the lap row's text, to the tenth by integer division: F21
- `gnome-clocks:src/utils.vala` -> `src/text.rs` -- its messages byte for byte, and the duration's unit phrases of an earlier release: so that upstream's translations apply
- `gnome-clocks:src/world-item.vala` -> `src/text.rs` -- its messages byte for byte: so that upstream's translations apply
- `gnome-clocks:src/alarm-row.vala` -> `src/text.rs` -- its messages byte for byte: so that upstream's translations apply
- `gnome-clocks:src/alarm-setup-dialog.vala` -> `src/text.rs` -- its messages byte for byte: so that upstream's translations apply
- `gnome-clocks:src/alarm-sound-model.vala` -> `src/text.rs` -- the sounds' names byte for byte: so that upstream's translations apply
- `gnome-clocks:data/ui/sound-chooser.ui` -> `src/text.rs` -- the silent choice's name byte for byte: so that upstream's translations apply
- `gnome-clocks:src/stopwatch-laps-row.vala` -> `src/text.rs` -- its messages byte for byte: so that upstream's translations apply
- `gnome-clocks:src/timer-item.vala` -> `src/timer.rs` -- `Timer.Item`'s countdown over the time since boot, saying when it ends and when its text changes: F7, F8
- `gnome-clocks:src/timer-row.vala` -> `src/timer.rs` -- the countdown's text: decided by the engine
- `gnome-clocks:src/timer-setup.vala` -> `src/timer.rs` -- `Timer.Setup`'s duration and carry, bounded at 99:59:59: F25
- `gnome-clocks:data/ui/timer-setup.ui` -> `src/timer.rs` -- the quick starts' durations: as upstream's
- `gnome-clocks:src/utils.vala` -> `src/weekdays.rs` -- `Utils.Weekdays`, its label and its numbers; a number outside 1 to 7 refused: the port writes none (section 2.4)
- `gnome-clocks:src/world-item.vala` -> `src/world.rs` -- `World.Item`'s time, day, offset and sun as one function of the instant and the zones: F4
