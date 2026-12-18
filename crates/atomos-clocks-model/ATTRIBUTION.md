# Attribution

This crate, the engine of the Clocks of the atomos Desktop, is a port of the
engine of **GNOME Clocks 51.0** (`src/`; repository
<https://gitlab.gnome.org/GNOME/gnome-clocks>, tag `51.0`) to Rust, with the
table of places of **libgweather 4.4.4** (repository
<https://gitlab.gnome.org/GNOME/libgweather>). GNOME is named here as the
origin only.

## Licence

GNOME Clocks is licensed GPL-2.0-or-later (`LICENSE.md` and the header of
every source file), and so is libgweather's database (`data/Locations.xml`,
Debian's `copyright` for `libgweather-4-common`). This crate is
GPL-3.0-or-later, as every crate of the atomos Desktop that ports GNOME is
(decision 0103); the text is in `LICENSES/GPL-3.0-or-later.txt`.

## What was ported, file by file

One line per upstream file: the file, the copyright lines of its header as
upstream writes them, and the modules it became.

- `src/utils.vala` (Copyright (C) 2013 Paolo Borelli) -> `clock_face`
  (`WallClock.format_time`), `difference` (`get_time_difference_message`),
  `span` (`ceil_time_span`), `weekdays` (`Weekdays`), `locale` (the
  locale's words it read), `text`.
- `src/cutils.c` (Copyright (C) 2013 Paolo Borelli) -> `span` (the
  duration ICU wrote, without ICU), `locale` (the first weekday).
- `src/world-item.vala` (Copyright (C) 2013 Paolo Borelli) -> `world`,
  `sun` (`SunState` and its style classes).
- `src/twilight.c` (Manuel Genoves, 2020, ported to C by Zander Brown) and
  libgweather's `libgweather/gweather-sun.c` -> replaced by `sun`, one
  computation of the sun's position for both (the porting specification,
  section 9, F1 to F3); nothing of their code is taken.
- `src/world-location-dialog.vala` (Copyright (C) 2013 Paolo Borelli) ->
  `locations` (the search).
- `src/alarm-item.vala` (Copyright (C) 2013 Paolo Borelli; Copyright (C)
  2020 Zander Brown) -> `alarm`, `record` (an alarm's record).
- `src/alarm-row.vala` (Copyright (C) 2013 Paolo Borelli; Copyright (C)
  2020 Zander Brown) -> `alarm::row_title`.
- `src/alarm-setup-dialog.vala` (Copyright (C) 2013 Paolo Borelli;
  Copyright (C) 2020 Zander Brown) -> `alarm::DURATIONS` and their labels,
  `clock_face::twelve_hour` and `twenty_four_hour`.
- `src/alarm-sound-model.vala` (Copyright (C) 2025 Adrien Plazas) and
  `data/ui/sound-chooser.ui` -> `sound`.
- `src/timer-item.vala`, `src/timer-row.vala`, `src/timer-setup.vala`
  (Copyright (C) 2013 Paolo Borelli; Copyright (C) 2020 Bilal Elmoussaoui)
  and `data/ui/timer-setup.ui` -> `timer`, `record` (a timer's record).
- `src/stopwatch-face.vala`, `src/stopwatch-laps-row.vala`,
  `src/stopwatch-lap.vala` (Copyright (C) 2013 Paolo Borelli; Copyright
  (C) 2020 Bilal Elmoussaoui) -> `stopwatch`.
- The translatable messages of these files, by (context, msgid), with their
  comments for translators -> `text`; the duration's unit phrases ("%s day",
  "%s hour", "%s minute") from `src/utils.vala` of GNOME Clocks 49.0.

Upstream has no tests; every test of this crate is the port's own.

## Data

- `data/locations.tsv`: the cities and named time zones of libgweather
  4.4.4's `data/Locations.xml`, as Debian 13's `libgweather-4-common`
  installs it -- their names and message contexts, states, countries, ISO
  codes, zones and coordinates -- made by the test
  `the_table_is_libgweather_s` of `tests/oracle.rs`, two cities libgweather
  gives twice taken once and one longitude corrected (decision 0121).
  libgweather's authors: those its `AUTHORS` and its source headers name;
  the database's names and coordinates are its contributors'.
- `tests/fixtures/sun/usno.tsv`: sunrise and sunset times read from the U.S.
  Naval Observatory's Astronomical Applications API, each row with its
  address: works of the United States government, in the public domain.

## What was left out

- `src/geocoding.vala`, the automatic "current location": no location
  service (the porting specification, section 8).
- Everything that draws, rings or speaks D-Bus: it is the program's
  (`atomos-clocks`) or dropped there.
