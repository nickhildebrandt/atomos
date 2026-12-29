# Attribution

| Upstream | Source | Version | Follows | Licence |
| --- | --- | --- | --- | --- |
| libgweather | git+https://gitlab.gnome.org/GNOME/libgweather | 4.4.4 | 4.4.4 | GPL-2.0-or-later |
| gnome-clocks | git+https://gitlab.gnome.org/GNOME/gnome-clocks | 51.0 | 51.0 | GPL-2.0-or-later |

This crate, the places of the atomos Desktop, holds the table of places of
**libgweather** (repository <https://gitlab.gnome.org/GNOME/libgweather>),
its search and the sun at a place as **GNOME Clocks** (repository
<https://gitlab.gnome.org/GNOME/gnome-clocks>) has them, ported to Rust.
The Clocks and the Weather of the atomos Desktop read it alike (decision
0206). GNOME is named here as the origin only.

libgweather's `data/Locations.xml`, as Debian 13's `libgweather-4-common`
installs it at `/usr/share/libgweather-4/Locations.xml`, becomes
`data/locations.tsv`: its cities and named time zones -- their names and
message contexts, states, countries, ISO codes, zones and coordinates --
made by the test `the_table_is_libgweather_s` of `tests/oracle.rs`, two
cities libgweather gives twice taken once and one longitude corrected
(decision 0108). A place's names are translated by libgweather's own
catalogue, `libgweather-4.0-locations`, which is not copied.

GNOME Clocks has no tests, and libgweather's (`libgweather/tests/`) test
its library, of which nothing is taken: every test of this crate is the
port's own.

## Licence

libgweather's database (`data/Locations.xml`) is licensed GPL-2.0-or-later
(Debian's `copyright` for `libgweather-4-common`, `Files: *`), and so is
GNOME Clocks (`LICENSE.md` and the header of every source file). This crate
is GPL-3.0-or-later, as every crate of the atomos Desktop that ports GNOME
is (decision 0103); the text is in `LICENSES/GPL-3.0-or-later.txt`.

### Authors, as upstream lists them

- libgweather (`libgweather.doap`): maintainers Manuel Quiñones and
  Emmanuele Bassi; authors Javier Jardón, Giovanni Campagna, Bastien Nocera
  and Frank Solensky. Copyright of its files, as Debian's `copyright` for
  `libgweather-4-common` states it: 2004 Gareth Owen; 2005 Papadimitriou
  Spiros; 2014 Javier Jardón; 2011-2015 Giovanni Campagna. The database's
  names and coordinates are its contributors'.
- GNOME Clocks: the copyright lines of each file ported --
  `src/world-location-dialog.vala` (Copyright (C) 2013 Paolo Borelli),
  `src/world-item.vala` (Copyright (C) 2013 Paolo Borelli); and
  `src/twilight.c` (Manuel Genoves, 2020, ported to C by Zander Brown),
  which `sun` replaces.

### Data

- `tests/fixtures/sun/usno.tsv`: sunrise and sunset times read from the U.S.
  Naval Observatory's Astronomical Applications API, each row with its
  address: works of the United States government, in the public domain.

## What atomos changed

- A place is a row of a table compiled in, named by an identifier, never
  matched loosely; the weather stations of `Locations.xml` are left out
  (decision 0108, F11).
- The search is ranked and folded by the desktop's one matching, and reads
  a city's state too (decision 0205, F9, F10).
- GNOME Clocks' `src/twilight.c` and libgweather's
  `libgweather/gweather-sun.c` are replaced by `sun`, one computation of the
  sun's position for both (the Clocks' porting specification, section 9, F1
  to F3); nothing of their code is taken.
- libgweather's `gweather_location_find_nearest_city`
  (`libgweather/gweather-location.c`), which GNOME Weather names the current
  location by, is answered anew by `lookup`'s `Table::nearest`: the same
  question, the nearest city by great-circle distance, over this table;
  nothing of its code is taken.

## Not taken

- `libgweather:libgweather/` -- the library: its `GWeather.Location` tree, its weather stations and its weather client over the network, its sun and its nearest city; the Clocks need none of it, the Weather's forecasts come from `atomos-forecasts` (decision 0206), and the sun and the nearest city are this crate's own computations over its table

## Files

- `libgweather:data/Locations.xml` -> `src/lib.rs` -- the table's places, their names, contexts, zones and coordinates, read from `data/locations.tsv` compiled in: a place named by an identifier, not matched loosely (decision 0108, F11)
- `gnome-clocks:src/world-location-dialog.vala` -> `src/lib.rs` -- the limit of a search's results, `RESULT_COUNT_LIMIT`: as upstream's
- own -> `src/lookup.rs` -- the nearest city and a zone's city, the question of libgweather's `gweather_location_find_nearest_city` answered over this table, nothing of its code taken
- `gnome-clocks:src/world-location-dialog.vala` -> `src/search.rs` -- `World.LocationDialog.query_locations`, ranked and folded by the desktop's one matching and reading a city's state: F9, F10, decision 0205
- `gnome-clocks:src/world-item.vala` -> `src/sun.rs` -- `SunState` and its style classes; the state the sun's elevation now, one computation for the colour and the rise and set: F1 to F3
