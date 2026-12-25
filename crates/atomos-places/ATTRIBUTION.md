# Attribution

| Upstream | Source | Version | Follows | Licence |
| --- | --- | --- | --- | --- |
| libgweather | git+https://gitlab.gnome.org/GNOME/libgweather | 4.4.4 | 4.4.4 | GPL-2.0-or-later |
| gnome-clocks | git+https://gitlab.gnome.org/GNOME/gnome-clocks | 51.0 | 51.0 | GPL-2.0-or-later |

This crate, the places of the atomos Desktop, holds the table of places of
**libgweather 4.4.4** (repository
<https://gitlab.gnome.org/GNOME/libgweather>, tag `4.4.4`), its search and
the sun at a place as **GNOME Clocks 51.0** (repository
<https://gitlab.gnome.org/GNOME/gnome-clocks>, tag `51.0`) has them, ported
to Rust. The Clocks and the Weather of the atomos Desktop read it alike
(decision 0206). GNOME is named here as the origin only.

## Authors, as upstream lists them

- libgweather (`libgweather.doap`): maintainers Manuel Quiñones and
  Emmanuele Bassi; authors Javier Jardón, Giovanni Campagna, Bastien Nocera
  and Frank Solensky. Copyright of its files, as Debian's `copyright` for
  `libgweather-4-common` states it: 2004 Gareth Owen; 2005 Papadimitriou
  Spiros; 2014 Javier Jardón; 2011-2015 Giovanni Campagna. The database's
  names and coordinates are its contributors'.
- GNOME Clocks: the copyright lines of each file ported, below.

## Licence

libgweather's database (`data/Locations.xml`) is licensed GPL-2.0-or-later
(Debian's `copyright` for `libgweather-4-common`, `Files: *`), and so is
GNOME Clocks (`LICENSE.md` and the header of every source file). This crate
is GPL-3.0-or-later, as every crate of the atomos Desktop that ports GNOME
is (decision 0103); the text is in `LICENSES/GPL-3.0-or-later.txt`.

## What was taken, file by file

- libgweather's `data/Locations.xml`, as Debian 13's `libgweather-4-common`
  installs it at `/usr/share/libgweather-4/Locations.xml` ->
  `data/locations.tsv`: its cities and named time zones -- their names and
  message contexts, states, countries, ISO codes, zones and coordinates --
  made by the test `the_table_is_libgweather_s` of `tests/oracle.rs`, two
  cities libgweather gives twice taken once and one longitude corrected
  (decision 0108). The weather stations are left out. A place's names are translated by
  libgweather's own catalogue, `libgweather-4.0-locations`, which is not
  copied.
- GNOME Clocks' `src/world-location-dialog.vala` (Copyright (C) 2013 Paolo
  Borelli) -> the crate's root and `search` (the search for a place).
- GNOME Clocks' `src/world-item.vala` (Copyright (C) 2013 Paolo Borelli) ->
  `sun` (`SunState` and its style classes).
- GNOME Clocks' `src/twilight.c` (Manuel Genoves, 2020, ported to C by
  Zander Brown) and libgweather's `libgweather/gweather-sun.c` -> replaced
  by `sun`, one computation of the sun's position for both (the Clocks'
  porting specification, section 9, F1 to F3); nothing of their code is
  taken.
- libgweather's `gweather_location_find_nearest_city`
  (`libgweather/gweather-location.c`), which GNOME Weather names the current
  location by -> `lookup`'s `Table::nearest`: the same question, the
  nearest city by great-circle distance, answered over this table; nothing
  of its code is taken.

GNOME Clocks has no tests, and libgweather's (`libgweather/tests/`) test
its library, of which nothing is taken: every test of this crate is the
port's own.

## Data

- `tests/fixtures/sun/usno.tsv`: sunrise and sunset times read from the U.S.
  Naval Observatory's Astronomical Applications API, each row with its
  address: works of the United States government, in the public domain.

## What was left out

- libgweather's library, its `GWeather.Location` tree, its weather stations
  and its weather client over the network: the Clocks need none of them,
  and the Weather's forecasts come from `atomos-forecasts` (decision 0206).
