# Attribution

| Upstream | Source | Version | Follows | Licence |
| --- | --- | --- | --- | --- |
| gnome-weather | git+https://gitlab.gnome.org/GNOME/gnome-weather | 3562504700f35a5b6ca69c66061736c47eebe885 | 3562504700f35a5b6ca69c66061736c47eebe885 | GPL-2.0-or-later |
| libgweather | git+https://gitlab.gnome.org/GNOME/libgweather | 4.4.4 | 4.4.4 | GPL-2.0-or-later |

This crate, the engine of the Weather of the atomos Desktop, is a port of
the engine of **GNOME Weather 50.0** (`src/`; repository
<https://gitlab.gnome.org/GNOME/gnome-weather>, `main` at
`3562504700f35a5b6ca69c66061736c47eebe885`, 2026-12-03) to Rust, with
messages of **libgweather 4.4** (repository
<https://gitlab.gnome.org/GNOME/libgweather>). GNOME is named here as the
origin only.

GNOME Weather's about dialog (`src/app/window.ts`) names its developer
Giovanni Campagna, its designers Jakub Steiner, Pink Sherbet Photography
(D. Sharon Pruitt), Elliott Brown, Analogick, DBduo Photography (Daniel R.
Blume), davharuk, Tech Haven Ministries and Jim Pennucci, and its copyright
"Copyright 2013-2015 The Weather Developers".

## Licence

GNOME Weather is licensed GPL-2.0-or-later (`COPYING.md` and the header of
its source files); `src/misc/util.ts` carries a BSD-3-Clause header of its
own (Copyright (c) 2013 Giovanni Campagna), which GPL-2.0-or-later code may
take. libgweather is GPL-2.0-or-later. This crate is GPL-3.0-or-later, as
every crate of the atomos Desktop that ports GNOME is (decision 0103); the
text is in `LICENSES/GPL-3.0-or-later.txt`.

## What was ported, file by file

One line per upstream file: the file, the copyright lines of its header as
upstream writes them, and the modules it became.

- `src/misc/util.ts` (Copyright (c) 2013 Giovanni Campagna) -> `units`
  (`formatTemperature`'s whole degrees, `getTemperature`'s "%s / %s"),
  `days` (`getNight`, `getMorning`, `getAfternoon`, `getEvening`),
  `search` (`normalizeCasefoldAndUnaccent`, replaced by the places'
  table's folding), `text`.
- `src/app/city.ts` (Copyright (c) 2012 Giovanni Campagna) -> `current`
  (the temperature, "Feels like" and when it shows), `updated`
  (`formatUpdatedTime`), `text`.
- `src/app/dailyForecast.ts` (Copyright (c) 2014 Saurabh Patel) and
  `data/day-entry.ui` -> `days` (the days, the week's range, the four parts
  of a day and their labels, the date's format), `text`.
- `src/app/hourlyForecast.ts` (Copyright (c) 2012 Giovanni Campagna) ->
  `hours` (the hours from now, "Now", the 12-hour time's format), `text`.
- `src/shared/world.ts` (Copyright (c) 2012 Giovanni Campagna) -> `kept`
  (the places kept, most recent first, and the list a popover shows).
- `src/service/searchProvider.ts` (Copyright (c) 2013 Giovanni Campagna) ->
  `search` (the matching by name, city and country, its ranking, the
  result's description "%s, %s"), `text`.
- libgweather's `libgweather/gweather-info.c` -> `text`: the messages of
  conditions whose text says exactly what MET Norway's symbol means ("Clear
  sky", "Light rain", "Rain", "Heavy rain", "Rain showers", "Light snow",
  "Snow", "Heavy snow", "Snow showers", "Fog"), of a sky it cannot name
  ("Unknown", context "sky conditions": a symbol MET adds), of a
  temperature in whole degrees ("%d °C", "%d °F"), of the wind ("%.1f km/h", "%.1f mph", "Calm",
  the sixteen compass points, standing alone and inside a sentence), of a
  percentage ("%.f%%") and of the pressure ("%.2f hPa", "%.2f inHg"), each
  looked up in libgweather's own catalogue, `libgweather-4.0`, with its
  comment for translators.
- libgweather's `libgweather/weather-metno.c` -> replaced by `condition`:
  MET's 41 symbols read one to one rather than into METAR's terms; nothing
  of its code is taken.

Upstream has no tests of its engine; every test of this crate is the
port's own, its rows naming the upstream line they derive from.

## Data

- `tests/fixtures/forecast/met-oslo-complete.json`: MET Norway's
  `locationforecast/2.0/complete` for 59.91 N, 10.75 E, fetched on
  2026-12-21 -- data of the Norwegian Meteorological Institute (MET
  Norway), licensed under CC BY 4.0. `oslo.json` beside it is the same data
  as the forecast service serves it, made by `make-fixtures.py`.
- The conditions' English texts new in the port are MET Norway's legend of
  its weather symbols (`metno/weathericons`, `weather/legend.csv`, MIT).

## What was left out

- `src/app/currentLocationController.ts` and libgweather's nearest city:
  the program's and `atomos-places`'.
- libgweather's fetch, its METAR observations and its own apparent
  temperature: the forecast service fetches MET's forecast, whose apparent
  temperature this crate shows (decision 0206).
- The temperature-unit menu: the locale's measurement system decides
  (rules R23.10).
- Everything that draws or speaks D-Bus: it is the program's
  (`atomos-weather`).
