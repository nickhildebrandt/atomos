# Attribution

| Upstream | Source | Version | Follows | Licence |
| --- | --- | --- | --- | --- |
| gnome-weather | git+https://gitlab.gnome.org/GNOME/gnome-weather | 3562504700f35a5b6ca69c66061736c47eebe885 | 3562504700f35a5b6ca69c66061736c47eebe885 | GPL-2.0-or-later |
| libgweather | git+https://gitlab.gnome.org/GNOME/libgweather | 4.4.4 | 4.4.4 | GPL-2.0-or-later |

This crate, the engine of the Weather of the atomos Desktop, is a port of
the engine of **GNOME Weather** (`src/`; repository
<https://gitlab.gnome.org/GNOME/gnome-weather>) to Rust, with messages of
**libgweather** (repository <https://gitlab.gnome.org/GNOME/libgweather>).
GNOME is named here as the origin only.

## Licence

GNOME Weather is licensed GPL-2.0-or-later (`COPYING.md` and the header of
its source files); `src/misc/util.ts` carries a BSD-3-Clause header of its
own (Copyright (c) 2013 Giovanni Campagna), which GPL-2.0-or-later code may
take. libgweather is GPL-2.0-or-later. This crate is GPL-3.0-or-later, as
every crate of the atomos Desktop that ports GNOME is (decision 0103); the
text is in `LICENSES/GPL-3.0-or-later.txt`.

### Authors

GNOME Weather's about dialog (`src/app/window.ts`) names its developer
Giovanni Campagna, its designers Jakub Steiner, Pink Sherbet Photography
(D. Sharon Pruitt), Elliott Brown, Analogick, DBduo Photography (Daniel R.
Blume), davharuk, Tech Haven Ministries and Jim Pennucci, and its copyright
"Copyright 2013-2015 The Weather Developers".

The copyright lines of the headers of the files ported, as upstream writes
them: `src/misc/util.ts`: Copyright (c) 2013 Giovanni Campagna;
`src/app/city.ts`: Copyright (c) 2012 Giovanni Campagna;
`src/app/dailyForecast.ts`: Copyright (c) 2014 Saurabh Patel;
`src/app/hourlyForecast.ts`: Copyright (c) 2012 Giovanni Campagna;
`src/shared/world.ts`: Copyright (c) 2012 Giovanni Campagna;
`src/service/searchProvider.ts`: Copyright (c) 2013 Giovanni Campagna.

### Data

- `tests/fixtures/forecast/met-oslo-complete.json`: MET Norway's
  `locationforecast/2.0/complete` for 59.91 N, 10.75 E, fetched on
  2026-12-21 -- data of the Norwegian Meteorological Institute (MET
  Norway), licensed under CC BY 4.0. `oslo.json` beside it is the same data
  as the forecast service serves it, made by `make-fixtures.py`.
- The conditions' English texts new in the port are MET Norway's legend of
  its weather symbols (`metno/weathericons`, `weather/legend.csv`, MIT).

## What atomos changed

- Nothing fetches and nothing draws: the program (`atomos-weather`) asks the
  forecast service over Varlink and hands its answer in, read strictly by
  the interface's own reader and bounded, with the time and the place's
  zone; no clock, no environment, no thread.
- MET Norway's 41 symbols are read one to one, each period with the step
  it starts at, rather than into METAR's terms one period late; a code MET
  adds reads as an unknown sky rather than refusing the forecast.
- Every value is the forecast's step in force, MET's apparent temperature
  among them; a value MET did not give is an em dash, never 0.
- The days begin today and are split in the place's zone; the hours are
  one graph over 48 hours; the trends are new (decision 0206).
- The units are the locale's measurement system (rules R23.10), a negative
  number written with U+2212 MINUS SIGN and no zero negative.
- The places kept are identifiers of `atomos-places`' table, more than the
  limit refused rather than cut; the search's results are named by what
  they are and matched by the desktop's one matching (decision 0205).
- The crate translates nothing: every message is GNOME Weather's or
  libgweather's untranslated `msgid`, or one new in the port, with the
  catalogue it is looked up in.
- Upstream has no tests of its engine; every test of this crate is the
  port's own, its rows naming the upstream line they derive from.

## Not taken

- `libgweather:libgweather/weather-metno.c` -- the fetch of MET Norway's classic XML and its symbols read into METAR's terms: the forecast service fetches MET's forecast and `condition` reads MET's 41 symbols one to one; nothing of its code is taken (decision 0206)

## Files

- own -> `src/command_line.rs`
- `gnome-weather:src/app/city.ts` -> `src/condition.rs` -- the large picture of the current conditions: upstream's own condition pictures, ten for MET's 41 symbols
- `gnome-weather:src/app/dailyForecast.ts` -> `src/condition.rs` -- a day's small picture: upstream's own condition pictures, ten for MET's 41 symbols
- `gnome-weather:src/app/hourlyForecast.ts` -> `src/condition.rs` -- an hour's small picture: upstream's own condition pictures, ten for MET's 41 symbols
- `gnome-weather:src/app/city.ts` -> `src/current.rs` -- `WeatherWidget.update`'s condition, temperature and "Feels like", every value the step in force: gw#252, gw#467, gw#455, gw#20
- `gnome-weather:src/misc/util.ts` -> `src/current.rs` -- today's low and high, "%s / %s": as upstream writes them
- `gnome-weather:src/app/dailyForecast.ts` -> `src/days.rs` -- `DailyForecastBox` and `DayEntry`'s days, from today and split in the place's zone, a day's range from its instants and six-hour extremes: gw#444, gw#313, gw#453, gw#23, gw#388, lg#345
- `gnome-weather:data/day-entry.ui` -> `src/days.rs` -- the four parts of a day's popover and their labels: as upstream
- `gnome-weather:src/misc/util.ts` -> `src/days.rs` -- `getNight`, `getMorning`, `getAfternoon` and `getEvening`, each the step nearest its hour within three hours: every zone finds a step
- own -> `src/forecast.rs` -- the forecast service's answer read, which replaces libgweather's reading of MET's XML (decision 0206)
- `gnome-weather:src/app/hourlyForecast.ts` -> `src/hours.rs` -- `HourlyForecastBox`'s hours over 48 hours from the step in force, with MET's percentile band: gw#252, decision 0206 point 7
- `gnome-weather:src/shared/world.ts` -> `src/kept.rs` -- `WorldModel`'s places as identifiers of the table, more than the limit refused rather than cut, the place shown removable: F9, gw#291
- own -> `src/lib.rs`
- `gnome-weather:src/service/searchProvider.ts` -> `src/search.rs` -- `WeatherSearchProvider`'s matching and ranking, results named by what they are: gw#209, gw#539, gw#110
- `gnome-weather:src/misc/util.ts` -> `src/search.rs` -- `normalizeCasefoldAndUnaccent`, replaced by the desktop's one matching: every accent folded, as every search of the desktop folds (decision 0205)
- `gnome-weather:src/app/city.ts` -> `src/text.rs` -- the page's messages, untranslated: upstream's translations apply unchanged (R9.5)
- `gnome-weather:src/app/dailyForecast.ts` -> `src/text.rs` -- the daily view's messages, untranslated: upstream's translations apply unchanged (R9.5)
- `gnome-weather:data/day-entry.ui` -> `src/text.rs` -- the four parts' labels, untranslated: upstream's translations apply unchanged (R9.5)
- `gnome-weather:src/app/hourlyForecast.ts` -> `src/text.rs` -- "Now" and the 12-hour time's format, untranslated: upstream's translations apply unchanged (R9.5)
- `gnome-weather:src/misc/util.ts` -> `src/text.rs` -- the temperatures' and the update time's messages, untranslated: upstream's translations apply unchanged (R9.5)
- `gnome-weather:src/service/searchProvider.ts` -> `src/text.rs` -- a result's description "%s, %s", untranslated: upstream's translations apply unchanged (R9.5)
- `libgweather:libgweather/gweather-info.c` -> `src/text.rs` -- the conditions' texts that say exactly what MET's symbol means, and the temperature, wind, percentage and pressure texts, looked up in libgweather's own catalogue: its translations apply (R9.5)
- own -> `src/trends.rs` -- the forecast's trends, new in the port (decision 0206)
- `gnome-weather:src/app/city.ts` -> `src/units.rs` -- the big number `%d°` and "Feels like %.0f°": one measurement system for the number and its unit, gw#311
- `gnome-weather:src/misc/util.ts` -> `src/units.rs` -- `formatTemperature`'s whole degrees and `getTemperature`'s "%s / %s", U+2212 for a negative number and no "-0°": lg#145, gw#374
- `libgweather:libgweather/gweather-info.c` -> `src/units.rs` -- the temperature, wind, humidity and pressure written in the locale's measurement system: R23.10, a precision the message carries honoured
- `gnome-weather:src/app/city.ts` -> `src/updated.rs` -- `formatUpdatedTime`, counted from the service's fetch: F8
