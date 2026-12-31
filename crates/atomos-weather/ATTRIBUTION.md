# Attribution

| Upstream | Source | Version | Follows | Licence |
| --- | --- | --- | --- | --- |
| gnome-weather | git+https://gitlab.gnome.org/GNOME/gnome-weather | 3562504700f35a5b6ca69c66061736c47eebe885 | 3562504700f35a5b6ca69c66061736c47eebe885 | GPL-2.0-or-later |

This crate, the Weather of the atomos Desktop, is a port of **GNOME Weather
50.0** (<https://apps.gnome.org/Weather/>, repository
<https://gitlab.gnome.org/GNOME/gnome-weather>, `main` at
`3562504700f35a5b6ca69c66061736c47eebe885`, 2026-12-03) to Rust. GNOME is
named here as the origin only; the product is "Weather" of the atomos
Desktop.

## Authors, as upstream lists them

- The about dialog (`src/app/window.ts`) names the developer Giovanni
  Campagna; the designers Jakub Steiner, Pink Sherbet Photography (D. Sharon
  Pruitt), Elliott Brown, Analogick, DBduo Photography (Daniel R. Blume),
  davharuk, Tech Haven Ministries and Jim Pennucci; and the copyright
  "Copyright 2013-2015 The Weather Developers".
- Copyright holders named in the headers of `src/**/*.ts`: Giovanni
  Campagna (2012, 2013), Saurabh Patel (2014), Vitaly Dyachkov (2021-2022,
  `src/app/thermometer.ts`) and Evan Welsh (2022).
- The app icon, the symbolic app icon and the condition pictures: upstream's,
  without metadata naming an author. `data/CREDITS` names the authors of
  the photographs upstream's backgrounds once were; 50.0 carries none of
  them, and this crate takes nothing of them.
- The translations: the translators named in the header of each upstream
  `po/*.po`.

## Licence

GNOME Weather is licensed GPL-2.0-or-later (`COPYING.md`, `meson.build`'s
`license`, the headers of `src/*`: "either version 2 of the License, or (at
your option) any later version"); its about dialog says GPL 2.0. This crate
takes all of it under **GPL-3.0-or-later**, as the "or later" of upstream's
licence allows, and as decision 0103 requires of every crate that ports
GNOME; the text is in `LICENSES/GPL-3.0-or-later.txt`.

Files under another licence than the crate's:

- `data/de.ts13.atomos.Weather.metainfo.xml.in`: CC0-1.0, as upstream's
  `<metadata_license>` declares (`LICENSES/CC0-1.0.txt`).
- `tests/fixtures/forecasts/oslo.json`: data of the Norwegian
  Meteorological Institute (MET Norway), licensed under CC BY 4.0
  (`LICENSES/CC-BY-4.0.txt`): the engine's fixture, MET Norway's
  `locationforecast/2.0/complete` for Oslo fetched on 2026-12-21 as the
  forecast service serves it (`atomos-weather-model`'s
  `tests/fixtures/forecast/`), copied by `make-fixtures.sh`.

Upstream's tree declares no licence for its icons beyond the project's, and
they are taken under the project's licence.

Every forecast the program shows is MET Norway's, under CC BY 4.0; the
place's page credits it ("Weather data from MET Norway, licensed under CC
BY 4.0") and so does the about dialog's legal section, where upstream
credited its sources.

## What was ported, file by file

One line per upstream file: the file, the copyright line of its header as
upstream writes it, and what it became. The engine -- the conditions, the
hours, the days, the trends, the places kept, the search's matching and
every text -- is ported in the sibling crate `atomos-weather-model`, which
carries its own `ATTRIBUTION.md`; the table of places, its search, the
nearest city and the sun are `atomos-places`', taken from libgweather and
carrying their own.

- `src/app/main.ts` and `src/app/application.ts` (Copyright (c) 2012
  Giovanni Campagna) -> `src/application.rs`: the application, its actions
  (`app.show-place`, `app.show-search`), the command line.
- `src/app/window.ts` (Copyright (c) 2012 Giovanni Campagna) and
  `data/window.ui` -> `src/window/` and `data/ui/window.ui`: the welcome
  page, the place's page, the header bar, the banner, the shortcuts.
- `src/app/city.ts` (Copyright (c) 2012 Giovanni Campagna) and
  `data/city.ui`, `data/weather-widget.ui` -> `src/report/` (the view model
  of the place's page) and the place's page of `data/ui/window.ui`.
- `src/app/hourlyForecast.ts` (Copyright (c) 2012 Giovanni Campagna) and
  `data/hour-entry.ui` -> `src/hourly_graph/`: the hours as one graph.
- `src/app/dailyForecast.ts` (Copyright (c) 2014 Saurabh Patel) and
  `data/day-entry.ui` -> `src/day_item/`, `src/day_row/` and
  `data/ui/day_row.ui`.
- `src/app/thermometer.ts` (Copyright 2021-2022 Vitaly Dyachkov) ->
  `src/range_bar/`: a day's range on the week's scale.
- `src/app/world.ts` (Copyright (c) 2012 Giovanni Campagna),
  `src/app/entry.ts`, `src/app/locationRow.ts`, `src/app/locationRow.ui`
  and `data/places-popover.ui` -> `src/places_popover/`, `src/place_item/`,
  `src/place_row/`, `data/ui/places_popover.ui` and `data/ui/place_row.ui`.
- `src/app/currentLocationController.ts` (Copyright (c) 2014 Saurabh Patel)
  -> `src/portal.rs`: the current location, from the desktop portal
  instead of `GeoClue`.
- `src/service/searchProvider.ts` (Copyright (c) 2013 Giovanni Campagna),
  `src/service/main.ts` (Copyright (c) 2012 Giovanni Campagna) and
  `data/ShellSearchProvider2.xml` -> `src/search_provider.rs`, served by
  the application itself under the desktop shell's own name,
  `de.ts13.atomos.DesktopShell.SearchProvider1`, its time stamp the
  activation token (decision 0262's amendment below point 3, proposed by
  the coordinator on 2026-12-31, awaits the owner, Q-736).
- `data/style.css` and `data/style-dark.css` -> `data/style.css`, the
  dark rules under the window's `dark` class.
- `data/org.gnome.Weather.gschema.xml`, `data/org.gnome.Weather.desktop.in.in`,
  `data/org.gnome.Weather.metainfo.xml.in.in` and
  `data/org.gnome.Weather.service.in` -> the files of `data/` named
  `de.ts13.atomos.Weather.*`; `data/org.gnome.Weather.search-provider.ini.in`
  -> the desktop entry's `Implements=` (decision 0262).
- `data/icons/hicolor/scalable/apps/org.gnome.Weather.svg` and
  `data/icons/hicolor/symbolic/apps/org.gnome.Weather-symbolic.svg` -> the
  app icons under `data/icons/`; the condition pictures and
  `temperature-symbolic.svg`, `weather-hourly-symbolic.svg` of
  `data/icons/hicolor/scalable/status/` -> `data/resources/icons/`,
  compiled into `data/resources/weather.gresource`.
- `po/*.po` -> `po/`, whose messages this crate keeps by (context, msgid).

## What was left out

- libgweather's fetch and its METAR observations: every forecast is the
  forecast service's (`atomos-forecasts`, decision 0206), asked over
  Varlink; the app reaches no network.
- The background service `org.gnome.Weather.BackgroundService`
  (`src/service/main.ts`'s process,
  `data/org.gnome.Weather.BackgroundService.*`): the search provider is
  served by the application.
- The Shell's weather integration (`src/app/shell.ts`,
  `data/ShellWeatherIntegration.xml`).
- `GeoClue` (`src/app/currentLocationController.ts`'s client): the
  desktop portal replaces it.
- The temperature-unit menu and its settings key: the locale's measurement
  system decides (rules R23.10).
- The high-contrast style (`data/style-hc.css`): atomos offers no
  high-contrast style (the owner, 2026-12-26, D-20261226-1638).
- The pictures of conditions MET Norway never forecasts
  (`weather-windy-*`, `weather-tornado-*`, `weather-severe-alert-*`) and
  `checkmark-symbolic.svg`, which nothing shows.
- The Devel profile and its icon (`org.gnome.WeatherDevel.svg`), the
  screenshots, the release history, the Flatpak manifest
  (`org.gnome.Weather.json`), `gnome-weather.doap`, the TypeScript tooling
  and type stubs (`gi-types/`, `types/`, `package.json`) and upstream's
  tests.
