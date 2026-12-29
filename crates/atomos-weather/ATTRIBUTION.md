# Attribution

| Upstream | Source | Version | Follows | Licence |
| --- | --- | --- | --- | --- |
| gnome-weather | git+https://gitlab.gnome.org/GNOME/gnome-weather | 3562504700f35a5b6ca69c66061736c47eebe885 | 3562504700f35a5b6ca69c66061736c47eebe885 | GPL-2.0-or-later |

This crate, the Weather of the atomos Desktop, is a port of **GNOME
Weather** (<https://apps.gnome.org/Weather/>, repository
<https://gitlab.gnome.org/GNOME/gnome-weather>) to Rust. GNOME is named
here as the origin only; the product is "Weather" of the atomos Desktop.

The engine -- the conditions, the hours, the days, the trends, the places
kept, the search's matching and every text -- is ported in the sibling
crate `atomos-weather-model`, which carries its own `ATTRIBUTION.md`; the
table of places, its search, the nearest city and the sun are
`atomos-places`', taken from libgweather and carrying their own.

## Licence

GNOME Weather is licensed GPL-2.0-or-later (`COPYING.md`, `meson.build`'s
`license`, the headers of `src/*`: "either version 2 of the License, or (at
your option) any later version"); its about dialog says GPL 2.0. This crate
takes all of it under **GPL-3.0-or-later**, as the "or later" of upstream's
licence allows, and as decision 0103 requires of every crate that ports
GNOME; the text is in `LICENSES/GPL-3.0-or-later.txt`.

### Authors, as upstream lists them

- The about dialog (`src/app/window.ts`) names the developer Giovanni
  Campagna; the designers Jakub Steiner, Pink Sherbet Photography (D. Sharon
  Pruitt), Elliott Brown, Analogick, DBduo Photography (Daniel R. Blume),
  davharuk, Tech Haven Ministries and Jim Pennucci; and the copyright
  "Copyright 2013-2015 The Weather Developers".
- Copyright holders named in the headers of `src/**/*.ts`: Giovanni
  Campagna (2012, 2013), Saurabh Patel (2014), Vitaly Dyachkov (2021-2022,
  `src/app/thermometer.ts`) and Evan Welsh (2022).
- The copyright line of each upstream file's header as upstream writes it:
  `src/app/main.ts` and `src/app/application.ts`, `src/app/window.ts`,
  `src/app/city.ts`, `src/app/hourlyForecast.ts`, `src/app/world.ts`:
  Copyright (c) 2012 Giovanni Campagna; `src/app/dailyForecast.ts` and
  `src/app/currentLocationController.ts`: Copyright (c) 2014 Saurabh Patel;
  `src/app/thermometer.ts`: Copyright 2021-2022 Vitaly Dyachkov;
  `src/service/searchProvider.ts`: Copyright (c) 2013 Giovanni Campagna;
  `src/service/main.ts`: Copyright (c) 2012 Giovanni Campagna.
- The app icon, the symbolic app icon and the condition pictures: upstream's,
  without metadata naming an author. `data/CREDITS` names the authors of
  the photographs upstream's backgrounds once were; the tree followed
  carries none of them, and this crate takes nothing of them.
- The translations: the translators named in the header of each upstream
  `po/*.po`.

### Other licences

Files under another licence than the crate's:

- `data/de.ts13.atomos.Weather.metainfo.xml.in`: CC0-1.0, as upstream's
  `<metadata_license>` declares (`LICENSES/CC0-1.0.txt`).
- `tests/fixtures/forecasts/oslo.json`: data of the Norwegian
  Meteorological Institute (MET Norway), licensed under CC BY 4.0
  (`LICENSES/CC-BY-4.0.txt`): the engine's fixture, MET Norway's
  `locationforecast/2.0/complete` for Oslo fetched on 2026-12-21 as the
  forecast service serves it (`atomos-weather-model`'s
  `tests/fixtures/forecast/`), copied by `make-fixtures.sh`.

Every forecast the program shows is MET Norway's, under CC BY 4.0; the
place's page credits it ("Weather data from MET Norway, licensed under CC
BY 4.0") and so does the about dialog's legal section, where upstream
credited its sources.

### Icons, data and translations

Upstream's tree declares no licence for its icons beyond the project's, and
they are taken under the project's licence.

- `data/icons/hicolor/scalable/apps/org.gnome.Weather.svg` and
  `data/icons/hicolor/symbolic/apps/org.gnome.Weather-symbolic.svg` -> the
  app icons under `data/icons/`; the condition pictures and
  `temperature-symbolic.svg`, `weather-hourly-symbolic.svg` of
  `data/icons/hicolor/scalable/status/` -> `data/resources/icons/`,
  compiled into `data/resources/weather.gresource`.
- `data/window.ui`, `data/city.ui`, `data/weather-widget.ui`,
  `data/day-entry.ui`, `src/app/locationRow.ui` and
  `data/places-popover.ui` -> the templates of `data/ui/`.
- `data/style.css` and `data/style-dark.css` -> `data/style.css`, the
  dark rules under the window's `dark` class.
- `data/org.gnome.Weather.gschema.xml`, `data/org.gnome.Weather.desktop.in.in`,
  `data/org.gnome.Weather.metainfo.xml.in.in` and
  `data/org.gnome.Weather.service.in` -> the files of `data/` named
  `de.ts13.atomos.Weather.*`; `data/org.gnome.Weather.search-provider.ini.in`
  -> the desktop entry's `Implements=` (decision 0262).
- `po/*.po` -> `po/`, whose messages this crate keeps by (context, msgid).

## What atomos changed

- Every forecast is the forecast service's (`atomos-forecasts`, decision
  0206), asked over Varlink off the main thread, each wait bounded by its
  deadline; the app reaches no network. libgweather's fetch and its METAR
  observations are gone.
- The search provider is served by the application itself, D-Bus-activated,
  at its own path, and describes a place only by the forecast the service
  holds (`Held`, never a fetch); its results are named by what they are.
- The shell's weather is the app's own entry in the date menu
  (`de.ts13.atomos.DesktopShell.DateMenu1`, decision 0262), which the shell
  only calls.
- The current location comes from the desktop portal's
  `org.freedesktop.portal.Location`, which a confinement can mediate,
  instead of `GeoClue`.
- The units are the locale's measurement system (rules R23.10): the
  temperature-unit menu and its settings key are gone.
- The places kept are identifiers of `atomos-places`' table; the place
  shown last and the view are kept as well; the window's size is the
  compositor's (decision 0361).
- The hourly view is one graph over 48 hours with MET's percentile band and
  the precipitation's bars; the daily view begins today; the trends are
  new (decision 0206 point 7).
- The colours of the graph and the range bar are the stylesheet's, so that
  the dark style changes them; keys are one table the shortcuts dialog is
  built from (R7.3).
- Only the condition pictures MET Norway can forecast are carried: those of
  `weather-windy-*`, `weather-tornado-*` and `weather-severe-alert-*`, and
  `checkmark-symbolic.svg`, which nothing shows, are not. atomos offers no
  high-contrast style (the owner, 2026-12-26, D-20261226-1638), and the
  Devel profile and its icon (`org.gnome.WeatherDevel.svg`), the
  screenshots, the release history and upstream's tests are not carried.

## Not taken

- `gnome-weather:src/service/main.ts` -- the background service `org.gnome.Weather.BackgroundService`, a second process that fetched every kept place for each search: the application serves the search provider itself (decision 0206 point 8)
- `gnome-weather:src/app/shell.ts` -- the Shell's weather integration, `org.gnome.Shell.WeatherIntegration`: the app's own date-menu entry replaces it (decision 0262)
- `gnome-weather:data/ShellWeatherIntegration.xml` -- the Shell's weather integration's interface: the date menu's interface is atomos's (decision 0262)
- `gnome-weather:data/style-hc.css` -- the high-contrast style: atomos offers no high-contrast style (the owner, 2026-12-26, D-20261226-1638)
- `gnome-weather:org.gnome.Weather.json` -- the Flatpak manifest: atomos builds every program into its one image
- `gnome-weather:gnome-weather.doap` -- the project's description of itself: the crate's manifest and this file say it
- `gnome-weather:gi-types/` -- TypeScript's type stubs: the port is Rust
- `gnome-weather:types/` -- TypeScript's type stubs: the port is Rust
- `gnome-weather:package.json` -- the TypeScript tooling: the port is Rust

## Files

- `gnome-weather:src/app/application.ts` -> `src/application.rs` -- the application, its actions `app.show-place` and `app.show-search`, its command line, on the desktop kit's skeleton: the search provider and the date-menu entry served by the application itself (decisions 0206 point 8 and 0262)
- `gnome-weather:src/app/main.ts` -> `src/application.rs` -- the program's start, the kit's: one skeleton for every app of the atomos Desktop
- `gnome-weather:src/app/window.ts` -> `src/application.rs` -- the about dialog's copyright, developers and designers (`showAbout`), in the kit's about dialog: upstream credited as it credits itself
- `gnome-weather:src/app/hourlyForecast.ts` -> `src/clock.rs` -- the desktop's clock format the hours are written in, beside a test's fixed time and zone: a forecast's pictures show the same hours every run
- own -> `src/date_menu.rs` -- the date menu's entry, which replaces upstream's shell integration (decision 0262)
- `gnome-weather:src/app/dailyForecast.ts` -> `src/day_item/imp.rs` -- `DayEntry`'s values as a `GObject`'s properties: the view model the row binds to (R4)
- `gnome-weather:src/app/dailyForecast.ts` -> `src/day_item/mod.rs` -- a day and its four parts written once for its row, the wind's value and unit from one measurement system: gw#262, gw#311
- `gnome-weather:src/app/dailyForecast.ts` -> `src/day_row/imp.rs` -- `DayEntry`'s row as a template's subclass bound to the day item: the view apart from its view model (R4)
- `gnome-weather:data/day-entry.ui` -> `src/day_row/imp.rs` -- the row's template, `data/ui/day_row.ui`: bound to the day item (R4)
- `gnome-weather:src/app/dailyForecast.ts` -> `src/day_row/mod.rs` -- a day's row, its popover opened by activating the row too: a key reaches it, which upstream's click alone did not
- `gnome-weather:data/day-entry.ui` -> `src/day_row/mod.rs` -- the row's layout, with the day's range on the week's scale: the range bar replaces the thermometer's own colours
- own -> `src/forecasts.rs` -- the forecast service's Varlink client, which replaces libgweather's fetch (decision 0206)
- `gnome-weather:src/app/hourlyForecast.ts` -> `src/hourly_graph/imp.rs` -- `HourlyForecastBox` drawn as one widget with GSK's paths, its colours the stylesheet's: the dark style changes them
- `gnome-weather:data/hour-entry.ui` -> `src/hourly_graph/imp.rs` -- an hour's time, picture and temperature as a column of the graph: one widget instead of an entry for each hour
- `gnome-weather:src/app/hourlyForecast.ts` -> `src/hourly_graph/mod.rs` -- the hours as one graph over 48 hours, with MET's percentile band and the precipitation's bars: decision 0206 point 7
- `gnome-weather:data/hour-entry.ui` -> `src/hourly_graph/mod.rs` -- an hour's column, its rows as tall as the font's lines: a larger text does not overlap
- `gnome-weather:src/app/application.ts` -> `src/keys.rs` -- the accelerators of `vfunc_startup` as one table the shortcuts dialog is built from, actions upstream never had dropped, Ctrl+F and F10 added: R7.3, gw#137, gw#136
- own -> `src/lib.rs`
- own -> `src/locale.rs` -- the locale's measurement system and radix, read as the C library resolves a category (decisions 0206 and 0331)
- own -> `src/main.rs`
- own -> `src/messages.rs` -- the program's messages, upstream's untranslated `msgid`s and the port's own, in the desktop's one message type (§5d rule 28)
- `gnome-weather:src/app/locationRow.ts` -> `src/place_item/imp.rs` -- `LocationRow`'s properties as a `GObject`'s: the view model a row binds to (R4)
- `gnome-weather:src/app/world.ts` -> `src/place_item/imp.rs` -- the place `buildLocation` made a row of: a place kept, found or the current location
- `gnome-weather:src/app/locationRow.ts` -> `src/place_item/mod.rs` -- a place's name, state and country and whether it is shown: F12
- `gnome-weather:src/app/world.ts` -> `src/place_item/mod.rs` -- the rows `buildLocation` made, from `atomos-places`' table: the places are its identifiers (decision 0206)
- `gnome-weather:src/app/locationRow.ts` -> `src/place_row/imp.rs` -- `LocationRow` as a template's subclass bound to the place item: the view apart from its view model (R4)
- `gnome-weather:src/app/locationRow.ui` -> `src/place_row/imp.rs` -- the row's template, `data/ui/place_row.ui`: a remove button, or the current location's switch
- `gnome-weather:src/app/locationRow.ts` -> `src/place_row/mod.rs` -- a place's row, its remove button and the current location's switch, each the window's action: gw#291
- `gnome-weather:src/app/locationRow.ui` -> `src/place_row/mod.rs` -- the row's layout, a mark where the forecast is shown: as upstream
- own -> `src/places.rs` -- `atomos-places`' table read once after the first frame (R12.4, R16.2)
- `gnome-weather:src/app/world.ts` -> `src/places_popover/imp.rs` -- `WorldContentView` as a template's subclass: the search over `atomos-places`' table, on the main thread, never the network (decision 0206 point 8)
- `gnome-weather:src/app/entry.ts` -> `src/places_popover/imp.rs` -- Enter picks the first place found: as upstream's entry did
- `gnome-weather:data/places-popover.ui` -> `src/places_popover/imp.rs` -- the popover's template, `data/ui/places_popover.ui`: the current location's row with its switch
- `gnome-weather:src/app/world.ts` -> `src/places_popover/mod.rs` -- the places popover, every place kept removable, only places with a position found: gw#291, a named zone has no weather
- `gnome-weather:src/app/entry.ts` -> `src/places_popover/mod.rs` -- the search entry's Enter: as upstream's entry did
- `gnome-weather:data/places-popover.ui` -> `src/places_popover/mod.rs` -- the popover's layout: as upstream
- `gnome-weather:src/app/currentLocationController.ts` -> `src/portal.rs` -- the current location from the desktop portal's `org.freedesktop.portal.Location` instead of `GeoClue`, told of each position by its signal: an app reaches the system through a portal (R1.4, decision 0206 point 5)
- `gnome-weather:src/app/thermometer.ts` -> `src/range_bar/imp.rs` -- `WeatherThermometer`'s drawing, its colours the stylesheet's two style nodes: the dark style changes them
- `gnome-weather:src/app/thermometer.ts` -> `src/range_bar/mod.rs` -- a day's range on the week's scale, hidden from the accessibility tree: the row's labels say the low and the high
- `gnome-weather:src/app/city.ts` -> `src/report/imp.rs` -- `WeatherWidget`'s values as a `GObject`'s properties: the view model the page binds to (R4.2)
- `gnome-weather:src/app/city.ts` -> `src/report/mod.rs` -- `WeatherWidget.update`'s texts written once from the step in force, an em dash for a value MET did not give: F3
- own -> `src/resources.rs` -- upstream's condition pictures compiled into one GResource (decision 0109)
- `gnome-weather:src/service/searchProvider.ts` -> `src/search_provider.rs` -- `WeatherSearchProvider`, served by the application itself, each description the forecast held: nothing leaves the machine while a person types (decision 0206 point 8)
- `gnome-weather:data/ShellSearchProvider2.xml` -> `src/search_provider.rs` -- the search provider's interface, version 2: as the shell asks it
- `gnome-weather:data/org.gnome.Weather.gschema.xml` -> `src/settings.rs` -- the schema's keys, the places identifiers of the table, the place shown and the view kept, the window's size not: F9, gw#430, gw#231, gw#314, decision 0361
- `gnome-weather:src/app/window.ts` -> `src/window/imp.rs` -- `MainWindow` as a template's subclass, a forecast asked off the main thread and again at its expiry by one timer: R12.3, R22.4
- `gnome-weather:data/window.ui` -> `src/window/imp.rs` -- the window's template, `data/ui/window.ui`: the welcome page, the place's page, the banner
- `gnome-weather:src/app/city.ts` -> `src/window/imp.rs` -- the place's page's widgets: bound to the report (R4.2)
- `gnome-weather:data/city.ui` -> `src/window/imp.rs` -- the place's page, part of the window's template: one template for the window
- `gnome-weather:data/weather-widget.ui` -> `src/window/imp.rs` -- the place's conditions, part of the window's template: one template for the window
- `gnome-weather:src/app/window.ts` -> `src/window/mod.rs` -- the window, its welcome page offering the city of the system's zone, its banner saying why no forecast is shown: D4, F11
- `gnome-weather:data/window.ui` -> `src/window/mod.rs` -- the header's Refresh, view switcher and primary menu: as upstream, with a switcher bar at narrow widths
- `gnome-weather:src/app/city.ts` -> `src/window/mod.rs` -- the place's page, its trends, details and the forecast's source added: decision 0206 point 7, MET Norway's licence
- `gnome-weather:data/city.ui` -> `src/window/mod.rs` -- the place's page's layout: one template for the window
- `gnome-weather:data/weather-widget.ui` -> `src/window/mod.rs` -- the place's conditions' layout: one template for the window
