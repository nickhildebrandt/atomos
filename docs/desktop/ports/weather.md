# Porting GNOME Weather 50.0

The specification of the port (the [playbook](../porting.md), step 0.2),
written before the tests. Upstream is GNOME Weather 50.0 (main at
`3562504700f3`), a GJS program in TypeScript over libgweather 4.4; its
issues were read in December 2026 (534 of GNOME Weather's, 352 of
libgweather's). The design is decision
[0206](../../decisions/0206-the-weather-app-and-its-forecast-service.md):
a system service fetches MET Norway's forecasts and serves them over
Varlink; the app reaches no network; the places are the Clocks' table,
now `atomos-places`.

## 1. Architecture map

### 1.1 Upstream structure (50.0)

| Upstream | What it is |
|---|---|
| `src/app/application.ts`, `main.ts` | the `AdwApplication`, its actions (`show-location`, `show-search`, `temperature-unit`) |
| `src/app/window.ts`, `data/window.ui` | the window: a welcome page and the city box, Refresh, the view switcher, the primary menu |
| `src/app/city.ts`, `data/weather-widget.ui`, `data/city.ui` | the place's page: conditions, temperature, feels like, Hourly and Daily, "Updated ...", attribution |
| `src/app/hourlyForecast.ts`, `data/hour-entry.ui` | 24 hours, a Cairo temperature curve |
| `src/app/dailyForecast.ts`, `thermometer.ts`, `data/day-entry.ui` | days from tomorrow, a thermometer bar, a popover of four parts of a day |
| `src/app/world.ts`, `entry.ts`, `locationRow.ts`, `data/places-popover.ui` | the places popover: search, kept places, the current location |
| `src/app/currentLocationController.ts` | GeoClue at a city's accuracy |
| `src/app/shell.ts`, `data/ShellWeatherIntegration.xml` | `org.gnome.Shell.WeatherIntegration` for the top bar's weather |
| `src/service/*`, `data/ShellSearchProvider2.xml` | a second process: the background service with the search provider |
| `src/shared/world.ts` | the kept places, loaded and updated over libgweather |
| `src/misc/util.ts` | names, temperatures, the update time |

### 1.2 File -> Rust module map

| Upstream | Rust |
|---|---|
| libgweather's fetch (`weather-metno.c`), its cache (libsoup's) | `atomos-forecasts`: `cell`, `answer`, `fetch`, `cache`, `interface`, `service` |
| libgweather's `Locations.xml`, the Clocks' table | `atomos-places` (moved from `atomos-clocks-model`, with `Coordinates` and `sun`) |
| `util.ts`, `city.ts` (`formatUpdatedTime`) | `atomos-weather-model`: `units`, `updated`, `current` |
| `hourlyForecast.ts` | `atomos-weather-model::hours`, `atomos-weather`'s hourly graph |
| `dailyForecast.ts`, `thermometer.ts` | `atomos-weather-model::days`, the daily rows |
| libgweather's `weather-metno.c` symbol table | `atomos-weather-model::condition` |
| `shared/world.ts`, `world.ts` | `atomos-weather-model::kept`, the places popover |
| `service/searchProvider.ts` | `atomos-weather-model::search`, `atomos-weather`'s provider |
| (new) | `atomos-weather-model::trends` |
| GApplication's `--gapplication-service`, the start of upstream's D-Bus service file | `atomos-weather-model::command_line`, the program's tree |
| `window.ts`, `city.ts`, `application.ts` | `atomos-weather`: `application`, `window`, `place_page`, `places_popover` |

## 2. Formats

### 2.1 MET Norway's `locationforecast/2.0/complete`

JSON (GeoJSON `Feature`): `geometry.coordinates` `[lon, lat, altitude]`;
`properties.meta.updated_at`; `properties.timeseries[]`, each `time` and
`data.instant.details` with the instant's quantities, and
`data.next_1_hours`, `next_6_hours`, `next_12_hours`, each a `summary`
(`symbol_code`) and `details` (precipitation with its minimum, maximum and
probability, the probability of thunder; for six hours the lowest and
highest temperature). Hourly for about 2.5 days, then six-hourly to about
ten days (85 steps for Oslo on 2026-12-21). A period belongs to the step it
**starts** at: libgweather reads the classic XML, whose period element ends
at the step, and shows every symbol one period late (verified on the live
answer: 84 of 85 steps; up to six hours late in the long range) -- F1.

### 2.2 Symbol codes

MET's 41 codes (`metno/weathericons`), 21 of them with `_day`, `_night`
and `_polartwilight`; two codes keep MET's own spelling
(`lightssleetshowersandthunder`, `lightssnowshowersandthunder`). Each maps
to one condition, its icon and its text one to one (F2). A code MET adds
later passes the service when it has a code's form (lowercase words joined
by underscores, at most 64 bytes) and reads in the model as an unknown sky:
libgweather's "Unknown", the plain overcast icon, the lowest severity and no
precipitation, so a new code never costs a forecast; a malformed code is
refused.

### 2.3 `de.ts13.atomos.Forecasts`

The service's interface:
`crates/atomos-forecasts/data/de.ts13.atomos.Forecasts.varlink`.

## 3. Windows and dialogs

- **The window** (`AdwApplicationWindow`, 360x294 at least): a toast
  overlay, a toolbar view; in the header bar Refresh at the start (F5,
  Ctrl+R), the Hourly and Daily switcher in the centre -- a switcher bar at
  the bottom below 600sp -- and the primary menu at the end.
- **Welcome**, with no place kept and no current location: the kit's
  empty state in the owner's pattern (R23.6, decision 0267): the app's
  symbolic icon, "No Places", and "_Add Place", which opens the places
  popover at itself, as Ctrl+F does (`win.search`); upstream's "Welcome to
  Weather!", "To get started, select a location." and "Search for a city
  or country" give way to it. Where the system's zone names a city of
  the table, that city is offered under it (D5), a second button the
  empty state does not carry.
- **Loading**: a place's first forecast is an operation for the view
  (`Scope::View`, R23.5), "Loading the Forecast": the page shows the
  kit's loading state following it, which the operations indicator and
  the dock see too; it ends as the answer comes or fails, and as
  cancelled where another fetch takes its place, the welcome page shows,
  or the window goes. Its Cancel shows the place's page as it stands,
  Refresh asking again.
- **A place's page**, clamped to 1010 pixels: the places button with the
  place's name, the condition's large icon, the temperature, "Feels like",
  the condition's text, today's high and low; the trends; the Hourly and
  Daily views; the details; "Updated ..." and the source.
- **The places popover**: the search entry ("Search for a city"), the
  current location, the kept places, each removable, and the search's
  results.
- **The primary menu**: the kit's standard group only (R23.2): upstream's
  Celsius-or-Fahrenheit items go (D1).

## 4. Settings schema

`de.ts13.atomos.Weather`: `places` (`as`, place identifiers),
`automatic-location` (`b`, default true), `shown` (`s`, the identifier
shown last, empty for the current location: gw#430), `view` (`s`,
`hourly` or `daily`: gw#231, gw#314), and the kit's `window-width`,
`window-height`, `window-maximized`. Upstream's `locations` (`av` of
serialised GWeather locations, at most ten) goes, and with it the loose
matching on reading back (F9).

## 5. Command line

`atomos-weather [--version]`; GApplication's own `--gapplication-service`
for D-Bus activation. Upstream's actions `show-location` and `show-search`
are kept as `app.show-place` (`s`, a result identifier) and
`app.show-search` (`s`, its text used: gw upstream ignored it).

The tree is declared in the model, `atomos-weather-model`'s `command_line`
(`COMMAND_LINE`, D-20261223-0659-4), and is what the program will read its
words by, as GNU's `getopt_long` reads them and before the toolkit sees
any, once the own application library takes the hand-over to the first
instance (uiapplication1); until then GLib reads the command line as
above. The tree says `atomos-weather [OPTION]...`: no operand, and one
option of the Weather's own, `--gapplication-service`, under GNOME's name
-- GApplication's option, which GLib reads for the Weather today and will
not then: the session bus starts the Weather with it (its service file's
`Exec`) for the shell's search and date menu. The model reads an
invocation into the launch it asks (`launch`, a `Launch` whose `service`
says whether the instance is to be registered as the bus's service, with
no window and no activation, ending once its calls have ended --
`G_APPLICATION_IS_SERVICE`, the Weather's `INACTIVITY` after the last call
-- or activated, which shows the window). `--help` is written from the
tree, in English as every atomos command line's help (CLI-074);
`--version` prints `atomos-weather` and the version and exits 0; a word
the tree does not take is refused on standard error in GNU's words, with
status 2. Its unit tests read each word through it.

What the tree changes, and why: the version is GNU's `--version` alone, as
in every program of atomos, and the app's `-v` is refused; none of
GApplication's own options is taken but `--gapplication-service`, which
the tree declares itself, so that the service file's start line is read by
the tree like every start line.

## 6. Tests

- `atomos-forecasts`: the cell, both readers, the cache, the fetch policy
  against a local publisher with breakers (a precise position never
  leaves; no request before `Expires`; `If-Modified-Since`; the back-offs
  across a restart; the hourly cap; `Held` never fetches; coalescing), the
  program end to end, its units verified (oracle).
- `atomos-places`: the Clocks' table, search and sun tests, moved.
- `atomos-weather-model`: fixtures from MET's live answer, upstream-derived
  rows with their upstream lines, property tests, the measurement-system
  oracle against glibc's locale sources.
- `atomos-weather`: window tests on the harness (every view and dialog
  built, keys pressed, reference pictures in English, German, dark, high
  contrast, large text and at 360x294; accessibility trees; conformance),
  the search provider and the date menu's entry over the private bus, the
  translations, the command line.
- Fuzz: `read_forecasts_answer`, `read_forecasts_call`,
  `read_forecasts_kept`, `read_forecasts_state`, `read_weather_forecast`,
  `read_places_table`.

## 7. Translations

Domain `atomos-weather`; upstream's `po/` taken by context and identifier.
Condition texts: libgweather's own messages where their text says what
MET's symbol means, looked up in `libgweather-4.0` as upstream does;
MET's meanings libgweather has no message for are new, and listed in
`po/untranslated.tsv` with the other new messages (the trends, the
details, the source line).

## 8. Dropped, and why

- **libgweather and its METAR observations**: the "current" temperature
  came from an airport's report and the forecast from MET, the root of
  "three different temperatures" (gw#252, gw#467, gw#455, gw#339, gw#302).
  Every value is MET's forecast now.
- **The background service** of the search provider: the app itself serves
  the provider, D-Bus-activated; the separate process fetched every kept
  place at each search session. The provider is served at the
  application's own path, `/de/ts13/atomos/Weather`, and declared by the
  desktop entry's `Implements=` (decision 0262), not by upstream's
  `.search-provider.ini`.
- **The temperature-unit menu** (D1): units are the system's (R23.10).
- **`org.gnome.Shell.WeatherIntegration`**: upstream's shell ran
  libgweather itself, told the app's places by it, and forced
  `AutomaticLocation` to true (gw#384, gw#425). Replaced by the app's own
  date-menu entry (`de.ts13.atomos.Shell.DateMenu1`, decision 0262,
  `src/date_menu.rs`): the place the app shows -- its `shown` setting,
  else the current location while the window knows it, else the first
  place kept -- described by the forecast held (`Held`, never a request),
  a click showing it; the shell reads no setting of the Weather's.
- **OpenWeatherMap** (upstream's unused fallback, without a key).

## 9. Improvement list

**F** is a defect fixed; **D** a change a person sees, the owner's
decision or the rulebook's where named.

- **F1** Each period's symbol is the one starting at its step (2.1).
- **F2** MET's codes one to one: sleet is not snow (gw#162), thunder is
  kept on all 8 codes libgweather drops it on, no "??" text, intensities
  as MET says them ("rain" is not "Light rain"), day, night and polar
  twilight as MET gives them (gw#256).
- **F3** No 0 where data is missing: an em dash (gw#516, gw#451, gw#437).
- **F4** U+2212 for a negative number and no "-0" (lg#145, gw#374,
  gw#143).
- **F5** The daily view starts today (gw#444, gw#313, gw#453, gw#231,
  gw#333) and splits days in the place's zone, as the hourly view does
  (gw#23); a trailing day without its periods is dropped (gw#388); a day's
  range comes from MET's six-hour extremes, not from four instants.
- **F6** The search provider's identifiers name a place, never an index
  into a list in another order (gw#209, gw#539, gw#110); `LaunchSearch`
  hands its text to the app, which upstream dropped.
- **F7** A search never causes a request (decision 0206, point 8);
  upstream's service fetched every kept place per search session.
- **F8** "Updated ..." counts from the service's fetch, not from when the
  window received the data.
- **F9** Places are kept by identifier; the last one shown is kept
  (gw#430); every place can be removed (gw#291).
- **F10** The wind's number and its unit come from one source (gw#311).
- **F11** Errors are said: a banner when nothing can be fetched, never an
  endless spinner (gw#403, gw#182, gw#113).
- **F12** The places search matches state and country as well as the name,
  with accents folded (gw#285, gw#341), through the table's search; the
  search provider matches by the same matching (`atomos-matching`,
  decision 0205).
- **D1** Units follow the locale's measurement system; upstream's menu
  goes (R23.10). A desktop-wide choice of units is Settings' (M22.18).
- **D2** The hourly view is one graph: temperature with MET's 10-90 %
  band, precipitation bars with their probability, 48 hours.
- **D3** Details: wind with gusts and direction, humidity, pressure, dew
  point, ultraviolet index, sunrise and sunset (gw#170, gw#279, gw#359,
  gw#439, gw#490, gw#133).
- **D4** The trends (the owner's wish): precipitation starting or ending,
  frost tonight, tomorrow warmer or colder, the week's direction.
- **D5** The welcome page offers the city of the system's zone (gw#446).
- **D6** Keys upstream lacked: Ctrl+F for the places search (gw#137), F10
  for the menu (gw#136, the kit's).

Left for later, each with its reason: more places than libgweather's
4,348 cities (gw#247 and half of all issues: a gazetteer such as GeoNames
is a new source with its own attribution and without libgweather's 90
languages -- the owner's); MET's warnings (MetAlerts, Nordic only); a
position typed as coordinates (gw#454).

## 10. The model's API

Written by the model's own documentation (`cargo doc -p
atomos-weather-model`); the modules are `forecast`, `condition`, `units`,
`days`, `hours`, `current`, `trends`, `updated`, `kept`, `search` and
`text`.

## 11. Against the rulebook

- R3.1: the program depends on `atomos-varlink` as well (decision 0206,
  point 5) and on `atomos-places`.
- R18.3, R18.8: the app declares no network; the service has it.
- R23.10: no units in the app (D1).
- R23.11: the source's line names MET Norway and the licence without an
  address.

## 12. Interaction review

Held to R23 and to upstream main's layout:

- **Header**: Refresh at the start (upstream's, kept: a main action);
  the Hourly and Daily switcher in the centre, a switcher bar below the
  narrow width (upstream's `AdwViewSwitcherTitle` is deprecated in
  libadwaita 1.7: R5.5); the primary menu at the end.
- **Primary menu**: the standard group alone.
- **Keys**: F5 and Ctrl+R refresh; Ctrl+F opens the places search; the
  kit's common keys.
- **Breakpoints**: two-column (720sp) reflows the details' two columns
  into one; narrow (600sp) moves the switcher to the bottom bar as well.
- **Search**: the places popover is the app's search; the shell's search
  reaches the app through its provider.
- **Long work**: every fetch is an operation for the view (R23.5),
  "Loading the Forecast", bounded by the call's deadline; a place's first
  shows on its page as the kit's loading state, a refresh as the spinner
  on Refresh, the control's own face. The operations indicator sits at
  the header's end and shows a fetch that outlasts a second.
- **Empty states** (R23.6, decision 0267): the welcome page is the kit's
  empty state of no place kept, "No Places" with "_Add Place"; the places
  popover's "No Results" is the kit's state of a search without results,
  drawn compact; the loading page is the kit's loading state. A place
  without a forecast step keeps the parts of a status page set in its
  page's own scroll (`stepless_page`), as an `AdwStatusPage` scrolls
  itself.
