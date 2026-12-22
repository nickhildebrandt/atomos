# 0206 -- The Weather app, its forecast service and the places it shares with the Clocks

**Date:** 2026-12-21 · **Status:** proposed (roadmap M22.56 to M22.61,
within the owner's decision of 2026-12-20 ~23:47 -- a Weather app oriented
on GNOME Weather's design, much faster and better, with the current
location and forecast trends; MET Norway's data fetched by one system
service at coarse location only; apps as search providers over the
standard SearchProvider2 -- and the rule "one protocol per layer" of
~23:17) · **Paragraphs:** §3, §4, §5, §7, §11, §14 ·
[porting specification](../desktop/ports/weather.md)

## Context

GNOME Weather 50.0 is a GJS program over libgweather 4. libgweather asks
MET Norway's `locationforecast` from inside the app's process, for every
place the person keeps, whenever the app or its search provider's
background service starts; it keeps nothing between runs, so every start
is a round of requests, and the search provider's service sends requests
while a person types in GNOME Shell's overview. Its places are the same
`Locations.xml` the Clocks already compile into a table (decision 0108),
and its units come from a Celsius-or-Fahrenheit switch in the primary
menu.

The owner's decisions fix the shape: the data is MET Norway's (free,
commercial use allowed, CC BY 4.0 with visible attribution, an identifying
User-Agent its terms require); one system service fetches it, at coarse
location only; the app follows the desktop's rulebook; it is a
SearchProvider2 provider. The protocol rule puts a system service atomos
defines on Varlink, through `atomos-varlink` (decision 0136), and the
desktop and its apps on D-Bus.

## Decision

1. **Four crates and one taken over.**
   - `atomos-forecasts` (Apache-2.0, outside the desktop's family): the
     system service that fetches MET Norway's forecasts and serves them over
     Varlink, `org.atomos.Forecasts`. It derives from nothing of GNOME's.
   - `atomos-places` (GPL-3.0-or-later, libgweather's data): the table of
     places, its reader and its search, moved whole out of
     `atomos-clocks-model` (decision 0108), so that the Clocks and the
     Weather -- and the central search's answers helper after them -- read
     one table, never a copy (§5a). Its `Coordinates` and the Clocks' sun
     -- NOAA's elevation, a day's sunrise and sunset, held to the U.S.
     Naval Observatory's tables -- move with it, so that the Weather's
     sunrise, sunset and night are the Clocks' computation.
   - `atomos-weather-model` (GPL-3.0-or-later): GNOME Weather 50.0's engine
     without a screen -- the service's answer read, conditions, units,
     days, trends, the kept places and the search provider's matching.
   - `atomos-weather` (GPL-3.0-or-later): the program, on the kit.
   - `atomos-varlink` is the Network Manager's crate (decision 0136), taken
     in unchanged; the first of the blocks that carry it to land adds it.

2. **The service, `atomos-forecasts`, is the one process that speaks to MET
   Norway.** systemd hands it its socket (`LISTEN_FDS`); it serves each
   connection on a thread of its own, at most 16 at once and 8 of one user
   (`TooMany` beyond, and where a thread cannot be started), and ends after
   60 s with no connection, so that an idle machine runs nothing (R22.5).
   It runs under a `DynamicUser` with its cache in
   `CacheDirectory=atomos-forecasts`. Every call is its caller's user's,
   read from the socket's peer credentials. Its methods:
   - `Forecast(latitude, longitude)`: the forecast of the cell the
     position falls in, fetched when the one held has expired;
   - `Held(latitude, longitude)`: the one held, never fetched, `NotHeld`
     where none is: what a search asks, so that nothing leaves the machine
     while a person types. A held forecast is told only to the users who
     asked it with `Forecast` within the last day (up to 16 a cell), so
     that `Held` tells no one where another person of the machine looked.
     Who asked for each cell is known in memory -- read from the cells'
     files at the start and kept in step with every write of one -- so
     that `Held` for a user who did not ask opens no file, marks none and
     writes nothing: neither its answer, nor how long it takes, nor a
     file's time says whether anyone else asked. `Held` counts against the
     caller's 40 cells an hour as `Forecast` does (point 4), so that it
     probes no more cells than a user is given.

   **What it keeps of a person, and for how long.** A cell's file names
   the users who asked for it, each with when it last asked: for a day
   after that, which a search needs to describe the places a person looked
   at today, and then the user is forgotten -- never told the cell again,
   and taken out of the file at the service's next start, which the unit
   `atomos-forecasts.timer` makes every hour (and at boot for an hour
   missed), and a run of the service ends after an hour at most, so that
   a user leaves the disk within the hour after its day also on a machine
   where nobody opens the Weather again, and on one where it is never
   idle; the sweep runs before a start serves, so that no call writes
   beside it. The state keeps each cell given to a user -- by `Forecast`
   or `Held` -- and each cell asked of MET, for an hour, which the bounds
   of point 4 count; a cell's wait after a failure until an hour after it
   is over; and, after a start that found it unreadable, the hour until
   which nothing is given (point 4). A cell's
   forecast is kept until seven days after the cell was last asked. The
   journal names no cell and no user -- what MET answered and how long the
   service waits, and a cell's file only when it cannot be read or
   written, by its path -- so that it is no history of the places asked
   for. The socket unit and the manual say all of it, as written here.

   A forecast is MET's, typed and bounded: the cell's position and
   altitude, the model run's time, when it was fetched and until when it
   is current, and its steps -- each instant's temperature with its 10th
   and 90th percentiles, the apparent temperature, wind, gust and
   direction, humidity, pressure, clouds, fog, dew point and ultraviolet
   index, and the periods of 1, 6 and 12 hours after it, each with MET's
   symbol, precipitation with its range and probability, the probability
   of thunder and, for six hours, the lowest and highest temperature.

3. **Coarse location, enforced where the network is.** Whatever position a
   caller gives, the service asks MET for the centre of a cell of about
   2 km: latitude in steps of 0.02 degrees, longitude in steps of 0.02
   degrees times the smallest whole number at least 1/cos(latitude) (at
   most 0.02 x 90), so that a cell is 2.2 to 4.5 km wide at every latitude
   -- never narrower than the location service's grid -- and
   a position has at most two decimals -- under MET's limit of four, and
   the location service's approximate grid (decision 0201). Two people of
   one city, or a place and the current location in it, share one cell and
   one request.

4. **MET's terms, kept by construction.**
   - `locationforecast/2.0/complete` over `atomos-https`, gzip accepted,
     an answer at most 1 MiB unpacked.
   - The User-Agent names the client and the project's website, nothing of
     a person: `atomos-forecasts/<version> +https://atomos.ts13.de`.
   - No request before the `Expires` MET gave: a forecast is current for
     `Expires` less MET's `Date`, counted from the machine's own clock, so
     that a clock running wrong neither asks early nor keeps a forecast
     for days -- at least 60 s, at most six hours, and 30 minutes when MET
     gives no `Expires`. A request after it carries `If-Modified-Since`
     with the `Last-Modified` held, and a 304 extends what is held. A
     cell another user asks while it is current is answered from what is
     held.
   - A 429 stops every request for 10 minutes, a 403 for an hour; a cell
     whose request failed -- the network, a 5xx -- waits 60 s, doubled at
     each failure up to 30 minutes, and an answer that does not read waits
     out its lifetime. All of it is kept in the cache directory, so that a
     restart lifts none of it; a 203 (a deprecated product) is said to the
     journal once a day and read.
   - **The limits fail closed.** The state they are judged by is in
     memory, read at the start; the file keeps it for the next start. A
     change a call makes before MET is asked is kept before MET is asked,
     and where it cannot be kept the call is `Unavailable` with the cause
     `state`. A start that finds the state unreadable says so, leaves the
     file as it is, and gives no cell and asks MET nothing for an hour,
     which it keeps: never a state of nothing, which would lift every
     limit. An hour is what the hour's lists and MET's longest pause (a
     403) remember, so the hour restores every limit but a cell's wait
     after a failure, which may end sooner -- one of the network's is at
     most half an hour, one after an answer that does not read at most six
     hours. Refusing until an operator acts was the other choice: it
     would make a damaged file a lasting outage of the Weather on a
     machine nobody administers, for a gain of at most those waits.
     `Held`'s counts are written with the next write, and at the latest at
     the end of the run, so that `Held` writes nothing of its own.
   - At most 60 distinct cells asked of MET in an hour, and 40 distinct
     cells -- asked of MET, given from what is held, or asked with `Held`
     -- to one user, at
     most 256 in all, `TooMany` beyond: no local program can make the
     machine a scanner of MET's grid, nor one user exhaust the others'
     share.
   - A moment kept further ahead than it can be -- a forecast expiring
     later than six hours from now, a wait or MET's pause ending later
     than the longest one begun now, a cell counted after now -- is of a
     clock since set back, and taken as over, so that a step of the clock
     stretches nothing by its size.
   - MET's symbol codes pass by their form (lowercase words joined by
     underscores, at most 64 bytes), never by a list, so that a code MET
     adds costs no forecast; the model reads one it does not know as an
     unknown sky.
   - At most 256 cells held, the least recently asked removed first, and
     none older than seven days.
   A failure with a forecast held answers the users who asked it with the
   held one, whose `expires` in the past says it is not current; with none
   held it is `Unavailable` with its cause (network, throttled, refused,
   malformed, or state where the service could not keep its own).

   Two traces of another user's asking remain, and are accepted, each
   bounded by the 40 cells a user is given an hour, which counts a cell
   before either is told: a cell another user asked while it is current
   is given with that request's `fetched`, which the Weather shows as
   "Updated 20 minutes ago" and so says that someone asked the cell 20
   minutes ago; and a cell waiting after a failure answers `Unavailable`,
   which says that someone asked it within the last half hour, or six
   hours after an answer that could not be read. Hiding the
   first would cost MET a request per user per cell, against its terms'
   spirit of one request per cell; hiding the second would ask MET again
   during a failure. Both are the network's state, not a list of what a
   person looked at, and neither tells who asked.

5. **The app reaches no network.** Its forecasts come from the service's
   socket, its current position from the desktop portal's `Location`
   interface at a city's accuracy, which the location service coarsens
   for an approximate grant (decision 0201). Its sandbox profile (M22.3)
   declares the service's socket and no network (R18.8). The Varlink call
   runs off the main thread through `gio::spawn_blocking`, each with its
   deadline (R12.1, R12.4). The rule "an app depends on its model, the kit,
   `atomos-gettext`, `atomos-version` and `atomos-journal`" (R3.1) gains
   `atomos-varlink` for an app whose data a system service of the lower
   layer holds: the Weather now, the scanner's clients next (R22.23).

6. **The app is GNOME Weather's, improved** (the porting specification's
   section 9): the place's conditions, apparent temperature and today's
   range; an hourly view drawn as one graph -- temperature with MET's
   10-90 % band, precipitation as bars with their probability -- and a
   daily view of ten days with each day's range on one scale; the details
   (wind with gusts and direction, humidity, pressure, ultraviolet index,
   dew point, fog, sunrise and sunset from `atomos-places`' sun); the trends the model computes from the
   steps (precipitation starting or ending within 12 hours, frost
   tonight, tomorrow warmer or colder by 3 degrees or more, the week's
   highs rising or falling); "Updated %d minutes ago." from upstream; the
   source named visibly in every view that shows MET's data, "Weather data
   from MET Norway, licensed under CC BY 4.0", with no address opened
   (R23.11). Times are the place's own, in its zone (`jiff`, decision
   0107). Units follow the locale's measurement system (glibc's
   `LC_MEASUREMENT`, read from the locale's name against glibc's own
   tables), never a switch of the app's (R23.10): upstream's
   Celsius-or-Fahrenheit menu goes.

7. **The places a person keeps are identifiers** (`atomos-places`), in the
   setting `places`, an array of strings, with `automatic-location` for
   the current position, as upstream keeps it, the place shown last
   (`shown`) and the view (`view`); upstream's serialised
   GWeather locations, which it matched loosely when read back, go (no
   compatibility before 1.0, decision 0082).

8. **The search provider** is the app itself, D-Bus-activated, serving
   `org.gnome.Shell.SearchProvider2` at the application's path,
   `/de/ts13/atomos/Weather`, through GDBus (R14.1), declared by its desktop
   entry's `Implements=` (*amended 2026-12-22 by
   [decision 0262](0262-apps-contribute-to-the-shell-as-declared-providers.md):
   no `.search-provider.ini`; the app gives the date menu the place it
   shows, with its held forecast, as well*). It matches the places a
   person keeps -- by name, state and country, by the desktop's one
   matching as the table's search is (decision 0205) -- and the app's
   keywords (a query of "weather" alone
   answers with the place shown last and the current location), and
   describes each by its held
   forecast alone ("Clear sky, 14 °C", upstream's message), asked of the
   service with `Held`: a search never causes a request to MET, and the
   app writes no current position to the disk for it -- the search knows
   it only while the app runs; the service keeps its cell as point 2
   says. Upstream's separate background service and its
   requests at every start go.
   A result is one line of a search and names no source: the source is
   named in the app the result opens, and on every page of it (point 6),
   as a list of results names no publisher of what it finds.

## Consequences

- One process holds the network right for the weather; the app, its search
  provider and every person's sessions share one cache, so that a
  machine's forecasts cost MET one request per cell per lifetime MET gives
  it (about half an hour).
- MET's answer has one reader, the service's, fuzzed
  (`read_forecasts_answer`); the service's own answer has one reader in the
  model, fuzzed (`read_weather_forecast`).
- An image with a desktop carries the service's units -- the socket, the
  service and the hourly timer -- and its binary
  beside `atomos`; the desktop module installs them (M12.1, roadmap
  M22.61), and `api.met.no` is a host atomos reaches, never refused by the
  threat feeds (`atomos_config::threats::REACHED`).
- The Clocks' model loses its `locations` module and `Coordinates` to
  `atomos-places`; decision 0108 stands with the table's new home.

## Alternatives

- **The app fetching for itself, as libgweather does**: a network right
  in every person's app process, no cache shared across people, requests
  at every start, and the search provider's requests while typing.
- **A session service per person**: one request per person per cell, and
  the network right in every session; the owner chose one system service.
- **D-Bus on the system bus for the service**: the protocol rule gives a
  system service atomos defines Varlink alone.
- **MET's `compact` product**: half the size, without the percentiles,
  the probabilities, the gusts, the apparent temperature and the
  ultraviolet index the details and the trends show; `complete`'s 90 KB is
  about 15 KB gzipped, once per cell per half hour.
- **Open-Meteo or a national service per country**: Open-Meteo's free tier
  is non-commercial; MET's licence and its global model serve every place
  the table has.
- **A copy of the places table in the Weather's model**: two tables to
  regenerate and fuzz; §5a puts shared logic in one module.
