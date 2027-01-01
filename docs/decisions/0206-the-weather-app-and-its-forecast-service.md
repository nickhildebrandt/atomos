# 0206 -- The Weather app, its forecast service and the places it shares with the Clocks

**Date:** 2026-12-21 · **Status:** proposed (roadmap M22.56 to M22.61,
within the owner's decision of 2026-12-20 ~23:47 -- a Weather app oriented
on GNOME Weather's design, much faster and better, with the current
location and forecast trends; MET Norway's data fetched by one system
service at coarse location only; apps as search providers over the
standard SearchProvider2 -- and the rule "one protocol per layer" of
~23:17) · **Paragraphs:** §3, §4, §5, §7, §11, §14 ·
[porting specification](../desktop/ports/weather.md) · **Amended by:**
[0319](0319-every-name-atomos-coins-is-built-from-one-namespace.md)

**Amended 2026-12-23** by [decision
0319](0319-every-name-atomos-coins-is-built-from-one-namespace.md)
(Q-417): the forecast service's interface, now `de.ts13.atomos.Forecasts`, its errors and its socket's name -- built from atomos's one namespace, `de.ts13.atomos`, and
the former name read nowhere (decision 0082).

> **Amended 2026-12-29** (block sessioncompose, roadmap M22.382 and
> M22.61; laid on cut 8 on 2027-01-01 with neither carried yet: the
> Weather and its service come into the images together once the location
> service the Weather asks is there -- the owner's D-20261227-1526-22, the
> coordinator's ruling of 2027-01-01 on sessioncompose): **the
> service's units are the `desktop` module's**, written from its manifest
> by the one unit writer where the desktop takes the Weather -- never
> files the program's crate ships beside it -- and so under what every
> unit of atomos's says, as the scan service's are. Three things follow
> that point 2 said otherwise. systemd hands the service its socket **as
> its standard input** (`StandardInput=socket`, `Accept=no`), the form
> the unit writer gives a service's socket at a path, as the scan
> service's (decision 0224), taken as a Unix socket -- not by
> `LISTEN_FDS`, which systemd sets for no service handed its socket so.
> What it keeps is in its **state
> directory**, `StateDirectory=atomos-forecasts` -- the unit writer gives
> a service no cache directory: what one keeps that it can make again is
> in its state directory, which the state model names as rebuilt
> (decision 0094) -- on the machine's writable layer, which is memory: a
> start of the machine begins with nothing held, so that no place a
> person looked at outlives it, and a wait after MET's request to wait or
> a failure is not kept past it either -- a request MET asked to wait
> for may be made once again after a start of the machine, as with the
> cache directory before, which was on the same layer. And the unit's ceilings
> (`MemoryMax=`, `TasksMax=`) are the program's own constants, which the
> module writes again and its test holds equal. The timer starts the
> service every hour as before, put off by a minute at most at random.
> And it answers **at most 8 connections at once and 4 of one user**, in
> place of 16 and 8, its `TasksMax=` 25 -- the thread that accepts, and
> three for each connection: its own, its lookup of MET's name, and one
> a deadline gave up on -- in place of 64: the build holds the
> workload's units to the workload's bound of tasks at the image's least
> memory (decision 0152 section 4), 96 on a desktop of 1 GiB, of which
> the desktop's other units declare 70, and refused the image with 64
> (the coordinator's ruling of 2026-12-30 01:08 on the block's review,
> item 1 (a): 8 and 4 stand; whether a desktop declares its memory need,
> so that its least memory rises with its services' ceilings, is the
> owner's question).

> **Amended 2026-12-22** (block weathercache; decided by the coordinator
> under the owner's rule "best by default": privacy is never weakened
> for a saving): **each person's forecasts are that person's own.** The
> cache as first decided was one for the machine, and a forecast another
> user had fetched was given from it: its `fetched` ("Updated 20 minutes
> ago") told the caller that someone of the machine had asked for that
> place and when, an answer from the cache came back faster than one
> from MET and so told the same without any content, and a cell's wait
> after another user's failure answered `Unavailable`. Point 4 accepted
> these as "the network's state, not a list of what a person looked at".
> They are not: on a machine of two or three people, "someone asked for
> Lyon 20 minutes ago" names the person. Now the service keeps each
> person's forecasts in a directory of that person's own in its cache
> directory, named by the uid and the account's name, and never reads one
> person's for another;
> a request in flight is shared only by one person's calls for one cell,
> a cell's wait after a failure is the person's who asked, and the
> hour's counts are per person and cell. What another person sees, and
> what its calls make the service do, is the same whether or not someone
> asked before -- held by a differential test, and each request to MET
> goes on a connection of its own, none kept warm by one person's
> request for another's, whose TLS key is agreed anew: atomos's client
> resumes no session MET gave an earlier connection. With nothing to hide
> from `Held` any more, it
> reads the caller's own file and nothing else, and counts and writes
> nothing. **What is given up** (measurement
> [0190](../measurements/0190-what-one-forecast-cache-for-the-machine-saved.md)):
> with N people asking for one cell within a forecast's lifetime, MET is
> asked N times instead of once -- N-1 requests of about 7 KB each per
> forecast lifetime of 5 to 32 minutes -- and the second person's first
> look takes a request to MET (144 ms from an Azure VM in Sweden, the
> median of ten, on a connection of its own) instead of an answer from
> the cache (1.7 ms); a connection of its own for each request costs
> nothing these numbers can tell apart. On a desktop of one person
> nothing changes. **What remains** is the machine's resolver: its cache
> of `api.met.no` answers a lookup sooner within the record's lifetime
> after any person's request, and so can tell another that someone of the
> machine asked MET for some forecast a moment before -- never which
> place, as every cell is the one name. The journal says a file of the
> cache by its role and the kind of fault alone, its error having no
> field that could hold a name, a user or a cell; a person's directory is
> keyed by the account as well as its number and taken away at the
> first start after the account is gone (point 2). The points below are
> amended in place; what they said before is in the history of this
> file.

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
     Varlink, `de.ts13.atomos.Forecasts`. It derives from nothing of GNOME's.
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
   - *Amended 2026-12-25 (block interfacecrates, fix round 1, roadmap
     M3.262; archreview-r3 R3-7, CONTRIBUTING §5d rule 4):*
     `atomos-forecasts-interface` (Apache-2.0): what the service and the
     Weather speak, held once -- the interface's description, its calls,
     a forecast and its bounds written and read, the replies and the form
     of MET's symbols. The service writes by it, the Weather's model reads
     the service's answer by it and makes it its own (ranges, conditions,
     instants); the model's own reader of the answer is gone. The licence
     direction holds: the GPL model links the Apache crate, never the
     reverse.
   - `atomos-weather` (GPL-3.0-or-later): the program, on the kit.
   - `atomos-varlink` is the Network Manager's crate (decision 0136), taken
     in unchanged; the first of the blocks that carry it to land adds it.

2. **The service, `atomos-forecasts`, is the one process that speaks to MET
   Norway.** systemd hands it its socket (as its standard input, amended
   2026-12-29); it serves each
   connection on a thread of its own, at most 16 at once and 8 of one user
   (8 and 4, amended 2026-12-29)
   (`TooMany` beyond, and where a thread cannot be started), and ends after
   60 s with no connection, so that an idle machine runs nothing (R22.5).
   It runs under a `DynamicUser` with its cache in
   `StateDirectory=atomos-forecasts`, in memory (amended 2026-12-29; it
   was `CacheDirectory=`). Every call is its caller's user's,
   read from the socket's peer credentials. Its methods:
   - `Forecast(latitude, longitude)`: the forecast of the cell the
     position falls in, fetched when the one held for the caller has
     expired;
   - `Held(latitude, longitude)`: the one held for the caller, never
     fetched, `NotHeld` where none is: what a search asks, so that nothing
     leaves the machine while a person types. It reads the caller's own
     file of the cell and nothing else, and marks, counts and writes
     nothing.

   **Each person's own** (amended 2026-12-22). What the service holds for
   a person is in a directory of that person's alone in its cache
   directory, named by the uid and the account's name
   (`1000-alice/59.92,10.76.json`), and a call reads and writes its
   caller's directory and no other. A cell another person
   asked for a minute ago is fetched for the caller as if nobody had: no
   answer, no `fetched`, no time an answer takes and no wait after a
   failure says what another person of the machine asked for. Concurrent
   calls of one person for one cell make one request; two people's, two.
   Each request goes on a connection of its own, and none is kept for
   the next: a connection left open by one person's request would answer
   another's sooner, and so tell that someone had just asked. Nor is a TLS
   session resumed: atomos's client (atomos-cryptography's, OpenSSL's)
   hands no session a connection was given to the one after it, so that
   each handshake agrees its key anew, and MET cannot link one person's
   request to another's by the ticket it issued -- held against a server
   that issues tickets and resumes a client that offers one back. What
   remains is the machine's resolver: its cache of `api.met.no` answers
   sooner within the record's lifetime after any request, and so tells
   that the machine asked MET for some forecast a moment before, never
   for which place.

   **A person is an account and its number together.** The accounts are
   the image's `/etc/passwd`, which the build alone writes and a new
   version alone changes, at a boot, and the service reads them at each
   start. An account's number is its entry's own -- its `uid` where written, else
   the one its name leads to (Q-125 as amended 2026-12-24), so within
   a run no account goes and no number passes to another; across versions
   a number can -- an account removed leaves it free for one added later
   whose name leads there or whose `uid` writes it (Q-125 as amended
   2026-12-24) -- and so the
   directory is named by the account's name as well, the one stable
   identity an image's account has (it has no userdb UUID, and no
   Identity id until Identity's Unix client gives the desktop its
   accounts, when that id takes the name's place). Each start takes away,
   whole, every directory no account of the machine has: an account
   removed, or a number another account has now. The remaining window is
   from the boot into the version without the account to the service's
   first start, at most the hour of the timer, in which the files are on
   the disk, readable by the service alone, and answered to nobody, since
   no account has their name. One case the name cannot tell apart: an
   account removed and its name given to another person by a later
   version, booted before the service started once in between -- that
   is, a version that ran less than the timer's hour -- leaves the new
   account the old one's forecasts, for at most the day and six hours
   they live. A caller no line of `/etc/passwd` names -- a service's user
   of the moment, whose number systemd hands the next such service within
   the same run -- has nothing held, and so nothing that would keep its
   requests to MET's `Expires`: its `Forecast` is `TooMany`, its share of
   MET's requests none, and nothing is written for it. Accounts that
   cannot be read end the start before it sweeps, which would otherwise
   take every person's forecasts away.

   **What it keeps of a person, and for how long.** A person's forecast of
   a cell is kept for a day after the person last asked for it with
   `Forecast` -- the file's time of modification, which `Held` never sets
   -- which a search needs to describe the places a person looked at
   today, and is then taken away -- never answered again, and gone from
   the disk at the service's next start, which the unit
   `atomos-forecasts.timer` makes every hour (and at boot for an hour
   missed), and a run of the service ends after an hour at most, so that
   a person leaves the disk within the hour after its day also on a
   machine where nobody opens the Weather again, and on one where it is
   never idle; a person's directory left empty goes with it. The sweep
   runs before a start serves, so that no call writes beside it. The
   state keeps each cell asked of MET for a person, for an hour, which the
   bounds of point 4 count; a person's wait for a cell after a failure
   until an hour after it is over; and, after a start that found it
   unreadable, the hour until which MET is asked nothing (point 4). The
   journal names no cell and no user -- what MET answered and how long the
   service waits, and a file of the cache that cannot be read or written
   by its role and the kind of the fault alone ("a person's forecast could
   not be read or written: permission denied") -- so that it is no history
   of the places asked for. That is by construction: the cache's error has
   a field for the role and one for the kind, and none for a file's name,
   a user or a cell. The socket unit and the manual say all of it, as
   written here (the `desktop` module's documentation in place of the
   socket unit, amended 2026-12-29).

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
     with the `Last-Modified` held for the caller, and a 304 extends what
     is held. A cell another person holds is never answered from what that
     person holds.
   - A 429 stops every request for 10 minutes, a 403 for an hour; a
     person's cell whose request failed -- the network, a 5xx -- waits
     60 s, doubled at each failure up to 30 minutes, and an answer that
     does not read waits out its lifetime. All of it is kept in the state directory, so that a
     restart of the service lifts none of it (a start of the machine
     begins with none of it, amended 2026-12-29); a 203 (a deprecated product) is said to the
     journal once a day and read.
   - **The limits fail closed.** The state they are judged by is in
     memory, read at the start; the file keeps it for the next start. A
     change a call makes before MET is asked is kept before MET is asked,
     and where it cannot be kept the call is `Unavailable` with the cause
     `state`. A start that finds the state unreadable says so, leaves the
     file as it is, and asks MET nothing for an hour, which it keeps:
     never a state of nothing, which would lift every limit; what is held
     is answered all the same. An hour is what the hour's lists and MET's longest pause (a
     403) remember, so the hour restores every limit but a cell's wait
     after a failure, which may end sooner -- one of the network's is at
     most half an hour, one after an answer that does not read at most six
     hours. Refusing until an operator acts was the other choice: it
     would make a damaged file a lasting outage of the Weather on a
     machine nobody administers, for a gain of at most those waits. A
     change whose write failed stays in memory and is written with the
     next, and at the latest at the end of the run.
   - At most 60 cells asked of MET in an hour, each person's counted
     apart, and 40 distinct cells for one person, `TooMany` beyond: no
     local program can make the machine a scanner of MET's grid, nor one
     user exhaust the others' share. A cell counted for another person is
     not the caller's, so that whether one is counted says nothing of
     another's asking; what is shared is the hour's total, a count that
     names no cell.
   - A moment kept further ahead than it can be -- a forecast expiring
     later than six hours from now, a wait or MET's pause ending later
     than the longest one begun now, a cell counted after now -- is of a
     clock since set back, and taken as over, so that a step of the clock
     stretches nothing by its size.
   - MET's symbol codes pass by their form (lowercase words joined by
     underscores, at most 64 bytes), never by a list, so that a code MET
     adds costs no forecast; the model reads one it does not know as an
     unknown sky.
   - At most 64 cells held for a person -- as many places as the Weather
     keeps -- the least recently asked removed first. No person's cells
     are removed for another's. Across persons the disk is bounded by the
     requests: a file's day begins anew only with a request, or with an
     answer from it while current -- at most six hours after a request
     -- so that a file lives at most a day and six hours after its last
     request, and no forecast answered was fetched longer ago than that;
     with 60 requests an hour at most 1,800 files are held. A `Forecast`
     answered from what is held because MET could not be asked marks
     nothing, and one answered while current marks the file only where it
     was last marked a minute ago or longer, so that a caller asking in a
     loop writes nothing; its day ends less than a minute early.
   A failure with a forecast held for the caller answers with the held
   one, whose `expires` in the past says it is not current; with none held
   it is `Unavailable` with its cause (network, throttled, refused,
   malformed, or state where the service could not keep its own).

   No trace of another person's asking remains (amended 2026-12-22; this
   point first accepted two, a cell given with another person's `fetched`
   and a cell waiting after another person's failure, to save MET a
   request per person and cell). What one person can learn of the others
   is the network's alone: that MET asked the machine to wait, which names
   no cell, and, by asking 60 cells in an hour, how many the others were
   asked for, never which. Beyond it, what every process that serves
   several people shares: the machine's processor and disk, and the
   service's one lock on its state, so that a call made while another
   person's call writes the state waits the milliseconds of that write --
   which says that someone uses the service at that moment, never what
   for.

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

- One process holds the network right for the weather; a person's app,
  its search provider and the person's sessions share that person's
  forecasts, so that a person's forecasts cost MET one request per cell
  per lifetime MET gives it (about half an hour), and two people of one
  machine looking at one place cost two (amended 2026-12-22).
- MET's answer has one reader, the service's, fuzzed
  (`read_forecasts_answer`); the service's own answer has one reader in the
  model, fuzzed (`read_weather_forecast`).
- An image with a desktop that takes the Weather carries the service's
  units -- the socket, the service and the hourly timer -- and its binary
  (none yet: the two come into the images together with the location
  service the Weather asks, as amended at the top)
  beside `atomos`; the desktop module installs them (M12.1, roadmap
  M22.61), and `api.met.no` is a host atomos reaches, never refused by the
  threat feeds -- named since 2026-12-25 by the service's policy in the
  one client's register, `atomos_https::policy::FORECASTS`, which the
  threat protection reads (roadmap M3.239, M5.53); before, by
  `atomos_config::threats::REACHED`.
- The Clocks' model loses its `locations` module and `Coordinates` to
  `atomos-places`; decision 0108 stands with the table's new home.

## Alternatives

- **The app fetching for itself, as libgweather does**: a network right
  in every person's app process, no cache shared across people, requests
  at every start, and the search provider's requests while typing.
- **A session service per person**: the network right in every session;
  the owner chose one system service. Its one request per person and
  cell, which the service first saved, it now makes too, for privacy.
- **One cache for the machine** (this decision as first written): one
  request per cell for every person, given up because the answer, its
  time and a wait after a failure told one person what another asked for
  (amended 2026-12-22).
- **A person's directory named by the uid alone** (as first amended):
  a number passes to another account across versions, and a user of the
  moment's to the next service within a run, so that the next holder
  would be answered from the one before's forecasts; a sweep by number
  cannot tell the two apart. The account's name with the number can
  (amended 2026-12-22).
- **A fresh agent for each fetch, or resumption turned off in it**, to
  keep MET from linking one person's connection to another's: needless,
  as atomos's TLS client resumes no session at all -- each connection
  already agrees its key anew, which measurement 0190's series B timed.
- **Each person's forecasts in the person's own home**: the service runs
  as a `DynamicUser` with `ProtectHome=yes` and writes no home, and the
  app, which would keep them there, is no place to keep MET's terms -- a
  program of the person's could ask at will. The person's own directory
  in the service's cache keeps them apart as well, under the service's
  limits.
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
