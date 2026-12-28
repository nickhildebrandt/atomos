# 0201 — The location service

**Date:** 2026-12-21 · **Status:** proposed (roadmap M12.63 to M12.68,
within the owner's decisions P-1 to P-4 and the rule "one protocol per
layer"); **amended 2026-12-22** (the owner: the project's site is never a
source of an application's position -- see the amendment below);
**amended 2026-12-28** (no project chooses that nobody is asked:
`location.lookup: none` and `NoSource` go -- see the last amendment) ·
**Paragraphs:** §3, §5, §7, §14 · atomos-coordination
`research/location-and-power.md` sections 1 to 3 and 8 · **Amended by:**
[0319](0319-every-name-atomos-coins-is-built-from-one-namespace.md),
[0413](0413-the-person-s-language-region-and-keyboard-the-machine-s-time-zone-an-english-command-line.md)
(the time zone follower, a use the person grants)

> **Superseded in part 2026-12-23** (Nick, 07:20, 08:02 and 08:22;
> D-20261223-0720-3, D-20261223-0802, D-20261223-0822): the service manager
> each person had (`user@.service`), and every unit it ran, go completely;
> a person's session, apps, sound and helpers live in the person's user
> slice, and the system's own service manager starts them. What this
> record builds or plans as a unit under `/usr/lib/systemd/user`, or as a
> unit of a person's own manager, is interim until the blocks systemd263
> and appunits move it.

**Amended 2026-12-23** by [decision
0319](0319-every-name-atomos-coins-is-built-from-one-namespace.md)
(Q-417): the interface, now `de.ts13.atomos.Location`, and its socket, now `/run/atomos-location/de.ts13.atomos.Location` -- built from atomos's one namespace, `de.ts13.atomos`, and
the former name read nowhere (decision 0082).

## Context

A desktop's applications ask where the machine is: a map, the weather, a
clock's sunrise and sunset, a browser's `navigator.geolocation`. GNOME
answers through GeoClue, which fails on the owner's machine (research §1.1)
and is built against the privacy a person expects of it (§1.2): it asks
Mozilla's retired location service or Google's by default, sends every
access point it sees whatever an application was granted, hands an
"approximate" application the exact position rounded to a city's grid that
an application averages away in a day, and trusts the application's own
word of who it is.

The owner's decisions (follow-ups, "location P-"):

- **P-1**: `atomos init` recommends beaconDB. Google is allowed with the
  project's own key from the vault alone, and warned of for its terms.
- **P-2**: access points leave the machine for a precise grant alone, while
  that application's session runs, filtered -- hidden networks and mobile
  hotspots out -- and never for an approximate grant. Nothing is ever
  contributed (no `geosubmit`).
- No position of a device goes anywhere central, Grafana's or any other;
  a site's position is the project's data, which a dashboard may show.
- **P-3**: each site has an optional position and optional rooms, each with
  its own optional position; rooms are failure domains too, and a machine
  names its room. **Amended 2026-12-22**: those positions are the
  project's data for managing its machines alone, never a source of the
  position an application is given.
- **P-4**: no GPS or GNSS at all.
- **One protocol per layer**: a system service atomos defines speaks
  Varlink alone, through `atomos-varlink` (decision 0136); the desktop and
  the applications speak D-Bus, through the portal.

## Decision

1. **One system service, `atomos-location`**, a crate of its own outside
   the desktop's family: no GTK, the one process that holds the access
   points, the lookup's key and the true position. It serves
   `de.ts13.atomos.Location` over Varlink on a socket systemd hands it
   (`LISTEN_FDS`), ends after 60 s with no connection, and starts again at
   the next. Who may call is judged twice: the socket is a group's, the
   portal's and the shell's (mode 0660), and each connection, as it is
   accepted and before a byte of it is read, is judged by its peer's pidfd
   (rulebook R22.35, `atomos-peer`, decision 0216) -- a process of a
   logged-in person, in one of the units of that person's service manager
   the settings name as callers (`caller`, the portal's and the shell's),
   still there after the judgment. Any other process is refused, and the
   refusals said at the first, second, fourth one and on, never one line
   each. Each caller may call the methods its line names and is answered
   `PermissionDenied` for the other: the portal `Watch`, the shell `Uses`.
   A connection that cannot be accepted waits, twice as long after each
   failure in a row, as every serving loop of atomos's does. Its two
   methods:
   - `Watch(application, grant, accuracy, distance, interval)`, with
     `more`: a session, answered with a fix -- latitude, longitude and the
     radius in metres, and for a position not coarsened its source and
     age -- each time what the
     application may know moves by `distance`, at most once in `interval`
     seconds, until the caller ends the connection;
   - `Uses()`, with `more`: who uses the position of the caller's own
     person, answered again at each change -- the indicator's and the
     privacy page's feed.
   Each person is kept apart: a person's watcher hears of that person's
   sessions alone, and each person holds at most 64 sessions and 8
   watchers, `TooMany` beyond, and 80 connections; a call of 4 KiB at
   most; a caller that lets more than 1 MiB wait to be sent is ended. A
   `Watch` where nothing can ever measure the position -- the project
   chose no lookup service -- is answered `NoSource` at once (amended
   2026-12-22) *(gone 2026-12-28: no project chooses that nobody is asked -- the last amendment below)*.
2. **The sources, ranked per session** (`ranking::next`) by the level its
   grant allows of what it asked -- the portal's accuracy levels 0 to 5,
   an approximate grant allowing a city at most. Each source measures
   where the machine is now; where the project says it stands -- a site's
   or a room's position, the site's timezone -- is none (amended
   2026-12-22):
   - above a city's level alone, so for a precise grant: a wireless fix
     that still holds, whoever caused it, or a lookup of the access points
     around, asked now;
   - a lookup of the public address that still holds, or that lookup --
     the last resort.
   An approximate grant never takes a wireless fix: its arrival, a 2 km
   cell where the address's wider one stood a moment before, would tell
   the application when another's precise lookup was made. A lookup's
   answer -- a position, or none where the service found none -- holds
   for an hour, or until the access points around move: fewer than half
   of the fewer of those then and now shared, counted among every access
   point that may be sent, not only the twelve strongest a request
   carries, so that a dense street whose strongest change from scan to
   scan is no move; and never before a minute, however
   the access points change. A lookup that failed is asked again after a
   minute, twice as long after each failure in a row, an hour at most. The
   hour is the boot clock's, which counts the time the machine sleeps. The
   service never invents a position: while no lookup has found one, a
   session is given nothing until one is known; where none ever can -- a
   project that chose `none` -- `Watch` is answered `NoSource` at once,
   which the portal tells the application as its position not available
   (amended 2026-12-22) *(gone 2026-12-28: no project chooses that nobody is asked -- the last amendment below)*. What is given at a city's or a country's level is
   coarsened (4), and says neither its source nor its age.
3. **The lookup** is the Geolocation API's JSON, which beaconDB (Ichnaea's)
   and Google speak alike, posted over `atomos-https` to the one service
   the project chose. A wireless request carries `considerIp: false`, no
   fallback, and per access point its address, signal and age alone, 2 to
   12 of them, each address once at its strongest; one with a hidden name,
   `_nomap` or `_optout` anywhere in its name, the locally administered or
   a group address, a mobile hotspot's hint, or older than 120 s never
   leaves. An address request carries `considerIp: true` and nothing else.
   A failure is said with the service's host alone -- never the address,
   which carries Google's key, nor what was sent.
4. **Coarsening, Android's `LocationFudger`**: an approximate grant is
   given the position offset by a draw of the machine's own and snapped to
   a 2 km grid (city) or 20 km (country), its radius the source's rounded
   up to the grid and widened to cover the truth within three deviations --
   so that neither the source's accuracy nor a new lookup of the same cell
   is told an application. The offset is one per machine, moves as
   an AR(1) process at 3 % an hour, and is kept on the disk
   (`/var/lib/atomos-location/offset`, mode 0600): a service started anew
   every idle minute with a fresh draw would hand an application the
   averaging attack it is meant to stop (measurement 0147).
   **Amended 2026-12-22** (block antimeridian; accepted by the
   coordinator as an implementation detail): the grid is Android's in
   size, not in geometry, and the construction is now atomos's own.
   Android snaps to multiples of the grid in degrees, which divide neither
   the half circle of latitude nor a parallel's circle, so a point snapped
   past the antimeridian or a pole lands on no point of the grid (stage
   2's property test found two). Special-casing the last column of each
   parallel and the polar rows would be a second construction beside the
   first; instead one construction holds everywhere: a whole number of
   rows from the equator to each pole and of columns round each row's
   parallel, each at least the grid along its meridian and its parallel,
   the poles single points. That moves every grid point on Earth (a row
   is 2000.3 m high on the city grid, not 2000 m). The offset is a step
   along the great circle, and the radius covers the cell to its farthest
   corner on the sphere. The grid sizes, the offset's process and the
   radius rule are unchanged. The privacy argument therefore rests no
   longer on Android's publication but on measurement 0147's rerun on
   this construction, whose answer holds, and on the proofs and property
   tests of `atomos-location`'s coarsening: every answer on the grid, the
   radius covering the truth within three deviations everywhere on the
   sphere, the antimeridian's two spellings one answer.
5. **The configuration**, decision 0100's way:
   - `location.lookup` in the project, a choice where a machine has a
     desktop -- `beacondb`, recommended, `google`, or `none` *(gone 2026-12-28: no project chooses that nobody is asked -- the last amendment below)* --
     refused where none has. `google` needs `location.key`, a `vault:` reference,
     and warns `location-on-google-maps-only`; a key is refused for any
     other service.
   - `sites[].position` and `sites[].rooms[]` with their own `position`,
     each `latitude`, `longitude` and `radius` (a distance, at most
     1000 km); a machine's `room`, which its site names: the project's
     data, for managing its machines -- the fleet, the risk analysis,
     physical security -- and never assembled into a machine's
     configuration (amended 2026-12-22).
   - The build will write `/etc/atomos/location`: the service and its
     address, and the units that may call -- nothing of where the project
     says the machine stands, which the service refuses as an unknown
     line -- M12.65.
   - A machine's resolver passes the host of the lookup the project chose,
     and no other's, whatever a threat feed lists (decision 0089).

## Alternatives

- **GeoClue**, configured: its agent model trusts the application's word,
  its approximate level is rounded, not offset, and it sends access points
  for every grant. Patching it is a fork of a C service atomos would own.
- **A per-application offset** (research §3.1): an application that asks
  under two names averages two independent offsets; one machine-wide offset
  gives every application the same error, which no number of names
  averages away.
- **S2 cells** (Chromium): their equal-area hierarchy of cells is not
  needed -- one level per grant, snapped beneath a slow offset, is what
  the averaging attack asks for -- and a hierarchy of cube faces would
  bring a second construction and its own proofs. The grid of point 4
  (amended 2026-12-22) is the least change that makes Android's sizes and
  offset hold everywhere on the sphere.
- **The room's or site's position, and the timezone's, as sources** (as
  built first, ranked between the wireless fix and the address): they say
  where the project meant a machine to stand, not where it is -- a laptop
  that left its site was placed there, and an application was told a place
  the machine was not. Dropped by the owner, 2026-12-22 (the amendment
  below); with them lapse the question whether the address should come
  before the zone for an approximate grant, and Q-L1's two remedies: a
  site counted only while the machine is on one of its site's networks,
  and a machine marked portable in the project.
- **The socket's group alone**: the portal, the shell and every native
  application of the person share the person's groups, so the socket's
  mode cannot tell them apart; rulebook R22.35 asks for the pidfd's
  judgment. Within one user even that is a hurdle rather than a boundary
  (decision 0216): an unconfined process of the person can move itself
  into the portal's unit. The boundary between an application and the
  service is its confinement, which keeps it from the socket.
- **A failed lookup held like an answer**, for the hour: a laptop that
  wakes before its network would know nothing for an hour.
- **The approximate grant given the wireless fix where one holds**, as
  built first: no access point leaves for it, but the fix's arrival tells
  the application when another's precise lookup was made.
- **R22.35's whole check for the portal and the shell**: the rule asks
  for a caller's unit "not transient, its fragment under /usr" too. For a
  person's units, a system service cannot verify either: the unit file and
  its drop-ins are the person's service manager's and the person's home's
  (`~/.config/systemd/user`), and the person's manager, which knows whether
  a unit is transient, is the person's own process. The service departs
  from the rule there and judges what it can (decision 0216); the
  system units M22.2 judges, the keyring's callers, are read from the
  system's manager and keep the rule whole.
- **A lookup asked again by its age alone** (a minute for the access
  points, ten for the address, as built first): a map open all day would
  send the same neighbourhood some 1,400 times, at Google's price per
  call or as load on beaconDB's volunteers.

## Consequences

- The true position, the access points and the key are in one process with
  no capability, that ends when nobody asks. A compromised portal learns
  what its own sessions are granted -- it is the one that grants them --
  and no application learns more than its grant.
- Until the Network Manager streams its scans (M21.31), nothing feeds the
  service the access points: every grant is given the address's lookup,
  or nothing where the project chose `none` (M12.66) *(gone 2026-12-28: no project chooses that nobody is asked -- the last amendment below)*.
- An approximate grant on a machine whose project chose a lookup service
  asks the address of it: the machine's public address and the time of
  use reach that service, once an hour at most while the address's answer
  holds -- the cost of a measured position where the site's would have
  asked nobody. A project that wants nothing asked chooses `none`, and its
  desktops then know no position *(gone 2026-12-28: no project chooses that nobody is asked -- the last amendment below)*.
- Until the portal's front end serves `org.freedesktop.portal.Location`
  (M12.67), nothing calls the service on a machine; until the desktop
  module puts it into an image (M12.65), no image carries it. Its tests
  run it on a socket of their own, and systemd's `varlinkctl` is the
  oracle of its interface.
- Reversing it is removing a crate that nothing but the portal and the
  shell will call.

## Amendment (2026-12-22, the owner by voice): the site is never a source

**What changed.** A site's position in the project, and its rooms', are
internal: for managing the project's machines -- fleet management, the
risk analysis, physical security -- and never a source of the location
service that applications see, through the portal. What an application is
told comes from real positioning alone -- in the owner's words "Wi-Fi,
GPS/GNSS, cell, IP as last resort" -- each source under the consent and
privacy rules above (P-2); of those, atomos builds the access points
around and the public address. The site's timezone goes with the site:
the block that carried the decision out derived this (the owner named the
site), as the timezone's position is the site's data too, and no
measurement either.

**Why.** A site's position says where the project meant a machine to
stand, not where it is. A laptop that left its office was told to every
application it asked as being at its office -- a wrong answer given with
the authority of a measured one, which a map, a browser's
`navigator.geolocation` or an emergency call would trust. Q-L1 asked how
to repair that -- count the site only while the machine is on one of the
site's networks, or mark a machine portable -- and each repair would have
been a heuristic that is wrong at its edges (a VPN to the office, a
"stationary" machine that is moved). The owner dissolved the question at
its root: a position an application is given is measured, or there is
none.

**What follows.**

- `ranking::Source` is `wireless` or `address`; `Known` carries no site and
  no zone; the interface's `Source` type is the same two words.
- `/etc/atomos/location` has no `site` and no `zone` line, and the service
  refuses a file that has one as any unknown line; the fuzz target
  `read_location_settings` holds that no file with one reads.
- A machine's assembled configuration carries no position; the project's
  `sites[].position` and `rooms[].position` are read and checked as before
  and stay the project's, for the management that M12.68 and the risk
  analysis build on. `atomos-config`'s position of a timezone from
  `zone1970.tab`, which only this source used, is removed.
- A machine whose project writes a site's position and chose
  `location.lookup: none` answers every `Watch` with the new error
  `NoSource` at once, never holding the session -- the portal's position
  not available, rather than a wait for a position that never comes; and
  none of those sessions is a use (`atomos-location`'s program test
  `settings_without_a_lookup_answer_every_application_at_once_that_no_source_measures`).
  Where a service is chosen and no lookup has found a position yet, a
  session waits, as before. *(gone 2026-12-28: no project chooses that nobody is asked -- the last amendment below)*
- The owner's list of positioning names GNSS and cells beside Wi-Fi and the
  address. Neither is built: P-4 (no GNSS, 2026-12-20) stands until the
  owner lifts it, and no cell modem is supported (an open question for the
  owner, named in the block's report).

## Amended 2026-12-22: the grant is the one permission service's

The owner's permission model ([decision 0274](0274-one-permission-model-one-store-two-ways-to-grant.md))
puts the location under one decision for every resource. The grant a
`Watch` is served by is the permission service's decision for the
application the portal tells, never a grant the caller names alone. On a
machine with persons the person at it alone allows the location, and no
project grants it to an app or a service (the owner, 2026-12-22, ~22:29);
on a machine without a person, a service of the image the project grants
the location calls the service for itself, judged by its system unit
(R22.35 whole) and granted by the project's table alone. `Uses()` is told to the permission service,
whose feed the top bar and the privacy pages read for every resource
alike (roadmap M22.175).

## Amended 2026-12-27 by 0413: the time zone follower is a use the person grants

[Decision 0413](0413-the-person-s-language-region-and-keyboard-the-machine-s-time-zone-an-english-command-line.md)
point 5 (the owner's D-20261227-1555-3, a zone "either dynamic or fixed";
the coordinator's D-20261227-1627-4) adds one client of this service: on a
machine whose zone is `automatic`, the settings daemon follows the
machine's place to set its time zone. It asks for the approximate position,
from the public address alone; the access points nearby leave the machine
only for an application a person allowed the exact place
(D-20261227-1627-4: P-2 and this record stand). The follower is a use of
the person's place like an application's: it runs only while a person
signed in at the machine has allowed "time zone from my place" through the
permission service (the amendment above: on a machine with persons the
person at it alone allows the location; no project grants it), the grant
withdrawable on Privacy & Security, its use shown by the location
indicator as any other. Without a grant the zone stays as last set.
`automatic` is refused where the image has no desktop session. The old reason, kept: this record served
applications alone, and no part of atomos set the zone from the place.

## Amended 2026-12-28: no project chooses that nobody is asked

The owner, voice 2026-12-22 ~22:31 (D-20261222-2231): a project never sets
or presupposes a person's privacy, and no key of the project file is one
for a person's camera, microphone, location or screen. `location.lookup:
none` answered every application of every person of the project's
desktops that no position was available, whatever the person allowed: a
refusal for everybody, the project's. It is refused at its line, saying
the decision and to write `beacondb` or `google` (`atomos-config`'s
`schema::location::NONE_REMOVED`; the block privacykeys, roadmap M22.237).
Which application has the position is the person's alone, through the one
permission service, and the settings the build writes (M12.65) always
name the chosen service.

What follows, built in the same block: `/etc/atomos/location` always
names the service -- a file without `service` and `url` is refused,
saying why (`atomos_location::settings::Error::Unlooked`; the fuzz target
`read_location_settings` holds that none reads) --, and the service's
answer `NoSource`, its error in the interface and its refusals' journal
lines are gone: a session waits until a lookup finds a position, as it
always did where a service was chosen. Every passage above that names
`none` or `NoSource` as live is marked so.
