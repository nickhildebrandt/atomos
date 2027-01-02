# 0107 -- The Clocks count time with jiff, over the system's tz database

**Date:** 2026-12-18 · **Status:** accepted 2026-12-25 (the coordinator, on the
review of M0.129: built, a detail of the implementation); before: proposed (the block's: the port of GNOME
Clocks 51.0, within the owner's decision of 2026-12-18 that the GNOME desktop
is rewritten in Rust); amended 2026-12-25 (below: atomos's one time home,
roadmap M3.239), its acceptance of the amendment asked of the owner as
[Q-700](../QUESTIONS.md); amended 2027-01-01 (below: an instant another
writes, read once, roadmap M3.422) · **Paragraphs:** §3, §4, §5a ·
[porting specification](../desktop/ports/clocks.md)

## Context

GNOME Clocks counts with GLib's `GDateTime` and `GTimeZone`: the instant an
alarm rings, the wall-clock time of every world clock, the zone a place is
in, the offset between two zones at an instant, and the instant an alarm's
record keeps, as ISO 8601 text. Its engine, `atomos-clocks-model`, knows no
GLib (rules R3.1), so it needs those from a Rust library:

- instants, civil dates and times, and the zones of the IANA tz database with
  every transition, so that an alarm at 02:30 on the night daylight saving
  time starts rings at a defined moment, and a place's offset is right on
  both sides of its change;
- a wall-clock time in a gap or a fold resolved as `GDateTime` resolves it,
  so that an alarm rings when upstream's would have;
- RFC 3339 text for the instant a record keeps (the porting specification,
  section 2.4);
- the zones read from the machine's own database: Debian's `tzdata` is
  updated through the year as governments change their clocks, and the
  Clocks must follow the update without a release of their own -- the reason
  §3 links Debian's libraries rather than carrying copies.

## Decision

**`jiff` 1.1.1, its default features off and `std`, `tz-system` and
`tzdb-zoneinfo` on**: the zones are read from `/usr/share/zoneinfo`, the
`TZif` files of Debian's `tzdata`, and no copy of the database is compiled
in (`tzdb-bundle-always` and `tzdb-bundle-platform` stay off).

1. **One library for every time of the engine.** `Timestamp` is an instant,
   `ZonedDateTime` an instant in a zone, `civil::Date` and `civil::Time` the
   wall clock, `tz::TimeZone` a zone with its transitions, `SignedDuration`
   a span. jiff 1.0 renamed 0.2's `Zoned` to `ZonedDateTime`; the engine's
   signatures use the new name. They are re-exported once at the crate's
   root, so that the program names the very types the engine was built
   against.
2. **Gaps and folds as GLib resolves them.** An alarm's wall-clock time is
   made an instant with `Disambiguation::Compatible`: a time a change to
   summer time skips is moved forward by the gap, a time a change back
   repeats is its first occurrence -- `GDateTime`'s answer, held by the
   alarm's rows in Berlin, New York, Lord Howe Island (a half-hour change)
   and the Chatham Islands (+12:45).
3. **Held to the database's own reader.** An oracle test asks `zdump(8)` for
   every transition of 2026 and 2027 of every zone the table of places names
   (decision 0108) and holds jiff's offset at each to zdump's, and every
   transition jiff finds to one zdump prints.
4. **Pure Rust, permissively licensed.** jiff is MIT or Unlicense, depends on
   nothing for these features but `jiff-core` and `jiff-static`, and is
   widely used and actively maintained by the author of `regex`.

## Consequences

- An image that runs the Clocks carries `tzdata`, which every Debian system
  installs; a zone it lacks is said by its name
  (`atomos_places::UnknownZone`, decision 0206).
- The engine reads no clock: the program hands it the instant, the zone and
  the time since boot, which makes every test deterministic.
- Dropping jiff would change every public signature of the engine that
  carries a time: its types are the engine's vocabulary.

## Alternatives

- **`chrono` with `chrono-tz`**: `chrono-tz` compiles its own copy of the tz
  database into the program, which a Debian update of `tzdata` does not
  reach -- the copy §3 forbids for C libraries, for data that changes more
  often than most libraries. `chrono`'s own `Local` reads only the local
  zone.
- **`time`**: no IANA zones at all, only fixed offsets.
- **`tz-rs` with a date library beside it**: reads `TZif`, but leaves the
  civil arithmetic, the disambiguation and RFC 3339 to a second library.
- **GLib's `GDateTime` through `glib`**: the engine is GLib-free by rule
  (R3.1), so that it is tested and fuzzed without GLib.
- **A reader of `TZif` of our own**: jiff's is maintained, tested against
  the database's own tests and widely used; §4 takes it.

## Amendment of 2026-12-25: atomos's one time home

The decision chose jiff for the Clocks' engine; by 2026-12-25 jiff was a
dependency of seventeen crates, and the civil calendar -- Howard Hinnant's
days-from-civil and civil-from-days, a table of month lengths and the rules
of leap years -- was written by hand in fourteen more files of twelve crates
(the weather review's finding 8; archreview-r1 A13, r3, r64 R64-13): the
HTTPS client's HTTP date and its public `days_since_1970`, the threat
feeds', the forecasts' and the CI's release provenance, the vault's
administrator days, the NTP library's leap-second months, the manual's
`security.txt` expiry, the archive manager's clock, the sound recorder's
and the text editor's ages of a file, and three of the configuration's
tests -- and, found by the review of the block that amended this, four
month tables more: the configuration's backup moment, the conformance
check's debt days, the bill of materials' RFC 3339 dates and the QEMU
machine's clock.

**jiff is atomos's one time home** (§5a: one implementation, never a copy).
Every civil date, every count of days between dates or since 1970, every
moment turned into its date and back, is jiff's -- `civil::Date`,
`civil::DateTime`, `Timestamp`, and `tz::Offset::UTC`, which needs no time
zone database -- and no crate of atomos writes calendar arithmetic of its
own. A reader of a format that writes a date (an HTTP date, a STIX
timestamp, MET Norway's moments, a month in a file's name) reads its fields
by its own grammar and hands them to jiff; it counts no day itself. A
test may keep an oracle of its own that counts a day at a time, which is
no copy of the algorithm it holds the code to.

- **Why jiff and no time crate of atomos's:** a leaf of atomos's own would
  be the same arithmetic again, owned by nobody upstream; jiff is the
  calendar the Clocks already trust (§4's criteria above), pure Rust, and
  needs no feature beyond those this decision enables -- `std` for its
  types, the tz features unused by a crate that names no zone. What it
  costs a program is measured, below. `atomos-syscall`, the other home the brief
  named, is the kernel's interface (§5) and holds no calendar.
- **Where it cannot go:** nowhere today. Every crate that counted a day
  by hand links jiff now, and the direction table (§5) names it in each
  row that lists a crate's libraries. `atomos-engine`'s `moment` and
  `atomos-ci`'s hardware record keep their hand copies until the blocks
  that own those files move them (02-enginemoment's handed rewrite of
  `moment.rs`, 02-sharedleaves' item 4), which build on this home.
  *Noted 2026-12-28 (block civildays, roadmap M0.578):* both have moved,
  and with them the RAR reader's times, the CI's whole seconds and the
  Kubernetes Lease's `MicroTime`; no crate counts a day by hand. Two
  differences stay, each needed: `atomos-engine`'s `moment` writes a
  moment past 9999 by whole 400-year periods (`PERIOD`, 146,097 days) and
  a fifth digit of its year, since a `SystemTime` holds it and jiff's
  calendar ends with 9999, and clamping would write another moment; and
  `atomos-textdomain`'s first-weekday test keeps `days_from_civil` inside
  `#[cfg(test)]` as its independent oracle, which this amendment allows.
  *Noted 2026-12-30 (block onecalendar, roadmap M3.376):* the calendars
  written by hand since -- the trusted lists' writer of instants by
  400-year periods, the vault's day of a moment, the CI's days of commits
  and of today, the backup's, the threat feeds', the HTTP dates' and the
  forecasts' seconds of a date and time, the FAT stamps' month table, the
  test kit's days of a listing -- count by jiff now; the trusted lists
  write an instant beyond the four-digit years as its count, which no
  reader takes for a date, and the vault's day of a moment beyond them is
  before or after every day of the calendar (the coordinator's ruling of
  2026-12-30). jiff so enters PID 1, `atomos-init`, through `atomos-fat`,
  at no cost measured: its release build is 903,584 bytes against the
  base's 903,600 (build5, 2026-12-30). The textdomain oracle counts a year
  and a month at a time instead of Hinnant's algorithm. One difference
  stays, the engine's `moment`, and it is the one place the rule
  C-CALENDAR-1 (CONTRIBUTING §4, "One calendar, jiff's") declares; that
  rule finds the next calendar written by hand.
- **The HTTP date** is read once, in `atomos-http` since 2026-12-28 (in
  `atomos-https`, then `atomos-http-agent`, before; roadmap M3.326,
  decision 0385's amendment) -- `http_date`, all three forms of RFC 9110
  section 5.6.7, and `imf_fixdate`, the one form a sender must write,
  which `atomos-scan` reads a `Last-Modified` with, decision 0147 -- and
  written there by jiff's own printer of the IMF-fixdate
  (`imf_fixdate_written`); jiff's RFC 2822 reader, which took numeric
  offsets an HTTP date never has, reads none.
- **Dates are counted as dates:** a reader that turns a date into seconds
  since 1970 counts the days between it and 1970-01-01 (`Date - Date`),
  or a date and time the seconds from 1970-01-01T00:00
  (`civil::DateTime::duration_since`), never through an instant, since
  jiff's last instant, 9999-12-30T22:00Z, ends a day before its calendar
  so that every offset holds it, and 9999-12-31 is a date every reader
  here takes.
- **What changed at the edges:** where a moment is made an instant -- a
  release's provenance, the archive manager's clock -- one past jiff's
  last is held there or is none, where the hand copies wrote a five-digit
  year no reader takes; a `security.txt` expiry past 9999 is held at its
  last day; `atomos_ntp::time::last_day_of_a_month` is no `const fn`,
  since jiff's calendar is not.
- **What it costs, measured** (2026-12-25, release builds of the
  workspace's profile on a build VM, base develop 46b25c9926 against the
  amended tree; symbols attributed by an unstripped build of the same):
  `atomos-dyndns` 1,675,400 to 1,689,216 bytes (+13.5 KiB, no jiff
  symbol linked: its gain is the bounded body read); `atomos-location`
  1,253,504 to 1,265,080 (+11.3 KiB, no jiff); `atomos-time`, which
  linked jiff before, 1,096,080 to 1,095,000 (-1.1 KiB); `atomos-node`,
  which reads one HTTP date (a `Retry-After`), 1,031,448 to 1,264,952
  (+228 KiB: 109 KiB of jiff's own symbols -- `Date - Date`'s span
  arithmetic and `Offset::UTC`'s conversion of an instant -- and its
  tables, the bounded read's 13 KiB the rest). Each is below 300 KiB, the
  bound set for a program that needs one HTTP date, so no reading of
  its own is kept for one.
- **No wrapper of its own:** a caller that has a date from another library
  (GLib's `ymd`, the sound recorder's and the text editor's ages) makes it
  a jiff `Date` where it uses it and subtracts; no function of atomos's
  stands between it and jiff.

## Amendment of 2027-01-01: an instant another writes, read once

By 2027-01-01 eight crates read a date-time another program writes by
jiff's own parser of RFC 3339 (finding norms-r14-8; the coordinator's
ruling std-1 (a) of 2026-12-30): the scanner's feeds, the CycloneDX and
OpenVEX readers, the ACME client's instants and renewal window, the
watch's crates.io `pubtime`, the CI's cargo-mutants `end_time`, the
repository's rules' `date-time` format and jq's `fromdateiso8601`.
jiff's parser takes forms RFC 3339's grammar does not -- a space for `T`,
an offset of the hour alone (`+01`), without its colon or of 24 hours, a
leap second in any minute -- and refuses the end of 9999, which
producers write for "never" (`9999-12-31T23:59:59Z`), being past jiff's
last instant.

**One reader of a date-time another writes, `atomos-timestamp`**: a leaf
on jiff and thiserror, which reads RFC 3339's date-time (section 5.6) by
its grammar and RFC 9557's suffix after it, and hands the fields to jiff's
calendar, as the amendment of 2026-12-25 has every reader of a format
do. The eight read through it; jq keeps jq 1.7.1's answer for every
date-time jq reads, a leap second the next second, and its other
differences from jq are its `ATTRIBUTION.md`'s.

- **Dates counted as dates:** the instant is the written date and time's
  span since 1970-01-01T00:00 on jiff's civil calendar, less the offset, so the end of
  9999 reads as it is written, as seconds and as a `SystemTime`; where a
  caller asks for jiff's `Timestamp`, an instant past jiff's last is held
  at it, as the amendment of 2026-12-25 holds one, and a day past jiff's
  last date at that date.
- **A fraction past the nanosecond** is truncated, the instant being the
  last nanosecond at or before the one written; RFC 3339 bounds no
  fraction.
- **A leap second** is taken only in the last minute of a month's last
  day in UTC (RFC 3339 section 5.7) and read as the last nanosecond of the
  second before it, so that it orders between its neighbours.
- **RFC 9557's critical flag is acted on** (sections 3.3 and 3.4): an
  elective time zone or tag is passed over, the offset deciding the
  instant; a critical time zone is looked up in the machine's tz database
  (this decision's `tz-system`) and refused where it is not there or its
  offset at the instant, to the nearest minute, is not the offset written
  (RFC 3339 writes an offset to the minute alone, and a zone's local mean
  time has seconds), `Z` and `-00:00` writing none; a critical calendar other than the Gregorian, a critical
  key atomos does not act on, a key written again with another value, and
  an experimental key are refused. A program whose confinement hides the
  tz database refuses a critical zone as one it does not hold.
- **What stays on jiff's parser:** a reader of what atomos itself writes
  -- the Clocks' records, the CI's snapshot stamp and sanitizer record --
  and the recipe's moment, taken only where jiff writes it back the same;
  and a date alone, RFC 3339's `full-date`.
