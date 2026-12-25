# 0107 -- The Clocks count time with jiff, over the system's tz database

**Date:** 2026-12-18 · **Status:** accepted 2026-12-25 (the coordinator, on the
review of M0.129: built, a detail of the implementation); before: proposed (the block's: the port of GNOME
Clocks 51.0, within the owner's decision of 2026-12-18 that the GNOME desktop
is rewritten in Rust) · **Paragraphs:** §3, §4 ·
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
