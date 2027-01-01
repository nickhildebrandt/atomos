# 0108 -- The Clocks' places are libgweather's, compiled into a table, folded with `unicode-normalization`

**Date:** 2026-12-18 · **Status:** amended; accepted 2026-12-25 (the coordinator, on the
review of M0.129: built, a detail of the implementation); before: proposed (the block's: the port of GNOME
Clocks 51.0, within the owner's decision of 2026-12-18 that the GNOME
desktop is rewritten in Rust); amended by 0205, and 2026-12-31 by 0459
(point 4: names taken into an atomos domain at build) · **Paragraphs:** §3, §4, §11
· [porting specification](../desktop/ports/clocks.md), section 2.6 ·
**Amended by:** [0205](0205-the-central-search-s-names-index.md);
[0459](0459-atomos-s-messages-po-and-gettext-s-syntax-kept-cldr-s-plural-categories.md) (2026-12-31: point 4's run-time domain
replaced by an atomos domain taken in at build)

## Context

GNOME Clocks finds a world clock's place in libgweather 4: a C library of
GObjects that reads its database, `Locations.xml` -- 9 regions, 245
countries, 254 states, 4,348 cities, 4,009 weather stations and 2 named time
zones -- and translates its names through a catalogue domain of its own,
`libgweather-4.0-locations`. Upstream kept each world clock as GWeather's
serialised location, matched loosely when read back (issues 288, 329); its
search took the first twelve cities in the database's order (issue 146) and
folded only the English name to ASCII (issue 192). libgweather is also a
weather client over the network, which the Clocks do not use (R18.3).

The engine, `atomos-clocks-model`, knows no GLib (R3.1). It needs the places,
their names as libgweather's catalogue knows them, their zones and their
coordinates, an identifier that names one place for good, and a search
that finds "Sao Paulo" and ranks London before Barcelona for "Lon".

## Decision

1. **The places are libgweather's, compiled in as a table.** The model's
   `data/locations.tsv` holds one row per city and named zone of Debian 13's
   `/usr/share/libgweather-4/Locations.xml` (libgweather 4.4.4,
   `libgweather-4-common`): its identifier, kind, English name and message
   context, its state's and country's names and contexts, the country's ISO
   code, its zone (its own `tz-hint`, else its state's, else its country's)
   and its coordinates. The weather stations are left out. The model reads
   it once, borrowing every text from the compiled file (`Table::embedded`);
   its reader, `Table::read`, is fuzzed (`read_places_table`).
2. **A place is named by its identifier**: `<ISO country>/<state>/<name>` or
   `<ISO country>/<name>` in libgweather's English, or libgweather's code for
   a named zone (`@UTC`, `@AoE`). It is readable, stable across releases of
   the table while libgweather keeps the name, and unique: the reader refuses
   a table that gives one twice. The settings keep a world clock as this
   identifier.
3. **The table is libgweather's, held so.** An oracle test reads
   `Locations.xml` with a small reader of its own and holds the committed
   file to what it makes; `ATOMOS_BLESS=1` writes it. libgweather gives two
   cities twice (Evreux in France, Zwolle in the Netherlands), the second
   time with more digits to their coordinates: each is taken once, with the
   more precise. One longitude is wrong in libgweather 4.4.4 -- Sao Bernardo
   do Campo at -565.46 degrees, beyond any longitude -- and is corrected to
   -46.565, the city's 46 degrees 33 minutes west, by a named erratum of the
   test (to be reported upstream).
4. **Names are translated by libgweather's catalogue.** A place's name is
   libgweather's `msgid` and `msgctxt`; the program looks it up in the domain
   `libgweather-4.0-locations`, which `libgweather-4-common` installs for 90
   languages, as libgweather itself does. The file's names are proper names
   spelled as libgweather spells them, so it is on the language check's
   allowlist (`ci/run-all.sh`, §1's allowlist for proper names).

   > **Amended 2026-12-31** by
   > [decision 0459](0459-atomos-s-messages-po-and-gettext-s-syntax-kept-cldr-s-plural-categories.md)
   > point 2 (a foreign catalogue is never read at run time): the names'
   > translations are taken from libgweather's catalogue into an atomos
   > domain at build, by `cargo xtask messages`, by the same context and
   > identifier, and the program looks them up there; it no longer reads
   > the domain `libgweather-4.0-locations` at run time. Built by roadmap
   > M22.820; until then the program reads it as written above.
5. **The search folds with `unicode-normalization` 0.1.26** (default
   features off, `std`): the query and every name are decomposed (NFD),
   their combining marks removed and their case lowered, so that "Sao Paulo"
   and "ZURICH" find what is written with accents. Places are ranked -- the
   name in the reader's language starting with the query, a word of it
   starting with it, containing it; the English name the same three ways;
   the country containing it -- before twelve are taken.

   > **Amended 2026-12-21** (decision 0205):
   > the search no longer folds for itself. It matches by the desktop's one
   > matching, `atomos-matching`: Unicode's compatibility caseless match with
   > its marks removed, every word of the query contained in one name, and
   > within the reader's name, the English name and the country -- in that
   > order -- the match's rank (the name's start, then a word's, then its
   > inside; the shorter name first). `unicode-normalization` is now that
   > crate's dependency, not the model's.

   > **Amended 2026-12-22** (decision 0206; the Weather's F12, gw#285): a
   > city's state is searched too, after its names and its country, so
   > that "Bavaria" finds Munich in the Clocks and the Weather alike; last,
   > so that it never pushes out of the twelve a place the other names find
   > (a German reader's "Island" still finds Iceland's cities first).

## Consequences

- **Amended 2026-12-21** (decision 0206): the table's home is
  `atomos-places` -- the table, its reader, its search and its
  `Coordinates`, with the sun beside them -- which the Clocks and the
  Weather read alike; its reader is fuzzed by `read_places_table`, and its
  `ATTRIBUTION.md` says whose the data is.
- An image that runs the Clocks carries `libgweather-4-common` for the
  names' translations, and nothing of libgweather's library or its network
  client.
- The table is regenerated when Debian's libgweather changes, by the oracle
  test; a place libgweather renames gets a new identifier, and a world clock
  that names the old one is said and left out.
- The data is libgweather's, GPL-2.0-or-later, inside a GPL-3.0-or-later
  crate (decision 0103); `ATTRIBUTION.md` beside the model's manifest says
  so.
- `unicode-normalization` is MIT or Apache-2.0, depends on `tinyvec` alone,
  and is widely used and maintained by the unicode-rs project; dropping it
  means another source of Unicode's decompositions.

## Alternatives

- **libgweather through a binding**: GObject and GLib in the model, against
  R3.1, with a weather client the Clocks do not want; and no maintained Rust
  binding of libgweather 4 exists.
- **Reading `Locations.xml` at run time**: an XML reader in the program, a
  parse of 19,000 elements at every start, and a file whose layout libgweather
  may change under the program; the compiled table costs nothing at start
  and is checked when it is made.
- **GeoNames or CLDR's exemplar cities**: other names than libgweather's
  catalogue translates, so 90 languages of translations would be lost.
- **`icu_normalizer`**: ICU4X's normaliser with its data compiled in, far
  larger for the one decomposition the search needs.
