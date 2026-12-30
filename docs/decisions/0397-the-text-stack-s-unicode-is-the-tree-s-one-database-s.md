# 0397 -- The text stack's Unicode is the tree's one database's, and one bidirectional algorithm

**Date:** 2026-12-26 · **Status:** accepted by the coordinator on
2026-12-27 as a detail of means (the ruling on the review of the block
uiunicode, option (a): verification in place of feeding, on the condition
that the check is total), by the block uiunicode (roadmap M22.478), whose
brief's forms it departs from where the Alternatives say · **Amends:**
[0393](0393-atomos-s-own-user-interface-library-replaces-gtk-libadwaita-and-glib.md)
point 9 ("segmentation by ICU4X on tables generated from the tree's one
Unicode version"): the libraries' own tables, held to the tree's one
database over every code point, in place of tables generated for them ·
**Overtaken in part by:** the owner's D-20261227-1953 (2026-12-27 19:53):
ICU4X's crates and unicode-bidi are not taken; they stand until
03-owntexttables (M22.767, by 2027-03-26) ·
**Builds on:** [0205](0205-the-central-search-s-names-index.md) (one Unicode
version for the tree, 18.0), [0108](0108-the-clocks-places-are-libgweather-s.md)
(`unicode-normalization` over `icu_normalizer`) · **Paragraphs:** §4, §6b ·
**Requirements:** REQ-TEXT-1, REQ-TEXT-2, REQ-TEXT-3

## Context

The user interface library's text (decision 0393, point 9) stands on three
libraries that carry Unicode tables of their own: ICU4X 2.4 (segmentation
and properties), harfrust 0.16.2 (shaping) and unicode-bidi 0.3.18 (the
bidirectional algorithm, UAX #9). Decision 0205 binds one version of Unicode
for the whole tree, 18.0.0, the version of the Unicode Character Database
`atomos-terminal-text` carries and its width table is generated from. The
study (uikit, text §1.5) read harfrust's tables as tracking HarfBuzz
15.2's, ICU4X's segmenter data as Unicode 17's and unicode-bidi's tables as
Unicode 16's, and
proposed generating every table from the tree's database and handing it to
each library: to ICU4X as a data provider, to unicode-bidi as its
`BidiDataSource`, to harfrust through a patch or a copy.

Measured on 2026-12-26 at the versions the plan takes:

- **ICU4X 2.4's compiled data is Unicode 18.0.0's** (`icu_properties_data`
  and `icu_segmenter_data`, both `unicode_tag` "18.0.0"); the study's
  figures were of an earlier data version.
- **harfrust 0.16.2's tables are Unicode 18.0.0's**, every one of them: its
  general table (`ucd_table.rs`, "Unicode 18.0.0"), its emoji table (the
  very `emoji-data.txt` the tree holds) and its shapers' Indic, USE and
  Arabic tables (each made from the 18.0.0 files, with HarfBuzz's own
  additions).
- **unicode-bidi 0.3.18's tables are Unicode 16.0.0's** (`UNICODE_VERSION`).
- An ICU4X data provider of atomos's own is written against ICU4X's
  `provider` modules, which ICU4X marks unstable (they change in minor
  releases), and baked data compiles `unsafe` blocks into the crate that
  holds it, which atomos-text, `forbid(unsafe_code)`, cannot. ICU4X's blob
  provider needs neither, but its blob is made by `icu4x-datagen` from
  ICU4C's exported data, not from the database's files: a blob of the
  tree's database is ICU4C's exporter taken in as a second generator, or
  ICU4X's data structures written by atomos against the same unstable
  modules -- and a file every image carries and every start reads. The
  segmenters' data is not a table of properties alone but state machines
  compiled from UAX #14 and #29's rules; only their symbol tables derive
  from the database, and a new version of Unicode brings new rules with
  it, so data of a newer version under an older library's rules is itself
  two versions in one.
- harfrust's feature `icu` takes its general properties from ICU4X instead
  of its own table: its suite of 7,497 tests passes alike with it and
  without (atomos-build2, 2026-12-26), but it brings `icu_normalizer`, a
  second normaliser beside `unicode-normalization` (decision 0108), and it
  leaves the shapers' own tables as they are.

## Decision

1. **One database, the tree's, and one generator.** The files of the
   Unicode Character Database every property of the text stack is read
   from are held where the width table's are
   (`crates/atomos-terminal-text/data/character-database/`, each to its
   SHA-256), and the width table's generator
   (`atomos_conformance::character_database`) makes of them a second table,
   `crates/atomos-text/tests/fixtures/character-database/properties.tsv`:
   General_Category, Script, Script_Extensions, Line_Break,
   Grapheme_Cluster_Break, Word_Break, Sentence_Break, East_Asian_Width,
   Indic_Conjunct_Break, Bidi_Class, Bidi_Paired_Bracket and its type,
   Bidi_Mirroring_Glyph, Joining_Type, Joining_Group,
   Indic_Syllabic_Category, Vertical_Orientation, Canonical_Combining_Class,
   the six properties of emoji, XID_Start and XID_Continue, every code
   point's value by its short name; and each character's normal forms C
   and D, from the first part of `NormalizationTest.txt`, Unicode's own
   list of every character a normal form changes. The lint stage's rule
   C-UNICODE-1 holds it to the files byte for byte, as it holds the width
   table.
2. **Each library keeps its own tables, and every property it reads is
   held to the database over every code point** -- never a sample (the
   coordinator's condition, 2026-12-27). `atomos-text`'s tests compare
   with that table, over the whole code space: every property ICU4X's
   compiled data gives (through `icu_properties`, which the segmenters'
   data is made with in the same run) and its combining classes; the
   bidirectional data source below; unicode-normalization's combining
   classes, canonical decompositions and normal forms C and D; harfrust's
   scripts, combining classes, decompositions and compositions; and
   unicode-ident's XID_Start and XID_Continue, by which the procedural
   macros beneath the stack read an identifier. A library of another
   version fails them the day it is taken in. **A new dependency with
   tables of its own is refused until it is in that comparison:** every
   package `atomos-text` is built or tested with, everything beneath it in
   the lock, is a row of `ci/unicode-libraries.tsv`, with tables or
   without, and a library with tables names the tests that hold them; the
   deps stage's rule C-UNICODE-2 refuses a package without its row and a
   row whose tests are not there. A library whose tables no interface
   lets a test reach all of is a development dependency alone, which the
   rule holds too: harfrust, whose general categories, mirrors, emoji,
   vertical orientation and shapers' categories are private, until the
   shaping block (02-uishaping) reaches them. No provider of atomos's own, no patch of harfrust and no
   copy of its tables: each is the same version already, and each would
   add code against an unstable interface or a fork without changing a
   value. harfrust is built without `icu`, so no second normaliser enters
   the tree. When the tree moves to a new version of Unicode, the libraries
   move with it, rules and data together, or the move waits for them.
3. **One bidirectional algorithm** (design R27): unicode-bidi, built
   without its own table of classes, so that it runs only on a data source
   it is given, and one source, `atomos_text::bidirectional::Properties`:
   the Bidi_Class and the paired brackets of the tree's version from
   ICU4X's compiled data -- the crate's compiled-in pairs, of Unicode 16,
   answer only a source that gives none -- a bracket compared in its
   canonical form (rule BD16) through `unicode-normalization`. ICU4X's own
   glue to unicode-bidi (`icu_properties`' feature `unicode_bidi`), a
   source of the classes alone whose pairs would be unicode-bidi's of
   Unicode 16, is not turned on, and C-UNICODE-2 refuses it; the classes
   are mapped here. The terminal's emulator of decision 0393 will run the
   same algorithm on the same source, and no second implementation is
   taken in (REQ-TEXT-3, owed by the queued block 06-termemulator2 and met
   when the Console leaves VTE, roadmap M22.593). Until then the console's
   VTE runs fribidi beneath it: the second algorithm that leaves the tree
   with VTE, which this block could not change.
4. **The dependencies.** `icu_properties` 2.4 (with its compiled data,
   without its glue to `unicode-bidi`) and `unicode-bidi` 0.3.18 are
   direct dependencies of `atomos-text`; `harfrust` 0.16.2 and
   `unicode-ident` 1 are development dependencies of it, harfrust until
   the shaping block takes it in as the shaper. ICU4X's segmenter
   (`icu_segmenter`) and its locale identifiers (`icu_locale_core`, beneath
   `icu_properties` already) are the segmentation block's to take in on
   the same terms, its data in the same total comparison and its row in
   the list; their decision paragraphs are written by the queued block
   02-uilinebreak, whose brief says so. `icu_plurals` is not taken in.

## Alternatives

- **Tables generated from the tree's database and handed to each library**
  (0393 point 9's words, and the brief's form): the aim, one Unicode
  version in the tree, is met by the total comparison; feeding would add
  ICU4X's unstable modules or `unsafe`, too high a price (the
  coordinator, 2026-12-27).
- **An ICU4X data provider of atomos's own, generated from the database**
  (the brief's form): writes against ICU4X's unstable provider modules,
  needs `unsafe` for baked data or builds every table at each start, and
  for the segmenters can generate only their symbol tables, under rules of
  the library's version; it changes no value today.
- **A patch of harfrust taking atomos's tables, or a copy regenerated from
  the database**: its shapers' tables fold HarfBuzz's own additions into
  their categories, so a copy is HarfBuzz's generators ported and kept; a
  patch is a fork. Both change no value today.
- **harfrust with `icu`**: one table of the general properties fewer in the
  program, against a second normaliser in the tree (0108) and a measured
  slower run of its shaping suite (1.78 s against 0.45 s, once each, no
  measurement of speed).
- **unicode-bidi with its own tables**: Unicode 16's, against 0205.
- **A spot test of each property, as a property test over the code
  points** (the brief's tests): a sample of what the comparison over every
  code point holds whole, and the coordinator's condition is a total
  check; the generator itself is property-tested in
  `atomos-conformance` (a property's lines over its default, any order).
- **The table's regeneration checked in the deps stage** (the brief's):
  the lint stage's rule C-UNICODE-1 holds it on every change already,
  earlier and with the width table's.
- **A bidirectional algorithm of the terminal's own** (06-termemulator2's
  "a Rust UBA instead of fribidi"): two implementations, against R27.

## Consequences

- The tree holds one Unicode Character Database; a new version of Unicode
  is its files taken in by `cargo xtask unicode`, the tables written again
  by `cargo xtask ci --fix`, and the libraries moved to the same version
  until `atomos-text`'s tests pass.
- `zerovec` 0.11.9, beneath ICU4X, carries 236 lines with `unsafe` (116
  blocks, 54 functions, 61 implementations, 5 traits) and one advisory of
  2024 (RUSTSEC-2024-0347, patched long before the version locked); ICU4X's
  compiled data adds two `unsafe` constructors per table it holds
  (`from_parts_unstable_unchecked_v1`, `from_bytes_unchecked`). Design §3.3
  puts the figure to the owner beside the alternative it names, UAX #14 and
  #29 of atomos's own on the same database.
- Indic_Positional_Category, which the study listed, is read by no library
  through an interface atomos holds (ICU4X has none; harfrust folds it into
  its shapers' private tables), so no table of it is made: the shaping
  block (02-uishaping) holds harfrust's private tables, those of
  Indic_Positional_Category among them, before harfrust is built into a
  program.
- The comparison's reach is the text stack: the packages `atomos-text` is
  built or tested with. Other crates of the tree with tables of Unicode of
  their own -- regex-syntax beneath `regex` (its tables of Unicode 16.0.0,
  in `atomos-secret-patterns`, `atomos-conformance` and the manual's
  build), unicase beneath pulldown-cmark, pest's beneath handlebars -- are
  outside it, said here for the coordinator.
- `NormalizationTest.txt` is held byte for byte, as Unicode releases it
  and as its SHA-256 pins it; its comments show each normal form in the
  characters it is of, so the language rule reads it as it reads the
  other upstream files kept so (CONTRIBUTING §1, C-LANGUAGE-1).
