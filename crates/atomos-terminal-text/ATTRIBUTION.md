# Attribution

The width table this crate compiles in, `src/columns/table.rs`, is generated
from five files of the **Unicode Character Database 18.0.0**, which this
crate carries in `data/character-database/`: `DerivedCoreProperties.txt`,
`DerivedGeneralCategory.txt`, `EastAsianWidth.txt` and
`HangulSyllableType.txt` byte for byte as Unicode publishes them, and
`emoji-data.txt` without the comments after its lines' data, which show each
emoji itself -- its data and every comment line as published. Beside them
are sixteen more of its files, byte for byte as published, from which with
four of the five the properties' table `atomos-text`'s tests read is
generated: `BidiBrackets.txt`, `BidiMirroring.txt`, `DerivedBidiClass.txt`,
`DerivedCombiningClass.txt`, `DerivedJoiningGroup.txt`, `DerivedJoiningType.txt`,
`GraphemeBreakProperty.txt`, `IndicSyllabicCategory.txt`, `LineBreak.txt`,
`NormalizationTest.txt` (its first part, each character's normal forms),
`PropertyValueAliases.txt`, `ScriptExtensions.txt`, `Scripts.txt`,
`SentenceBreakProperty.txt`, `VerticalOrientation.txt` and
`WordBreakProperty.txt`. And six are Unicode's conformance tests of line
breaking, text segmentation and the bidirectional algorithm, byte for byte as
published, which `atomos-text`'s tests run: `LineBreakTest.txt`,
`GraphemeBreakTest.txt`, `WordBreakTest.txt`, `SentenceBreakTest.txt`,
`BidiCharacterTest.txt` and `BidiTest.txt`.
`data/character-database/sources.tsv` records where
Unicode publishes each, its SHA-256 as published, which `cargo xtask build unicode`
checks a fetched file against before it takes it in, and its SHA-256 as held,
to which `tests/sources.rs` holds it. Three more, byte for byte as published,
are read by the tables other crates make of the same database (roadmap
M0.173): `CaseFolding.txt`, from which with `DerivedCoreProperties.txt`
atomos-matching's folding table is made, and `SpecialCasing.txt` and
`UnicodeData.txt`, from which atomos-jinja's table of titlecases is made.

The files are Copyright © 1991-2026 Unicode, Inc., and are used under the
Unicode License v3, whose text is `LICENSES/Unicode-3.0.txt` at the root of
the repository; the table generated from them carries their data, under
the same licence. `src/columns/table.rs` is therefore atomos's code holding
the database's data: its code is under the crate's licence, as its
manifest publishes it and the header says, below, and the data in it under
Unicode-3.0, whose licence and notice are this file and
`LICENSES/Unicode-3.0.txt`, which travel with it.

## Licence

**The crate's code is atomos's own, offered under the MIT licence or the
Apache License, Version 2.0, at the recipient's option** (`MIT OR
Apache-2.0`; the texts are `LICENSES/MIT.txt` and
`LICENSES/Apache-2.0.txt`): it is a shared part the atomos Shell, conveyed
under GPL-2.0-only, links, and the GPL, version 2, takes in MIT, not
Apache-2.0 (the owner's decision D-20261230-0011-4; CONTRIBUTING §11, "A
shared part offered under MIT as well"). Before the offer, every file's
origin was read, file by file (D-20261230-0011-3): every source file is
atomos's own -- `src/columns/table.rs` written by atomos's generator,
`cargo xtask build unicode` -- and the only data of others is the Unicode
Character Database's above, whose licence, Unicode-3.0, the GPL, version 2,
takes in as well. glibc's width table, which `tests/glibc.rs` compares the
columns with, is read from the machine at the test's run and carried
nowhere.

    Copyright (c) The atomos authors
