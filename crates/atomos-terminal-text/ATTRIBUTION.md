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
Unicode publishes each, its SHA-256 as published, which `cargo xtask unicode`
checks a fetched file against before it takes it in, and its SHA-256 as held,
to which `tests/sources.rs` holds it.

The files are Copyright © 1991-2026 Unicode, Inc., and are used under the
Unicode License v3, whose text is `LICENSES/Unicode-3.0.txt` at the root of
the repository. The crate's code is atomos's own, under Apache-2.0.
