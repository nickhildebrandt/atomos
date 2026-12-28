# Attribution

The width table this crate compiles in, `src/columns/table.rs`, is generated
from five files of the **Unicode Character Database 18.0.0**, which this
crate carries in `data/character-database/`: `DerivedCoreProperties.txt`,
`DerivedGeneralCategory.txt`, `EastAsianWidth.txt` and
`HangulSyllableType.txt` byte for byte as Unicode publishes them, and
`emoji-data.txt` without the comments after its lines' data, which show each
emoji itself -- its data and every comment line as published.
`data/character-database/sources.tsv` records where Unicode publishes each,
its SHA-256 as published, which `cargo xtask unicode regenerate` checks a fetched file
against before it takes it in, and its SHA-256 as held, to which
`tests/sources.rs` holds it.

The files are Copyright © 1991-2026 Unicode, Inc., and are used under the
Unicode License v3, whose text is `LICENSES/Unicode-3.0.txt` at the root of
the repository. The crate's code is atomos's own, under Apache-2.0.
