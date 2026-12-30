# The Arlington PDF Model, pinned

`tsv/` is the directory `tsv/latest/` of the Arlington PDF Model, the PDF
Association's machine-readable definition of every object of ISO 32000-2
(github.com/pdf-association/arlington-pdf-model), at commit
322cf4186d54bbfe1712c81c6bc617da8488904b of 2026-12-27: all 613 files, each
byte as published. `LICENSE` (Apache-2.0) and `NOTICE.txt` are the
repository's own, at the same commit.

Every file is kept, and every column: the table the crate compiles in,
`data/arlington.rs`, is written from them by `tests/model.rs` under
`ATOMOS_BLESS=1` (`cargo xtask build golden --package atomos-pdf-write --test model`), and the
crate's unit tests hold every row of every file to an entry of that table.
A newer commit of the model is taken by replacing the directory whole and
blessing again.
