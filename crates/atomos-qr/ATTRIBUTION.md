# Attribution

This crate, the reader of QR codes the Camera reads its viewfinder with, is
adopted code: **rqrr** 0.11.0 (repository <https://github.com/WanzenBug/rqrr>,
crates.io's `rqrr-0.11.0.crate`, SHA-256
`8d084c50c5cfa397a081850da329566c8667b0b6c4e81da16abff1fef27de93b`), taken
in, restructured and held to atomos's rules, as decision 0265 records. rqrr
is itself made "on the base of" **quirc** by Daniel Beer
(<https://github.com/dlbeer/quirc>), whose algorithm -- the threshold, the
finder patterns and their grouping, the timing scan, the alignment search,
the refinement of the homography, the decoding -- this crate keeps. rqrr and
quirc are named here as the origin only; the code is atomos's own, held to
atomos's whole standard, and compatible with nothing upstream. Upstream is
watched: the CI driver (`cargo xtask adopted`) fails the `deps` stage where
an advisory names the version followed (`ci/adopted.tsv`), and `ci/adopted.py
watch` makes a newer rqrr release that changes a file named below a dated
work item.

## Licence

rqrr is licensed "(MIT OR Apache-2.0) AND ISC": its own code at the
recipient's option, and the parts that follow quirc under quirc's ISC
licence. atomos takes rqrr's own code under the **Apache License, Version
2.0**, atomos's own licence (the text is in `LICENSES/Apache-2.0.txt`). Both
other notices must travel with every copy and substantial portion, and are
these, word for word from `LICENSE-MIT` and `LICENSE-ISC` in that release:

    Copyright 2019 Moritz Wanzenböck <moritz@wanzenbug.xyz>

    Permission is hereby granted, free of charge, to any person obtaining
    a copy of this software and associated documentation files (the
    "Software"), to deal in the Software without restriction, including
    without limitation the rights to use, copy, modify, merge, publish,
    distribute, sublicense, and/or sell copies of the Software, and to
    permit persons to whom the Software is furnished to do so, subject
    to the following conditions:

    The above copyright notice and this permission notice shall be included
    in all copies or substantial portions of the Software.

    THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS
    OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
    FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
    AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
    LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
    OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
    SOFTWARE.

    quirc -- QR-code recognition library
    Copyright (C) 2010-2012 Daniel Beer <dlbeer@gmail.com>

    ISC License
    ===========

    Permission to use, copy, modify, and/or distribute this software for
    any purpose with or without fee is hereby granted, provided that the
    above copyright notice and this permission notice appear in all
    copies.

    THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL
    WARRANTIES WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED
    WARRANTIES OF MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL THE
    AUTHOR BE LIABLE FOR ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL
    DAMAGES OR ANY DAMAGES WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR
    PROFITS, WHETHER IN AN ACTION OF CONTRACT, NEGLIGENCE OR OTHER
    TORTIOUS ACTION, ARISING OUT OF OR IN CONNECTION WITH THE USE OR
    PERFORMANCE OF THIS SOFTWARE.

Its author, as its manifest names him: WanzenBug, Moritz Wanzenböck, with
the rqrr contributors; quirc's, Daniel Beer. atomos's changes are licensed
Apache-2.0; MIT and ISC permit that, and both notices above travel with the
crate in this file. Every source file says in its header which part of
rqrr and quirc it follows and what is atomos's own.

## What was taken, file by file

One line per module of this crate and the upstream files it follows.

- the crate root, `read` -- `src/lib.rs` (`Grid`, `BitGrid`,
  `PreparedImage::detect_grids` and `Grid::decode_to` as one function that
  says every symbol found, each read or why not).
- `code` -- `src/decode.rs` (`MetaData` as `Code`, the level a type of its
  own; the capacity is atomos's own).
- `error` -- `src/lib.rs` (`DeQRError`: each variant says which segment,
  which value, which version; no `IoError`, no `EncodingError`, as nothing
  is written to a writer or made a string).
- `grey` -- `src/prepare.rs` (`ImageBuffer` and `prepare_from_greyscale`'s
  closure as a borrowed image with a stride, every place checked).
- `threshold` -- no longer rqrr's: `PreparedImage::prepare`'s moving
  average along each row was replaced on 2026-12-24 by a block threshold
  after ZXing's `HybridBinarizer` (below, measurement 0331).
- `raster` -- `src/prepare.rs` (the pixels' colours, the regions and the
  flood fill).
- `finder` -- `src/detect.rs` (the line scanner, the capstone's tests, the
  corner finders; `CapStone` named `FinderPattern`, the standard's word).
- `grouping` -- `src/identify/match_capstones.rs` and `src/prepare.rs`
  (the neighbours, their ranking and `find_groupings`).
- `location` -- `src/identify/grid.rs` and `src/identify/mod.rs`
  (`SkewedGridLocation`, the timing scan, the alignment search, the
  refinement, here named for what it does rather than "jiggle").
- `geometry` -- `src/geometry.rs` (`Perspective` named `Homography`, the
  line intersection, the Bresenham scan).
- `matrix` -- `src/lib.rs` (`SimpleGrid` and `MirroredGrid` as a matrix
  sampled once and its transpose).
- `format` -- `src/decode.rs` (where the format information lies; its
  correction and the version information are atomos's own, see below).
- `decode` -- `src/decode.rs` (`decode`, after quirc's `quirc_decode`:
  the format, the codewords, the segments, and the mirror image tried
  after the symbol).
- `codewords` -- `src/decode.rs` (`read_data`, `reserved_cell`,
  `mask_bit`, `codestream_ecc`).
- `reed_solomon` -- `src/decode.rs` (`correct_block`, the syndromes,
  Berlekamp-Massey, the evaluator, the Chien search and Forney's formula).
- `segments` -- `src/decode.rs` (`decode_payload` and the reader of each
  mode).
- `versions` -- `src/version_db.rs` (the forty versions; the levels in the
  standard's order L, M, Q, H rather than the format bits' M, L, H, Q).
- `gf256` -- atomos's own, in place of the `g2p` procedural macro.
- `payload` -- atomos's own: rqrr returned the bytes and the first ECI.

## What is atomos's own

- **Dependencies dropped.** `g2p`, a procedural macro that generated the
  fields GF(16) and GF(256), is replaced by `gf256`, tables of powers and
  logarithms over x^8 + x^4 + x^3 + x^2 + 1 made by `const fn`, its axioms
  held by property tests. GF(16) is gone with the Berlekamp-Massey
  correction of the format information it served: both BCH codes of a
  symbol, the format's (15, 5) and the version's (18, 6), are read as the
  codeword of the standard's tables nearest the bits read, within the three
  errors both correct (annexes C and D). `lru`, a cache of the 251 regions a
  byte of colour could number, recycled least recently used, is replaced by
  nothing: a pixel's label is 32 bits, so every region is numbered for good
  and no region is painted back to black and counted again. The optional
  `image` feature and the debugging pictures it wrote are dropped.
- **No panic on any input.** Every assertion and `expect` that input
  reaches is a refusal now, and every product of coordinates is in 64 bits;
  decision 0265 lists each, with what found it.
- **Bounds quirc keeps and rqrr dropped.** At most 32 finder patterns and 8
  symbols an image, a timing line ending outside the image refused, and the
  alignment search held to the image's size.
- **Version information read** where the data of a symbol of version 7 or
  more does not read: the reason said is then that its grid measured
  another version than the symbol says.
- **Version 21's last alignment centre** is 94, as the standard's annex E
  has it; rqrr's table had 92, which read modules of the alignment
  patterns as data and data as the patterns -- errors a symbol's correction
  then spent itself on before any damage.

## Since 2026-12-24 (block qrsound)

- **Reed-Solomon to the standard's bound**: at most (n - p) / 2 codewords
  corrected, p table 9's misdecode protection, and only where the
  locator's degree is within that and its roots as many as its degree --
  rqrr and quirc corrected half the parity and checked neither.
- **Payloads as runs** with the character set each ECI designates, an ECI
  read to its grammar, a structured append header read as a part, a
  symbol light on dark read by a second pass.
- **Groups taken first only where their symbol reads**, a second pass
  for patterns left (rqrr's pull request 58), a third taking a grid whose
  format reads in one copy, each group located on up to three alignment
  candidates and on the pattern's estimated place (as quirc keeps it),
  and one search budget a reading -- spiral places, timing-line pixels
  and refinements.
- **The threshold** after ZXing's `HybridBinarizer` (the ZXing authors,
  <https://github.com/zxing/zxing>, `core/src/main/java/com/google/zxing/
  common/HybridBinarizer.java` at commit
  5c99cfafcd2969632355731fc1c29e9de383b862, Apache License, Version 2.0):
  its blocks of eight pixels, the black point of a block of one colour
  taken from its neighbours, and the threshold over five by five blocks.
  No line of ZXing's Java is taken; the design is written anew in Rust.
  ZXing's NOTICE names Barcode4J and JCommander only, neither of which
  this follows, so no NOTICE text applies. The midpoint the reader falls
  back to is atomos's own, after the diagnosis of rqrr's issue 57; no code
  of it is taken.

## The photographs the tests read

`tests/fixtures/photographs` holds pictures of QR codes from two projects,
each file unchanged; its source, commit and SHA-256 are in `manifest.tsv`
there:

- from **rqrr** (<https://github.com/WanzenBug/rqrr>, commit
  a62fda575254a1de532c8eaf5785c3d74f4eeb1a, release 0.11.0), eight JPEG and
  PNG files of `tests/data/full` and `tests/data/errors` and the payloads its
  tests assert, licensed "MIT OR Apache-2.0" and taken under the Apache
  License, Version 2.0 (`LICENSES/Apache-2.0.txt`); Copyright 2019 Moritz
  Wanzenböck, whose MIT notice is above;
- from **ZXing** (<https://github.com/zxing/zxing>, commit
  5c99cfafcd2969632355731fc1c29e9de383b862), the black-box sets
  `core/src/test/resources/blackbox/qrcode-2` and `qrcode-5`, 54 images with
  their expected texts, under the Apache License, Version 2.0
  (`LICENSES/Apache-2.0.txt`); Copyright the ZXing authors. ZXing's NOTICE
  file names Barcode4J and JCommander only, neither of which these files
  come from, so no NOTICE text applies to them.

## The writer, adopted from qrcodegen

The crate's writer of QR codes, the module `encode`, is adopted code too:
**qrcodegen** 1.8.0 by Project Nayuki (repository
<https://github.com/nayuki/QR-Code-generator>, crates.io's
`qrcodegen-1.8.0.crate`, SHA-256
`4339fc7a1021c9c1621d87f5e3505f2805c8c105420ba2f2a4df86814590c142`), taken
in, restructured and held to atomos's rules, as decision 0333 records. It
writes with the reader's own tables -- the versions, the format and
version codewords and where they lie, the order codewords are placed in,
the masks, the field --, so one definition of the format serves both.
Upstream is watched as rqrr is (`ci/adopted.tsv`).

### Licence

qrcodegen is licensed MIT. atomos takes it under the **Apache License,
Version 2.0**, atomos's own licence; MIT permits that. Its notice must
travel with every copy and substantial portion, and is this, word for word
from the header of `src/lib.rs` in that release, which ships no licence
file of its own:

    QR Code generator library (Rust)

    Copyright (c) Project Nayuki. (MIT License)
    https://www.nayuki.io/page/qr-code-generator-library

    Permission is hereby granted, free of charge, to any person obtaining a copy of
    this software and associated documentation files (the "Software"), to deal in
    the Software without restriction, including without limitation the rights to
    use, copy, modify, merge, publish, distribute, sublicense, and/or sell copies of
    the Software, and to permit persons to whom the Software is furnished to do so,
    subject to the following conditions:
    - The above copyright notice and this permission notice shall be included in
      all copies or substantial portions of the Software.
    - The Software is provided "as is", without warranty of any kind, express or
      implied, including but not limited to the warranties of merchantability,
      fitness for a particular purpose and noninfringement. In no event shall the
      authors or copyright holders be liable for any claim, damages or other
      liability, whether in an action of contract, tort or otherwise, arising from,
      out of or in connection with the Software or the use or other dealings in the
      Software.

Its author, as its manifest names him: Project Nayuki. atomos's changes are
licensed Apache-2.0. Every source file of `encode` says in its header which
part of qrcodegen it follows and what is atomos's own.

### What was taken, file by file

- `encode` -- `src/lib.rs` (`QrCode::encode_segments_advanced`,
  `encode_codewords`, `add_ecc_and_interleave`, `draw_function_patterns`,
  `draw_codewords`, `apply_mask` and the Reed-Solomon divisor and
  remainder, as `encode`, `drawn`, `codewords` and `placed`; the tables of
  blocks, the alignment positions, the format and version bits, the
  zigzag scan and the mask patterns are the reader's own, `versions`,
  `format` and `codewords`, and the field `gf256`'s);
  `encode::segment` -- `src/lib.rs` (`QrSegment`, `QrSegmentMode` and
  `BitBuffer`); `encode::penalty` -- `src/lib.rs` (`get_penalty_score`
  and `FinderPenalty`).

### What is atomos's own

- **The level kept.** qrcodegen raises the error correction level where
  the data still fits the version (`boostecl`); the writer keeps the level
  asked for, so a caller's choice is what is written.
- **No panic on any input.** A version beyond 1 to 40, a mask beyond 7,
  codewords of the wrong number and a character outside a numeric or
  alphanumeric segment's set are refusals (`Unencodable`), where qrcodegen
  asserted or panicked.
- **Structured append** headers are written (section 8), and an ECI
  designator is taken from a `CharacterSet` the reader knows, not any
  number; no kanji segment is written, and no minimum or maximum version
  is asked for.
- **One table for each fact.** qrcodegen's own tables of blocks and error
  correction codewords, its alignment positions computed by formula, its
  format and version BCH remainders and its Russian-peasant field
  multiplication give way to the reader's, so the writer and the reader
  cannot disagree on any of them.
- **The penalty's finder-like rule** cuts each line into runs and looks
  at seven at a time, with the light quiet zone counted at both ends, as
  qrcodegen's history of seven runs does.
