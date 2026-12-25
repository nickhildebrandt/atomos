# Attribution

This crate, the image filters of atomos's PDF engine, holds adopted code:
the image filters of **hayro**'s syntax (repository
<https://github.com/LaurenzV/hayro>, its crate `hayro-syntax`), taken in,
restructured and held to atomos's whole standard, as [decision
0254](../../docs/decisions/0254-atomos-reads-edits-and-signs-pdf-with-its-own-engine-adopted-from-hayro.md)
and decision 0149 record. hayro is named here as the origin only; the code
is atomos's own, and compatible with nothing upstream.

**The code was taken at upstream commit
`abc33a272b68c018b12c9f56b918925fe97e54d4`** of hayro's `main`
(2026-12-22), the commit `atomos-pdf-syntax` was taken at. The release
followed is **`hayro-syntax` 0.10.0**, as `ci/adopted.tsv` names it for
`atomos-pdf-syntax`: the record keeps one list of followed files per
upstream crate, so the four files below stand in
`ci/adopted/hayro-syntax.sha256` and in `atomos-pdf-syntax`'s
`ATTRIBUTION.md`, which names this crate as the one that follows them. The
watch reads upstream's commit subjects too (Q13): hayro writes
`<crate>: <summary>`, and those of `hayro-syntax:` that touch its image
filters are this crate's to read.

## Licence

hayro is licensed "Apache-2.0 OR MIT", at the recipient's option (its root
`Cargo.toml`). atomos takes it under the **Apache License, Version 2.0**,
atomos's own licence; upstream's `LICENSE-APACHE` is that licence's text,
which is in `LICENSES/Apache-2.0.txt`. Its MIT notice, word for word from
`LICENSE-MIT` at that commit, travels with the crate too:

    Copyright (c) The Hayro Authors

    Permission is hereby granted, free of charge, to any person obtaining a copy of this software and associated documentation files (the “Software”), to deal in the Software without restriction, including without limitation the rights to use, copy, modify, merge, publish, distribute, sublicense, and/or sell copies of the Software, and to permit persons to whom the Software is furnished to do so, subject to the following conditions:

    The above copyright notice and this permission notice shall be included in all copies or substantial portions of the Software.

    THE SOFTWARE IS PROVIDED “AS IS”, WITHOUT WARRANTY OF ANY KIND, EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE SOFTWARE.

Its authors, as its manifest names them: Laurenz Stampfl, with The Hayro
Authors. Every source file of this crate says in its header which part of
hayro it follows and what is atomos's own (Apache-2.0 section 4(b)).

### The notices that apply

hayro's `NOTICE.md` names no code of these four files. The YCCK
conversion of `dct` is pdf.js's (`src/core/jpg.js`, Apache-2.0), as
upstream's comment says; pdf.js's entries in hayro's `NOTICE.md` concern
other code (its colour conversion and cryptography), so none of them
travels with this crate.

## What was taken, file by file

What is atomos's own throughout: the codec of the syntax's interface, made
for one image and the size it is drawn at, in place of hayro's
`ImageDecodeParams` beside a `FilterResult`; every decode's bytes reserved
from the budget before they are allocated and its work fuelled; a picture
that broke part of the way kept and said; every parameter of ISO 32000-2's
Table 11 read; bilevel images kept packed one bit a pixel; and the code
base's names.

hayro-syntax:

- `src/filter/dct.rs` -> `dct`: the JPEG's frame read at the image's size
  where it is larger, the colour transform from `/ColorTransform` and the
  Adobe marker, YCCK turned to CMYK by pdf.js's formula, the scale of the
  inverse DCT -- chosen exactly as the smallest that still holds the size
  drawn -- and `zune-jpeg`'s working set reserved from the frame's header,
  its fuel spent once a row of blocks.
- `src/filter/jpx.rs` -> `jpx`: a JPEG 2000 image's palette left to an
  `/Indexed` space -- and, atomos's own, resolved where none stands -- its
  colour space described, its opacity split off and, atomos's own, kept
  only under `/SMaskInData` 1 or 2. Upstream's repacking of an indexed
  image's samples to their depth (`scale`, on `BitWriter`) is not taken:
  the samples stay one byte each (8-bit output only), the indices brought
  back to their own values, and an index deeper than 8 bits refuses the
  image.
- `src/filter/jbig2.rs` -> `jbig2`: `/JBIG2Globals` decoded through the
  syntax and read before the page; the page decoded at the image
  dictionary's size and kept packed in PDF's sense for every image, not
  only an indexed one, atomos's own.
- `src/filter/ccitt.rs` -> `ccitt`: Table 11's parameters, the image's
  `/Height` before `/Rows`, the rows kept packed.

Atomos's own, with no upstream file: the crate root (`Decoder`,
`ImageAttributes`, the fuel of a decode).

## Upstream's tests, and the tests that port them

- `src/filter/ccitt.rs`'s `issue1258` and `unknown_rows` -> `tests/ccitt.rs`,
  `a_picture_of_one_row_decodes_with_and_without_its_rows_stated`.
- `src/filter/jpx.rs`'s tests of its `BitWriter` and `scale` -> not
  ported, as the repacking they test is not taken; `tests/jpx.rs`'s
  `indexed_samples_are_the_indices_at_their_own_values` holds what takes
  its place.
- `src/filter/dct.rs` and `src/filter/jbig2.rs` have no tests upstream.
