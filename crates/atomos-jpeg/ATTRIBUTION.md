# Attribution

| Upstream | Source | Version | Follows | Licence |
| --- | --- | --- | --- | --- |
| hayro-syntax | git+https://github.com/LaurenzV/hayro | abc33a272b68c018b12c9f56b918925fe97e54d4 | abc33a272b68c018b12c9f56b918925fe97e54d4 | Apache-2.0 OR MIT |

This crate, atomos's one JPEG decoder (C-TECHNOLOGIES-1), holds a little
adopted code: the reading of a JPEG's frame header and its restating at a
smaller size, and the YCCK conversion, from the DCT filter of **hayro**'s
syntax (repository <https://github.com/LaurenzV/hayro>, its crate
`hayro-syntax`), taken in, restructured and held to atomos's whole
standard, as [decision
0254](../../docs/decisions/0254-atomos-reads-edits-and-signs-pdf-with-its-own-engine-adopted-from-hayro.md)
and decision 0149 record. hayro is named here as the origin only; the code
is atomos's own, and compatible with nothing upstream. The decode itself
is `zune-jpeg`'s, a dependency as published (decision 0247), not adopted.

The code comes from hayro's commit
`abc33a272b68c018b12c9f56b918925fe97e54d4`, the commit
`atomos-pdf-syntax` follows, and the manifest declares hayro-syntax in
rule 47's Git form, as every crate that declares it does: the repository
as the source, that commit as the version and as the point followed, and
**`hayro-syntax` 0.10.0** as the release nearest below it on crates.io
(`hayro-syntax-0.10.0.crate`, SHA-256
`c55fe29b7de834c2dd0f248c06ac6f2d67e6943ddfecfc409bdba7d58fdc4f9e`), by
which advisories are judged. The one file below stands in
`ci/adopted/hayro-syntax.sha256` beside `atomos-pdf-syntax`'s and
`atomos-pdf-image`'s, listed by this crate alone, hashed at the commit by
its path from the repository's root.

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

hayro's `NOTICE.md` names no code of `filter/dct.rs`. Its YCCK conversion
is pdf.js's (`src/core/jpg.js`, Apache-2.0), as upstream's comment says;
pdf.js's entries in hayro's `NOTICE.md` concern other code (its colour
conversion and cryptography), so none of them travels with this crate.

## What atomos changed

What is atomos's own throughout: one decoder for every caller, its
options as types (`Damage`, `Output`, `Size`) in place of the PDF
filter's dictionary; every decode's bytes reserved from a budget before
`zune-jpeg` allocates them and its work spent once a row of blocks;
typed errors; and the code base's names.

`markers` follows `find_sof_marker` and `maybe_patch_jpeg_dimensions`:
the frame header found and its sides overwritten where the frame's area
exceeds the size wanted. Atomos's own: the walk generalised to every
marker before the scan as `zune-jpeg` walks them, which reads the last
Adobe marker's transform code and the first scan's number of components
too; a frame of no height restated at the height wanted; the size taken
as non-zero sixteen-bit sides; and the copy's bytes reserved.

`colour` turns YCCK to CMYK by pdf.js's formula, as upstream's `decode`
does in a loop of its own. Each value is clamped to a byte by an explicit
clamp, which gives the bytes upstream's `as` cast gives (Rust's
float-to-integer cast saturates), and only whole groups of four samples
are converted, so a short remainder cannot index past the slice as
upstream's `chunks_mut(4)` could.

Atomos's own, with no upstream file: the crate root (`Damage`, `Coding`,
`Output`, `Size`, `Decoded`), `decoder` (the header read, the frame's
sampling taken from `zune-jpeg`'s layout, the colour space and the scale
chosen, the budget held) and `error`. The colour transform of a PDF image
(ISO 32000-2 Table 13) is `atomos-pdf-image`'s, which hands this crate the
choice as `Output::Components { transformed }`. Of `filter/dct.rs`,
upstream's choice of the output's colour space, its scale for a target
size and its decode are not taken: the first is Table 13's, read anew in
`atomos-pdf-image`, the others `decoder`'s own.

Nothing of hayro-syntax's `src/` is this crate's to say not taken: the
units of it that no crate follows are said where `atomos-pdf-syntax`,
which follows the rest of it, says them, against
`ci/adopted/hayro-syntax.units`.

## Changes taken

None.

## Upstream tests

`hayro-syntax/src/filter/dct.rs` has no tests upstream. hayro's workspace
keeps regression PDFs whose JPEG streams reach it, in `tests/pdfs/load/`,
loaded and drawn by `tests/tests/load.rs` with no expectation but no
panic; they were found by their filter names (`/DCTDecode`, and `/DCT` in
an inline image) in the files' bytes and their inflated streams.

- `hayro-syntax:tests/pdfs/load/issue153.pdf` -- not ported: its JPEG streams reach `filter/dct.rs` through hayro's whole renderer; decoded through `atomos-pdf-image` and this crate against a reference it is roadmap M22.402's (the differential over the corpus's images), and the class (no panic on any bytes) is held by the fuzz targets `decode_jpeg` and `decode_image_in_pdf`
- `hayro-syntax:tests/pdfs/load/issue256.pdf` -- not ported: its inline image's JPEG data (`/DCT`) reaches `filter/dct.rs` through hayro's whole renderer; decoded through `atomos-pdf-image` and this crate against a reference it is roadmap M22.402's (the differential over the corpus's images), and the class (no panic on any bytes) is held by the fuzz targets `decode_jpeg` and `decode_image_in_pdf`
- `hayro-syntax:tests/pdfs/load/issue357.pdf` -- not ported: its JPEG streams reach `filter/dct.rs` through hayro's whole renderer; decoded through `atomos-pdf-image` and this crate against a reference it is roadmap M22.402's (the differential over the corpus's images), and the class (no panic on any bytes) is held by the fuzz targets `decode_jpeg` and `decode_image_in_pdf`
- `hayro-syntax:tests/pdfs/load/issue389.pdf` -- not ported: its JPEG streams reach `filter/dct.rs` through hayro's whole renderer; decoded through `atomos-pdf-image` and this crate against a reference it is roadmap M22.402's (the differential over the corpus's images), and the class (no panic on any bytes) is held by the fuzz targets `decode_jpeg` and `decode_image_in_pdf`
- `hayro-syntax` documentation examples: 0 -- `filter/dct.rs` carries none

## Names

- `hayro-syntax:hayro-syntax/src/filter/dct.rs` `maybe_patch_jpeg_dimensions` -> `src/markers.rs` `restated` -- public here, for every caller that knows a size the frame may exceed
- `hayro-syntax:hayro-syntax/src/filter/dct.rs` `find_sof_marker` -> `src/markers.rs` `frame_marker`

## Not taken

None.

## Files

- `hayro-syntax:hayro-syntax/src/filter/dct.rs` -> `src/markers.rs` -- `find_sof_marker` and `maybe_patch_jpeg_dimensions` alone: the frame header found and its sides overwritten where its area exceeds the size wanted; the walk generalised to every marker before the scan as `zune-jpeg` walks them, reading the last Adobe marker's transform and the first scan's components by it; a frame of no height restated at the height wanted; the copy's bytes reserved from a budget: one walk serves every caller of the one decoder, a JPEG whose frame states no height is still read, and a copy of a hostile file is taken within its budget (REQ-PDF-17)
- `hayro-syntax:hayro-syntax/src/filter/dct.rs` -> `src/colour.rs` -- the YCCK loop of upstream's `decode` as a function of its own, each value clamped explicitly and only whole groups of four converted: the decoder converts for every caller, and no sample count can make it index past the slice
- own -> `src/lib.rs` -- `Damage`, `Coding`, `Output`, `Size` and `Decoded`, the options of every caller as types
- own -> `src/decoder.rs` -- the header read, the colour space and the scale chosen, the bytes reserved and the work spent
- own -> `src/error.rs` -- `Error` and `Malformed`
