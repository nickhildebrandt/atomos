# Attribution

| Upstream | Source | Version | Follows | Licence |
| --- | --- | --- | --- | --- |
| hayro-syntax | crates.io | 0.10.0 | 0.10.0 | Apache-2.0 OR MIT |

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

**The code was taken at upstream commit
`abc33a272b68c018b12c9f56b918925fe97e54d4`** of hayro's `main`
(2026-12-22), the commit `atomos-pdf-syntax` was taken at. The release
followed is **`hayro-syntax` 0.10.0**, as the crate's manifest declares
it, the same declaration as `atomos-pdf-syntax`'s and
`atomos-pdf-image`'s (C-ORIGIN-1): the one file below stands in
`ci/adopted/hayro-syntax.sha256` beside theirs, listed by this crate
alone. The watch reads upstream's commit subjects too (Q13): hayro writes
`<crate>: <summary>`, and those of `hayro-syntax:` that touch
`filter/dct.rs` are this crate's to read.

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

hayro's `NOTICE.md` names no code of `filter/dct.rs`. Its YCCK conversion
is pdf.js's (`src/core/jpg.js`, Apache-2.0), as upstream's comment says;
pdf.js's entries in hayro's `NOTICE.md` concern other code (its colour
conversion and cryptography), so none of them travels with this crate.

## What was taken, file by file

What is atomos's own throughout: one decoder for every caller, its
options as types (`Damage`, `Output`, `Size`) in place of the PDF
filter's dictionary; every decode's bytes reserved from a budget before
`zune-jpeg` allocates them and its work spent once a row of blocks;
typed errors; and the code base's names.

hayro-syntax:

- `src/filter/dct.rs` -> `markers`: `find_sof_marker` and
  `maybe_patch_jpeg_dimensions`, the frame header found and its sides
  overwritten where the frame's area exceeds the size wanted; the walk
  generalised to every marker before the scan as `zune-jpeg` walks them,
  which reads the last Adobe marker's transform code and the first scan's
  number of components too, a frame of no height restated at the height
  wanted, and the copy's bytes reserved, atomos's own.
- `src/filter/dct.rs` -> `colour`: YCCK turned to CMYK by pdf.js's
  formula, each sample clamped to a byte rather than wrapped, atomos's
  own.

Atomos's own, with no upstream file: the crate root (`Damage`, `Coding`,
`Output`, `Size`, `Decoded`), `decoder` (the header read, the frame's sampling
taken from `zune-jpeg`'s layout, the colour space and the scale chosen,
the budget held) and `error`. The colour transform
of a PDF image (ISO 32000-2 Table 13) is `atomos-pdf-image`'s, which hands
this crate the choice as `Output::Components { transformed }`.

## Upstream's tests, and the tests that port them

- `src/filter/dct.rs` has no tests upstream.

## Not taken

Nothing of hayro-syntax's `src/` is this crate's to say: the units of it
that no crate follows are said where `atomos-pdf-syntax`, which follows the
rest of it, says them (CONTRIBUTING §5d rule 47). Of `filter/dct.rs`,
upstream's choice of the output's colour space and its decode are not
taken: the first is Table 13's, read anew in `atomos-pdf-image`, the
second `decoder`'s own.

## Files

- `hayro-syntax:src/filter/dct.rs` -> `src/markers.rs` -- the frame header found and its sides overwritten where its area exceeds the size wanted; the walk to every marker before the scan as `zune-jpeg` walks them, the Adobe marker and the first scan's components read by it, a frame of no height restated and the copy's reservation atomos's own
- `hayro-syntax:src/filter/dct.rs` -> `src/colour.rs` -- YCCK turned to CMYK by pdf.js's formula, clamped to a byte
- own -> `src/lib.rs` -- `Damage`, `Coding`, `Output`, `Size` and `Decoded`, the options of every caller as types
- own -> `src/decoder.rs` -- the header read, the colour space and the scale chosen, the bytes reserved and the work spent
- own -> `src/error.rs` -- `Error` and `Malformed`
