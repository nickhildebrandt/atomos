# Attribution

| Upstream | Source | Version | Follows | Licence |
| --- | --- | --- | --- | --- |
| hayro-syntax | git+https://github.com/LaurenzV/hayro | abc33a272b68c018b12c9f56b918925fe97e54d4 | abc33a272b68c018b12c9f56b918925fe97e54d4 | Apache-2.0 OR MIT |

This crate, the image filters of atomos's PDF engine, holds adopted code:
the image filters of **hayro**'s syntax (repository
<https://github.com/LaurenzV/hayro>, its crate `hayro-syntax`), taken in,
restructured and held to atomos's whole standard, as [decision
0254](../../docs/decisions/0254-atomos-reads-edits-and-signs-pdf-with-its-own-engine-adopted-from-hayro.md)
and decision 0149 record. hayro is named here as the origin only; the code
is atomos's own, and compatible with nothing upstream. It is the one
implementation of the syntax's codec interface, above the syntax and
beside nothing else of the engine, so that a reader of a PDF's objects
alone holds no image decoder.

The code comes from hayro's commit
`abc33a272b68c018b12c9f56b918925fe97e54d4`, the commit
`atomos-pdf-syntax` follows, and the manifest declares hayro-syntax in
rule 47's Git form, as every crate that declares it does: the repository
as the source, that commit as the version and as the point followed, and
**`hayro-syntax` 0.10.0** as the release nearest below it on crates.io
(`hayro-syntax-0.10.0.crate`, SHA-256
`c55fe29b7de834c2dd0f248c06ac6f2d67e6943ddfecfc409bdba7d58fdc4f9e`), by
which advisories are judged. The three files below stand in
`ci/adopted/hayro-syntax.sha256` beside `atomos-pdf-syntax`'s and
`atomos-jpeg`'s, each listed by this crate alone, hashed at the commit by
their paths from the repository's root.

This crate is adopted ahead of its product callers: no product crate
links it, only fuzz targets do. The row of `ci/dependency-direction.tsv`
that admits it says so: "No row links it before roadmap M22.402 (its
codecs' conformance and differential tests) is done: the decoders read
hostile files". The code that will call it is the PDF interpreter's,
roadmap M22.192, which draws a page's images through this codec.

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

hayro's `NOTICE.md` names no code of these three files, and none of its
entries travels with this crate.

## What atomos changed

What is atomos's own throughout: the codec of the syntax's interface, made
for one image and the size it is drawn at, in place of hayro's
`ImageDecodeParams` beside a `FilterResult`; every decode's bytes reserved
from the budget before they are allocated and its work fuelled; a picture
that broke part of the way kept and said; every parameter of ISO 32000-2's
Table 11 read; bilevel images kept packed one bit a pixel; and the code
base's names.

`jpx` leaves a JPEG 2000 image's palette to an `/Indexed` space and,
atomos's own, resolves it where none stands; it describes the image's
colour space and splits off its opacity, kept, atomos's own, only under
`/SMaskInData` 1 or 2. Upstream's repacking of an indexed image's samples
to their depth (`scale`, on `BitWriter`) is not taken: the samples stay
one byte each (8-bit output only), the indices brought back to their own
values, and an index deeper than 8 bits refuses the image.

`jbig2` decodes `/JBIG2Globals` through the syntax and reads them before
the page; atomos's own, the page is decoded at the image dictionary's size
and kept packed in PDF's sense for every image, not only an indexed one.
The globals stream is decoded without an image codec, so globals that
name further globals are never followed.

`ccitt` reads Table 11's parameters, the image's `/Height` before
`/Rows`, and keeps the rows packed; upstream's `BitPackDecoder` of the
same file is `atomos-ccitt`'s `PackedRows` (its `src/packed.rs`, which
names this crate as the one that lists the file), and upstream's
eight-bit expansion of the rows is not taken.

Atomos's own, with no upstream file: the crate root (`Decoder`,
`ImageAttributes`, the fuel of a decode), and `dct`, the colour transform
of ISO 32000-2's Table 13 read from `/ColorTransform` and the Adobe
marker and handed to the one JPEG decoder, `atomos-jpeg`, with the size
drawn. hayro-syntax's `src/filter/dct.rs` is `atomos-jpeg`'s to follow:
its frame header restated and its YCCK conversion are that crate's.

Nothing of hayro-syntax's `src/` is this crate's to say not taken: the
units of it that no crate follows are said where `atomos-pdf-syntax`,
which follows the rest of it, says them, against
`ci/adopted/hayro-syntax.units`.

## Changes taken

None.

## Upstream tests

Upstream's tests of the three files followed, at the commit, and the
regression inputs of hayro's workspace that reach them: hayro keeps its
decoders' in `tests/pdfs/load/`, loaded and drawn by
`tests/tests/load.rs`, outside the crates (its later commit
715b154b4b6149a2697cf08971760f322144180b moves some into the decoder
crates). The PDFs whose image streams reach these filters were found by
their filter names, in the files' bytes and in their inflated streams.

- `hayro-syntax:hayro-syntax/src/filter/ccitt.rs` `issue1258` -> `tests/ccitt.rs` `a_picture_of_one_row_decodes_with_and_without_its_rows_stated` -- a row of eight black pixels with `/Rows` stated
- `hayro-syntax:hayro-syntax/src/filter/ccitt.rs` `unknown_rows` -> `tests/ccitt.rs` `a_picture_of_one_row_decodes_with_and_without_its_rows_stated` -- the same row with `/Rows` absent; upstream's indexed case is the packed byte every image here keeps
- `hayro-syntax:hayro-syntax/src/filter/jpx.rs` `scale_to_4_bits` -- not ported: it tests the repacking of indexed samples (`scale`), which is not taken; `tests/jpx.rs` `indexed_samples_are_the_indices_at_their_own_values` holds what takes its place
- `hayro-syntax:hayro-syntax/src/filter/jpx.rs` `scale_to_32_bits` -- not ported: it tests the repacking of indexed samples (`scale`), which is not taken; `tests/jpx.rs` `indexed_samples_are_the_indices_at_their_own_values` holds what takes its place
- `hayro-syntax:hayro-syntax/src/filter/jpx.rs` `bit_writer_16` -- not ported: it tests `BitWriter`, which served the repacking not taken
- `hayro-syntax:hayro-syntax/src/filter/jpx.rs` `bit_writer_8` -- not ported: it tests `BitWriter`, which served the repacking not taken
- `hayro-syntax:hayro-syntax/src/filter/jpx.rs` `bit_writer_4` -- not ported: it tests `BitWriter`, which served the repacking not taken
- `hayro-syntax:hayro-syntax/src/filter/jpx.rs` `bit_writer_2` -- not ported: it tests `BitWriter`, which served the repacking not taken
- `hayro-syntax:hayro-syntax/src/filter/jpx.rs` `bit_writer_1` -- not ported: it tests `BitWriter`, which served the repacking not taken
- `hayro-syntax:hayro-syntax/src/filter/jpx.rs` `bit_writer_rejects_invalid_sizes` -- not ported: it tests `BitWriter`, which served the repacking not taken
- `hayro-syntax:hayro-syntax/src/filter/jpx.rs` `bit_writer_round_trip_all_bit_sizes` -- not ported: it tests `BitWriter`, which served the repacking not taken
- `hayro-syntax:hayro-syntax/src/filter/jpx.rs` `bit_writer_round_trip_12_and_25_bits` -- not ported: it tests `BitWriter`, which served the repacking not taken
- `hayro-syntax:tests/tests/load.rs` `jbig2_globals_chain` -- not ported: a chain of 100,000 streams each naming the next as its `/JBIG2Globals`; here a globals stream is decoded without an image codec, so the chain ends at its first link by construction, and no test of this crate holds it yet
- `hayro-syntax:tests/pdfs/load/issue52.pdf` -- not ported: hayro loads and draws it with no expectation but no panic, its CCITT stream reaching `filter/ccitt.rs`; decoded through this crate against a reference it is roadmap M22.402's
- `hayro-syntax:tests/pdfs/load/issue156.pdf` -- not ported: hayro loads and draws it with no expectation but no panic, its CCITT stream reaching `filter/ccitt.rs`; decoded through this crate against a reference it is roadmap M22.402's
- `hayro-syntax:tests/pdfs/load/issue676.pdf` -- not ported: hayro loads and draws it with no expectation but no panic, its CCITT stream reaching `filter/ccitt.rs`; decoded through this crate against a reference it is roadmap M22.402's
- `hayro-syntax:tests/pdfs/load/issue677.pdf` -- not ported: hayro loads and draws it with no expectation but no panic, its inline image's CCITT data (`/CCF`) reaching `filter/ccitt.rs`; decoded through this crate against a reference it is roadmap M22.402's
- `hayro-syntax:tests/pdfs/load/issue678.pdf` -- not ported: hayro loads and draws it with no expectation but no panic, its CCITT stream reaching `filter/ccitt.rs`; decoded through this crate against a reference it is roadmap M22.402's
- `hayro-syntax:tests/pdfs/load/issue679.pdf` -- not ported: hayro loads and draws it with no expectation but no panic, its CCITT stream reaching `filter/ccitt.rs`; decoded through this crate against a reference it is roadmap M22.402's
- `hayro-syntax:tests/pdfs/load/issue681.pdf` -- not ported: hayro loads and draws it with no expectation but no panic, its CCITT stream reaching `filter/ccitt.rs`; decoded through this crate against a reference it is roadmap M22.402's
- `hayro-syntax:tests/pdfs/load/issue683.pdf` -- not ported: hayro loads and draws it with no expectation but no panic, its CCITT stream reaching `filter/ccitt.rs`; decoded through this crate against a reference it is roadmap M22.402's
- `hayro-syntax:tests/pdfs/load/issue202.pdf` -- not ported: hayro loads and draws it with no expectation but no panic, its JBIG2 stream reaching `filter/jbig2.rs`; decoded through this crate against a reference it is roadmap M22.402's
- `hayro-syntax:tests/pdfs/load/issue1321.pdf` -- not ported: hayro loads and draws it with no expectation but no panic, its JBIG2 stream reaching `filter/jbig2.rs`; decoded through this crate against a reference it is roadmap M22.402's
- `hayro-syntax:tests/pdfs/load/issue391.pdf` -- not ported: hayro loads and draws it with no expectation but no panic, its JBIG2 and JPEG 2000 streams reaching `filter/jbig2.rs` and `filter/jpx.rs`; decoded through this crate against a reference it is roadmap M22.402's
- `hayro-syntax:tests/pdfs/load/issue472.pdf` -- not ported: hayro loads and draws it with no expectation but no panic, its JPEG 2000 stream reaching `filter/jpx.rs`; decoded through this crate against a reference it is roadmap M22.402's
- `hayro-syntax:tests/pdfs/load/issue506.pdf` -- not ported: hayro loads and draws it with no expectation but no panic, its JPEG 2000 stream reaching `filter/jpx.rs`; decoded through this crate against a reference it is roadmap M22.402's
- `hayro-syntax:tests/pdfs/load/issue507.pdf` -- not ported: hayro loads and draws it with no expectation but no panic, its JPEG 2000 stream reaching `filter/jpx.rs`; decoded through this crate against a reference it is roadmap M22.402's
- `hayro-syntax:tests/pdfs/load/issue513.pdf` -- not ported: hayro loads and draws it with no expectation but no panic, its JPEG 2000 stream reaching `filter/jpx.rs`; decoded through this crate against a reference it is roadmap M22.402's
- `hayro-syntax:tests/pdfs/load/issue514.pdf` -- not ported: hayro loads and draws it with no expectation but no panic, its JPEG 2000 stream reaching `filter/jpx.rs`; decoded through this crate against a reference it is roadmap M22.402's
- `hayro-syntax:tests/pdfs/load/issue515.pdf` -- not ported: hayro loads and draws it with no expectation but no panic, its JPEG 2000 stream reaching `filter/jpx.rs`; decoded through this crate against a reference it is roadmap M22.402's
- `hayro-syntax:tests/pdfs/load/issue520.pdf` -- not ported: hayro loads and draws it with no expectation but no panic, its JPEG 2000 stream reaching `filter/jpx.rs`; decoded through this crate against a reference it is roadmap M22.402's
- `hayro-syntax:tests/pdfs/load/issue563.pdf` -- not ported: hayro loads and draws it with no expectation but no panic, its JPEG 2000 stream reaching `filter/jpx.rs`; decoded through this crate against a reference it is roadmap M22.402's
- `hayro-syntax:tests/pdfs/load/issue564.pdf` -- not ported: hayro loads and draws it with no expectation but no panic, its JPEG 2000 stream reaching `filter/jpx.rs`; decoded through this crate against a reference it is roadmap M22.402's
- `hayro-syntax:tests/pdfs/load/issue577.pdf` -- not ported: hayro loads and draws it with no expectation but no panic, its JPEG 2000 stream reaching `filter/jpx.rs`; decoded through this crate against a reference it is roadmap M22.402's
- `hayro-syntax:tests/pdfs/load/issue578.pdf` -- not ported: hayro loads and draws it with no expectation but no panic, its JPEG 2000 stream reaching `filter/jpx.rs`; decoded through this crate against a reference it is roadmap M22.402's
- `hayro-syntax:tests/pdfs/load/issue579.pdf` -- not ported: hayro loads and draws it with no expectation but no panic, its JPEG 2000 stream reaching `filter/jpx.rs`; decoded through this crate against a reference it is roadmap M22.402's
- `hayro-syntax:tests/pdfs/load/issue585.pdf` -- not ported: hayro loads and draws it with no expectation but no panic, its JPEG 2000 stream reaching `filter/jpx.rs`; decoded through this crate against a reference it is roadmap M22.402's
- `hayro-syntax:tests/pdfs/load/issue645.pdf` -- not ported: hayro loads and draws it with no expectation but no panic, its JPEG 2000 stream reaching `filter/jpx.rs`; decoded through this crate against a reference it is roadmap M22.402's
- `hayro-syntax:tests/pdfs/load/issue684.pdf` -- not ported: hayro loads and draws it with no expectation but no panic, its JPEG 2000 stream reaching `filter/jpx.rs`; decoded through this crate against a reference it is roadmap M22.402's
- `hayro-syntax:tests/pdfs/load/issue705.pdf` -- not ported: hayro loads and draws it with no expectation but no panic, its JPEG 2000 stream reaching `filter/jpx.rs`; decoded through this crate against a reference it is roadmap M22.402's
- `hayro-syntax` documentation examples: 0 -- the three files followed carry none

`src/filter/jbig2.rs` has no tests upstream. Of upstream's 12 tests of the
files followed, 2 are ported, into 1 test, and 10 are not, as they test
code not taken; of the 27 regression PDFs and the one unit test of
hayro's workspace that reach these filters, none is ported yet. The PDFs
of `tests/pdfs/load/` that carry `DCTDecode` reach `atomos-jpeg`'s
followed file and are listed in its record.

## Names

None.

## Not taken

None.

## Files

- `hayro-syntax:hayro-syntax/src/filter/jpx.rs` -> `src/jpx.rs` -- the palette left to an `/Indexed` space or, where none stands, resolved; the opacity kept only under `/SMaskInData` 1 or 2; the repacking of indexed samples to their depth (`scale`, `BitWriter`) not taken, the indices kept at their own values and an index deeper than 8 bits refused; a reduced resolution for an image drawn small; the decode's bytes reserved and its work fuelled: ISO 32000-2 Table 89 makes the opacity the image's only under `/SMaskInData`, `/Indexed` has 256 entries at most, and a hostile codestream decodes within its budget (REQ-PDF-17, REQ-PDF-18, REQ-PDF-23)
- `hayro-syntax:hayro-syntax/src/filter/jbig2.rs` -> `src/jbig2.rs` -- `/JBIG2Globals` decoded through the syntax without an image codec; the page decoded at the image dictionary's size and kept packed in PDF's sense for every image; the page's bytes held before its size buys work, and the decode fuelled: only the size the image states is ever allocated, whatever the page's segments state, and bilevel samples stay one bit a pixel (REQ-PDF-17, REQ-PDF-18, REQ-PDF-24)
- `hayro-syntax:hayro-syntax/src/filter/ccitt.rs` -> `src/ccitt.rs` -- every parameter of Table 11 read, `/DamagedRowsBeforeError` among them; the image's `/Height` before `/Rows`; the rows kept packed by `atomos-ccitt`'s `PackedRows`, upstream's `BitPackDecoder`, and upstream's eight-bit expansion not taken; the rows a height states reserved and the decode fuelled: a PDF image of one bit a component holds its rows packed (REQ-PDF-24), and the decode is bounded by its budget (REQ-PDF-17, REQ-PDF-18)
- own -> `src/lib.rs` -- `Decoder`, `ImageAttributes` and the fuel of a decode, the codec of the syntax's interface in place of hayro's `ImageDecodeParams`
- own -> `src/dct.rs` -- Table 13's colour transform from `/ColorTransform` and the Adobe marker, the image's size and the size drawn handed to `atomos-jpeg`
