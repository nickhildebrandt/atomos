# Attribution

| Upstream | Source | Version | Follows | Licence |
| --- | --- | --- | --- | --- |
| hayro-jpeg2000 | crates.io | 0.6.0 | 0.6.0 | Apache-2.0 OR MIT |

This crate, atomos's one decoder of JPEG 2000 (ITU-T T.800: raw
codestreams and JP2 files), is adopted code: the crate `hayro-jpeg2000`
of **hayro** (repository <https://github.com/LaurenzV/hayro>), taken in,
restructured and held to atomos's whole standard, as [decision
0254](../../docs/decisions/0254-atomos-reads-edits-and-signs-pdf-with-its-own-engine-adopted-from-hayro.md)
and decision 0149 record (M22.188). hayro is named here as the origin
only; the code is atomos's own, and compatible with nothing upstream.

**The code was taken at upstream commit
`abc33a272b68c018b12c9f56b918925fe97e54d4`** of hayro's `main`
(2026-12-22, "hayro-syntax: Remove the type parameter of `MaybeRef`
(#2178)"), 22 commits to `hayro-jpeg2000` after the release
hayro-jpeg2000 0.6.0, for what those commits carry: among them the
component transform applied per tile (#2144), the overflow of the
`CIELab` conversion with 31-bit components fixed (#1992), and the
regenerated test streams and references. The watch follows releases, as
crates.io publishes them: the crate's manifest declares
**`hayro-jpeg2000` 0.6.0** as the upstream it follows (C-ORIGIN-1) (crates.io's `hayro-jpeg2000-0.6.0.crate`, SHA-256
`a290bb5f51468fc428edf8099674e85ce10fdf5257d9b3cc144a3b7eb94f1776`) as
both the version taken from and the version followed. The commit is newer
than the release, so the next release's watch flags every file named
below that upstream changed since 0.6.0 -- the commits this crate already
took among them -- and each is read against what is here. hayro writes
its commit subjects `<crate>: <summary>`; those of `hayro-jpeg2000:` are
this crate's to read.

## Licence

hayro is licensed "Apache-2.0 OR MIT", at the recipient's option (its root
`Cargo.toml`). atomos takes it under the **Apache License, Version 2.0**,
atomos's own licence; upstream's `LICENSE-APACHE` is that licence's text,
which is in `LICENSES/Apache-2.0.txt`. Its MIT notice, word for word from
`hayro-jpeg2000/LICENSE-MIT` at that commit, travels with the crate too:

    Copyright (c) The Hayro Authors

    Permission is hereby granted, free of charge, to any person obtaining a copy of this software and associated documentation files (the “Software”), to deal in the Software without restriction, including without limitation the rights to use, copy, modify, merge, publish, distribute, sublicense, and/or sell copies of the Software, and to permit persons to whom the Software is furnished to do so, subject to the following conditions:

    The above copyright notice and this permission notice shall be included in all copies or substantial portions of the Software.

    THE SOFTWARE IS PROVIDED “AS IS”, WITHOUT WARRANTY OF ANY KIND, EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE SOFTWARE.

Its authors, as its manifest names them: Laurenz Stampfl, with The Hayro
Authors. Every source file of this crate says in its header which part of
hayro-jpeg2000 it follows and what is atomos's own (Apache-2.0 section
4(b)).

### The notices that apply

hayro's `NOTICE.md` names code adapted from PDFBox, pdf.js and the png
crate. None of it is in hayro-jpeg2000, so none of those notices pertains
to this crate (Apache-2.0 section 4(d)).

Two places of upstream's source name OpenJPEG (BSD 2-Clause), and upstream
carries no notice of OpenJPEG's for them:

- `src/lib.rs` marks the normalisation of `CIELab` to the profile's
  ranges "Copied from OpenJPEG"; this crate's `conversion::normalise_lab`
  follows it.
- `src/j2c/bitplane.rs` says its fast path "borrows some core ideas from
  the OpenJPEG implementation (e.g. the idea to bitpack state into u32)";
  this crate's `codestream::bitplane::fast_path` follows it.

The first is code taken over, so OpenJPEG's notice travels with this
crate (BSD 2-Clause, condition 1); the second is an idea, which carries
none. Upstream names no OpenJPEG file; its normalisation is taken to
follow OpenJPEG's own conversion of `CIELab` in its tools,
`color_cielab_to_rgb` of `src/bin/common/color.c` -- an assumption, as
OpenJPEG's source was not read for this crate -- whose holders Debian's
copyright file of OpenJPEG 2.5.3 (`libopenjp2-7` 2.5.3-2.1~deb13u2) lists
for that file. The notice, as that file gives it:

    Copyright (c) 2002-2007, Communications and Remote Sensing Laboratory,
    Universite catholique de Louvain (UCL), Belgium
    Copyright (c) 2002-2007, Professor Benoit Macq
    Copyright (c) 2001-2003, David Janssens
    Copyright (c) 2002-2003, Yannick Verschueren
    Copyright (c) 2003-2007, Francois-Olivier Devaux and Antonin Descampe
    Copyright (c) 2005, Herve Drolon, FreeImage Team

    Redistribution and use in source and binary forms, with or without
    modification, are permitted provided that the following conditions
    are met:
    1. Redistributions of source code must retain the above copyright
       notice, this list of conditions and the following disclaimer.
    2. Redistributions in binary form must reproduce the above copyright
       notice, this list of conditions and the following disclaimer in the
       documentation and/or other materials provided with the distribution.

    THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS `AS IS'
    AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
    IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE
    ARE DISCLAIMED.  IN NO EVENT SHALL THE COPYRIGHT OWNER OR CONTRIBUTORS BE
    LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR
    CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF
    SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS
    INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN
    CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE)
    ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE
    POSSIBILITY OF SUCH DAMAGE.

Condition 2 asks the notice in the documentation of a binary that holds
the code. The release's copyright file (`ci/debian-copyright.py`) is
written from the crates' licences and does not read this file yet: that
is the block pdfcodecs's open finding, in its report.

### The colour profiles

`data/profiles/` carries two of upstream's `assets/`, byte for byte, with
upstream's `assets/README.md` and `assets/LICENSE.txt` beside them (CC0
1.0 Universal): `ProPhoto-v2-micro.icc`, the profile of ROMM-RGB, from
<https://github.com/saucecontrol/Compact-ICC-Profiles>, and `LAB.icc`,
the profile of `CIELab` with D50, which upstream made with lcms. They are
the colour spaces `ColourSpace::Icc` hands on where a JP2 file names
ROMM-RGB or `CIELab` by enumeration. `CGATS001Compat-v2-micro.icc` is not
taken: upstream uses it only in its `image` integration, for CMYK.

## What was taken, file by file

One line per upstream file of hayro-jpeg2000 and the module of this crate
that follows it. What is atomos's own throughout: the budget
(`atomos-budget`) every read and decode draws on -- the decode's bytes
reckoned from the header and reserved before any plane exists, every list
whose length the codestream decides reserved as it grows (`atomos-budget`'s
`HeldVec`), the work spent per tile, tile-part, packet, precinct,
code-block, row and 1,024 samples (`work`) -- in place of upstream's
cancellation; a grid of more
than 65,535 tiles, more than a tile-part's index names (T.800 A.4.2),
refused as the header is read, where upstream walks every tile of it; one error enum
(`error`); `#![forbid(unsafe_code)]`; checked arithmetic on every size
read from a file; no indexing that can panic on what the input chose; the
choice of the reduced resolution made exact; no strict mode; the scalar
paths alone, without SIMD; and the code base's names.

- `src/lib.rs` -> the crate root (`Image`, `Settings`, `ColourSpace`,
  `Decoded`) and `conversion` (the palette resolved, the channels ordered
  by the channel definition, sYCC, YCCK and `CIELab` converted, the
  planes interleaved into 8-bit samples).
- `src/error.rs` -> `error`: upstream's seven nested enums made one.
- `src/reader.rs` -> `reader`: its `BitReader` named `CodestreamReader`,
  for what it reads -- a codestream's fields, markers and stuffed
  packet-header bits -- apart from the other codecs' bit readers.
- `src/cancel.rs` -> not taken: replaced by `atomos-budget`'s ticket and
  `HeldVec`, and `work` (atomos's own).
- `src/math.rs` -> not taken as a module: its SIMD types (`fearless_simd`)
  go; its scalar arithmetic is inlined where it is used, in
  `codestream::wavelet`, `codestream::component_transform`,
  `codestream::bitplane`, `conversion` and `codestream::power_of_two`.
- `src/sync.rs` -> not taken: the decoder shares nothing between threads.
- `src/integration.rs` -> not taken: the `image` crate's decoding hook and
  its colour management by `moxcms`; the PDF side manages colour.
- `src/j2c/mod.rs` -> `codestream`.
- `src/j2c/codestream.rs` -> `codestream::header`: the main header's
  markers.
- `src/j2c/tile.rs` -> `codestream::tile`.
- `src/j2c/rect.rs` -> `codestream::rectangle`.
- `src/j2c/build.rs` -> `codestream::structure`.
- `src/j2c/progression.rs` -> `codestream::progression`.
- `src/j2c/segment.rs` -> `codestream::packet`.
- `src/j2c/tag_tree.rs` -> `codestream::tag_tree`.
- `src/j2c/arithmetic_decoder.rs` -> `codestream::arithmetic`: the MQ
  decoder of T.800 Annex C, kept in this crate apart from JBIG2's.
- `src/j2c/bitplane.rs` -> `codestream::bitplane`.
- `src/j2c/decode.rs` -> `codestream::decode`.
- `src/j2c/idwt.rs` -> `codestream::wavelet`.
- `src/j2c/mct.rs` -> `codestream::component_transform`.
- `src/jp2/mod.rs` -> `jp2`.
- `src/jp2/box.rs` -> `jp2::boxes`.
- `src/jp2/colr.rs` and `src/jp2/icc.rs` -> `jp2::colour`.
- `src/jp2/cdef.rs` -> `jp2::channel_definition`.
- `src/jp2/cmap.rs` -> `jp2::component_mapping`.
- `src/jp2/pclr.rs` -> `jp2::palette`.

Atomos's own, with no upstream file: `work`.

Ported from upstream after the commit taken: 2d9c177 (#2209,
2026-12-24), a code-block using more than 31 bit-planes refused
(`Error::TooManyBitplanes`), one whose sub-band states more but which uses
fewer decoded -- here without upstream's bound of 32 on what a sub-band
states. atomos's own beyond upstream: quality layers up to T.800's 65,535
(upstream refuses more than 32), each code-block's segments linked in the
order of its packets instead of a record for every layer; a precision of
32 to 38 bits refused as unsupported; Lblock and a segment's length past
32 bits and a code-block's coding passes past 255 refused by name
(`Error::TooManyLengthBits`, `Error::TooManyCodingPasses`); a work unit
per code-block a packet visits; the data's end said as
`Error::Truncated`, and a decode cut short said by `Decoded::complete`.

Not taken beyond those: `examples/png.rs` (a command-line example on the
`image` crate), every cargo feature (`std`, `simd`, `jxl-simd`, `image`), the
dependencies `fearless_simd`, `jxl_simd`, `moxcms` and `image`, the
public `ComponentData`, `DecodedImage` and `DecoderContext` (the decode
returns 8-bit samples alone; the high-bit path is M22.210's), and the
`strict` setting (one way: lenient, as PDF needs).

## The tests and their fixtures

Upstream's tests live in `tests/`, its `#[cfg(test)]` modules in `src/`.
Each upstream test file and where its tests are here, as sentences of
their own:

- `tests/main.rs` (the harness) -> `tests/common/mod.rs`: the reference
  pictures read by the png crate, each decode on a budget of its own
  whose bytes are checked to come back.
- `tests/codestream.rs` -> `tests/codestream.rs`; its `signed_16_samples`
  and the range check of `out_of_range` and `out_of_range_signed` read
  the planes, which are not public here, and are the unit tests of this
  crate's module `codestream`.
- `tests/code_blocks.rs` -> `tests/code_blocks.rs`; not applicable:
  `bypass_data_exhausted_strict` (no strict mode).
- `tests/packets.rs` -> `tests/packets.rs`.
- `tests/tile_parts.rs` -> `tests/tile_parts.rs`.
- `tests/mct.rs` -> `tests/mct.rs`.
- `tests/quantization.rs` and `tests/roi.rs` -> `tests/quantisation.rs`.
- `tests/jp2.rs` -> `tests/jp2.rs`, the header's colour space and alpha
  checked beside the samples.
- `tests/palette.rs` -> `tests/palette.rs`.
- `tests/errors.rs` -> `tests/errors.rs` (the errors as values of one
  enum) and `tests/palette.rs` (`palette_column_too_deep` decoded
  leniently); not applicable: the strict `palette_column_too_deep` (no
  strict mode) and `store_u8_into_short_buffer` (the decode makes its own
  buffer).
- `tests/wavelet.rs` -> `tests/scaling.rs`, with the reduction chosen
  exactly and the metamorphic relation between a reduced and a full
  decode.
- `tests/integration.rs` -> `tests/colour.rs`: its streams read for the
  colour space, profile and alpha the header gives, the samples that
  need no colour management against upstream's references, and streams
  of the same picture against each other. Upstream's colour-managed
  references (moxcms to sRGB) are not taken: atomos hands on the samples
  and the colour space, and the PDF side manages colour.
- `tests/cancel.rs` -> `tests/budget.rs`: a stale ticket stops the read
  and the decode; with the budget's bytes and fuel at their boundaries.

Atomos's own test files: `tests/budget.rs` beyond the cancellation,
`tests/crafted.rs`, `tests/faults.rs` and `tests/properties.rs`.

`tests/fixtures/streams/` holds all 224 of upstream's `tests/streams/`
(3,248,220 bytes) and `tests/fixtures/references/` 67 of its 75
`tests/references/` (252,332 bytes), each byte for byte: every one a test
here reads. The eight not taken are the colour-managed references of
`integration.rs` (`integration_cmyk`, `integration_cmyk_alpha`,
`integration_icc_rgb`, `integration_icc_gray`, `integration_colr_cielab`,
`integration_colr_cielab_alpha`, `integration_colr_cielab_16bit`,
`integration_colr_cielab_31bit`). Upstream's `tests/README.md` travels as
`tests/fixtures/streams/README.md`, word for word: the streams are made by the
test generator of the `hayro-testgen` branch of OpenJPEG, which draws the
references too, and its table names, test by test, the files of
SerenityOS, OpenJPEG and hayro's own whose coverage each test took over.

## Not taken

What of its upstream's `src/` the crate did not take, a unit each, and why
(CONTRIBUTING §5d rule 47; the units are `ci/adopted/hayro-jpeg2000.units`).

- `hayro-jpeg2000:src/cancel.rs` -- replaced by `atomos-budget`'s ticket and `HeldVec`, and `work`, atomos's own
- `hayro-jpeg2000:src/integration.rs` -- the `image` crate's decoding hook and its colour management by `moxcms`; the PDF side manages colour
- `hayro-jpeg2000:src/math.rs` -- its SIMD types (`fearless_simd`) go; its scalar arithmetic is inlined where it is used
- `hayro-jpeg2000:src/sync.rs` -- the decoder shares nothing between threads

## Files

- `hayro-jpeg2000:src/lib.rs` -> `src/lib.rs` -- the crate root: `Image`, `Settings`, `ColourSpace`, `Decoded`
- `hayro-jpeg2000:src/lib.rs` -> `src/conversion.rs` -- the palette resolved, the channels ordered by the channel definition, sYCC, YCCK and `CIELab` converted, the planes interleaved into 8-bit samples
- `hayro-jpeg2000:src/error.rs` -> `src/error.rs` -- upstream's seven nested enums made one
- `hayro-jpeg2000:src/reader.rs` -> `src/reader.rs`
- `hayro-jpeg2000:src/j2c/mod.rs` -> `src/codestream/mod.rs`
- `hayro-jpeg2000:src/j2c/codestream.rs` -> `src/codestream/header.rs` -- the main header's markers
- `hayro-jpeg2000:src/j2c/tile.rs` -> `src/codestream/tile.rs`
- `hayro-jpeg2000:src/j2c/rect.rs` -> `src/codestream/rectangle.rs`
- `hayro-jpeg2000:src/j2c/build.rs` -> `src/codestream/structure.rs`
- `hayro-jpeg2000:src/j2c/progression.rs` -> `src/codestream/progression.rs`
- `hayro-jpeg2000:src/j2c/segment.rs` -> `src/codestream/packet.rs`
- `hayro-jpeg2000:src/j2c/tag_tree.rs` -> `src/codestream/tag_tree.rs`
- `hayro-jpeg2000:src/j2c/arithmetic_decoder.rs` -> `src/codestream/arithmetic.rs` -- the MQ decoder of T.800 Annex C, kept in this crate apart from JBIG2's
- `hayro-jpeg2000:src/j2c/bitplane.rs` -> `src/codestream/bitplane.rs`
- `hayro-jpeg2000:src/j2c/decode.rs` -> `src/codestream/decode.rs`
- `hayro-jpeg2000:src/j2c/idwt.rs` -> `src/codestream/wavelet.rs` -- its scalar path alone
- `hayro-jpeg2000:src/j2c/mct.rs` -> `src/codestream/component_transform.rs` -- its scalar path alone
- `hayro-jpeg2000:src/jp2/mod.rs` -> `src/jp2/mod.rs`
- `hayro-jpeg2000:src/jp2/box.rs` -> `src/jp2/boxes.rs`
- `hayro-jpeg2000:src/jp2/colr.rs` -> `src/jp2/colour.rs`
- `hayro-jpeg2000:src/jp2/icc.rs` -> `src/jp2/colour.rs`
- `hayro-jpeg2000:src/jp2/cdef.rs` -> `src/jp2/channel_definition.rs`
- `hayro-jpeg2000:src/jp2/cmap.rs` -> `src/jp2/component_mapping.rs`
- `hayro-jpeg2000:src/jp2/pclr.rs` -> `src/jp2/palette.rs`
- own -> `src/work.rs` -- the work every decode spends, in place of hayro-jpeg2000's `cancel` module
