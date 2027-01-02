# Attribution

| Upstream | Source | Version | Follows | Licence |
| --- | --- | --- | --- | --- |
| hayro-jpeg2000 | git+https://github.com/LaurenzV/hayro | abc33a272b68c018b12c9f56b918925fe97e54d4 | abc33a272b68c018b12c9f56b918925fe97e54d4 | Apache-2.0 OR MIT |

This crate, atomos's one decoder of JPEG 2000 (ITU-T T.800: raw
codestreams and JP2 files), is adopted code: the crate `hayro-jpeg2000`
of **hayro** (repository <https://github.com/LaurenzV/hayro>), taken in,
restructured and held to atomos's whole standard, as [decision
0254](../../docs/decisions/0254-atomos-reads-edits-and-signs-pdf-with-its-own-engine-adopted-from-hayro.md)
and decision 0149 record (roadmap M22.188). It decodes the images of
PDF's `JPXDecode` filter for `atomos-pdf-image`. hayro is named here as
the origin only; the code is atomos's own, and compatible with nothing
upstream.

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
Authors. Every source file of this crate says in its first paragraph which
file of hayro-jpeg2000 it follows and what is atomos's own, and this
record says what atomos changed (Apache-2.0 section 4(b)).

### The notices that apply

hayro's `NOTICE.md` names code adapted from PDFBox, pdf.js and the png
crate. None of it is in hayro-jpeg2000, so none of those notices pertains
to this crate (Apache-2.0 section 4(d)).

Two places of upstream's source name OpenJPEG (BSD 2-Clause), and upstream
carries no notice of OpenJPEG's for them. `src/lib.rs` marks the
normalisation of `CIELab` to the profile's ranges "Copied from OpenJPEG";
this crate's `conversion::normalise_lab` follows it. `src/j2c/bitplane.rs`
says its fast path "borrows some core ideas from the OpenJPEG
implementation (e.g. the idea to bitpack state into u32)"; this crate's
`codestream::bitplane::fast_path` follows it.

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
written from the crates' licences and does not read this file, so the
notice does not reach a binary's documentation yet; roadmap M3.346
carries it there.

### The colour profiles

`data/profiles/` carries two of upstream's `hayro-jpeg2000/assets/`, byte
for byte, with upstream's `assets/README.md` and `assets/LICENSE.txt`
beside them (CC0 1.0 Universal): `ProPhoto-v2-micro.icc`, the profile of
ROMM-RGB, from <https://github.com/saucecontrol/Compact-ICC-Profiles>, and
`LAB.icc`, the profile of `CIELab` with D50, which upstream made with
lcms. They are the colour spaces `ColourSpace::Icc` hands on where a JP2
file names ROMM-RGB or `CIELab` by enumeration.
`CGATS001Compat-v2-micro.icc` is not taken: upstream uses it only in its
`image` integration, for CMYK.

## What atomos changed

The code follows hayro's commit `abc33a272b68c018b12c9f56b918925fe97e54d4`
of its `main` ("hayro-syntax: Remove the type parameter of `MaybeRef`"),
the commit every hayro crate of atomos follows. hayro publishes
`hayro-jpeg2000` on crates.io; the release nearest below the commit is
0.6.0 (`published`; crates.io's `hayro-jpeg2000-0.6.0.crate`, SHA-256
`a290bb5f51468fc428edf8099674e85ce10fdf5257d9b3cc144a3b7eb94f1776`, the
manifest's `checksum`), by which an advisory judges the code. The commit
is 22 commits to `hayro-jpeg2000` after that release, and the code is
taken at it for what those commits carry: among them the component
transform applied per tile (`9e1b1eca6a9a`), the overflow of the
`CIELab` conversion with 31-bit components mended (`6010815a62ca`), and
the regenerated test streams and references.
`ci/adopted/hayro-jpeg2000.sha256` keeps the followed files at the commit,
their paths from the repository's root, and
`ci/adopted/hayro-jpeg2000.units` its units there. The upstream watch
reads hayro's commits after this one that change a kept file, or whose
subject names this crate as hayro writes its subjects (`hayro-jpeg2000:
...`), each a work item (roadmap M24.9).

Of hayro's commits after the one followed, `2d9c177825d0` refuses a
code-block of more than 31 bit-planes, as T.800 Annex E needs one bit for
the sign; this crate takes it (`## Changes taken`). `e189820e21fb` reorders the channels without cloning them, which
`src/conversion.rs` does already.

What is atomos's own throughout: the budget (`atomos-budget`) every read
and decode draws on -- the decode's bytes reckoned from the header and
reserved before any plane exists, every list whose length the codestream
decides reserved as it grows (`atomos-budget`'s
`HeldVec`), the work spent per tile,
tile-part, packet, precinct, code-block, row and 1,024 samples (`work`) -- in place
of upstream's cancellation; a grid of more than 65,535 tiles, more than a
tile-part's index names (T.800 A.4.2), refused as the header is read,
where upstream walks every tile of it; one error enum (`error`);
`#![forbid(unsafe_code)]`; checked arithmetic on every size read from a
file; no indexing that can panic on what the input chose; the choice of
the reduced resolution made exact; no strict mode; the scalar paths
alone, without SIMD; and the code base's names.

Beyond upstream: quality layers up to T.800's 65,535
(upstream refuses more than 32), each code-block's segments linked in the
order of its packets instead of a record for every layer; a precision of
32 to 38 bits refused as unsupported; Lblock and a segment's length past
32 bits and a code-block's coding passes past 255 refused by name
(`Error::TooManyLengthBits`, `Error::TooManyCodingPasses`); a work unit
per code-block a packet visits; the data's end said as
`Error::Truncated`, and a decode cut short said by `Decoded::complete`.

The interface is cut to what PDF needs: `Image` read from a JP2 file or a
raw codestream, `Settings`, `ColourSpace` and `Decoded`, 8-bit samples
interleaved, in place of upstream's `DecodedImage`, `ComponentData` and
`DecoderContext` (the high-bit path is roadmap M22.210's); `conversion`
resolves the palette, orders the channels by the channel definition,
converts sYCC, YCCK and `CIELab` and interleaves the planes. Its sYCC and
YCCK conversions and the irreversible component transform's weights are
not taken: they are `atomos-colour`'s one conversion of Y'CbCr, BT.601's in
full range (coretech-r57 T-1, norms-r25-3), the DC level shift and the
reversible transform staying T.800's here. Upstream's
`src/math.rs` is not taken as a module: its SIMD types (`fearless_simd`)
go, and its scalar arithmetic is inlined where it is used, in
`codestream::wavelet`, `codestream::component_transform`,
`codestream::bitplane`, `conversion` and `codestream::power_of_two`. The
MQ decoder of T.800 Annex C stays in this crate, apart from JBIG2's.

Not taken beyond the units of `## Not taken`: `examples/png.rs` (a
command-line example on the `image` crate), every cargo feature (`std`,
`simd`, `jxl-simd`, `image`), the dependencies `fearless_simd`,
`jxl_simd`, `moxcms` and `image`, and the `strict` setting (one way:
lenient, as PDF needs).

No product crate calls this crate yet: it is adopted ahead of its
callers. It is linked only through `atomos-pdf-image`, which the fuzz
targets alone link; the row of `atomos-pdf-image` in
`ci/dependency-direction.tsv` admits it -- "No row links it before roadmap
M22.402 (its codecs' conformance and differential tests) is done: the
decoders read hostile files" -- and the code that will call it is the PDF
interpreter of roadmap M22.192, which draws a page's images through
`atomos-pdf-image`.

## Changes taken

- `hayro-jpeg2000` pull request 2209, commit `2d9c177825d0` -> `src/codestream/bitplane.rs`, `src/error.rs`, `tests/crafted.rs` -- a code-block using more than 31 bit-planes refused (`Error::TooManyBitplanes`), as T.800 Annex E needs one bit of a coefficient for its sign, and one whose sub-band states more but which uses fewer decoded; here without upstream's bound of 32 on what a sub-band states (REQ-PDF-19)
- `hayro-jpeg2000` issue 1549 -> `src/lib.rs`, `tests/budget.rs` -- a codestream of 97 bytes stating 100,000 by 100,000 samples makes upstream allocate its whole decoded image (about 95 GB), no budget holding the planes; the issue is open at the commit followed, and this crate reckons the planes' bytes from the header and asks its budget for them before any plane exists, `tests/budget.rs` holding a codestream of the same shape to it (REQ-PDF-17)

## Upstream tests

Upstream's tests are one target, `hayro-jpeg2000/tests/main.rs`, and its
modules, 244 tests in 13 files, and the `#[cfg(test)]` modules of
`src/j2c/tile.rs` and `src/math.rs`, 3 tests. Five are not ported, each
below with its reason; atomos's own test files beside the ports are
`tests/budget.rs` beyond the cancellation, `tests/crafted.rs`,
`tests/faults.rs` and `tests/properties.rs`.

`tests/fixtures/streams/` holds all 224 of upstream's
`hayro-jpeg2000/tests/streams/` (3,248,220 bytes) and
`tests/fixtures/references/` 67 of its 75 `tests/references/` (252,332
bytes), each byte for byte: every one a test here reads. The eight not
taken are the colour-managed references of `integration.rs`
(`integration_cmyk`, `integration_cmyk_alpha`, `integration_icc_rgb`,
`integration_icc_gray`, `integration_colr_cielab`,
`integration_colr_cielab_alpha`, `integration_colr_cielab_16bit`,
`integration_colr_cielab_31bit`). Upstream's `tests/README.md` travels as
`tests/fixtures/streams/README.md`, word for word: the streams are made by
the test generator of the `hayro-testgen` branch of OpenJPEG, which draws
the references too, and its table names, test by test, the files of
SerenityOS, OpenJPEG and hayro's own whose coverage each test took over.

hayro keeps the reproducers of its decoders' faults outside the crate,
in its workspace's `tests/pdfs/load/`, which `tests/tests/load.rs` loads
at the commit followed: each `.jp2` read with `Image::new` and decoded,
each PDF rendered. Twenty-two JPEG 2000 files and seventeen PDFs holding a
`/JPXDecode` image reach the code adopted. None is carried here yet, and
none is byte for byte a fixture of this crate. Upstream's commit
`715b154b4b61`, after the one followed, moves three of the files into
`hayro-jpeg2000/tests/streams/` under tests of their own, adds a new
`malformed_max_resolution_reached.j2k`, and deletes the other nineteen
files and sixteen of the PDFs; `issue391.pdf` left the workspace's load tests with
`72ede87bbf25` before it. Each is a line below: roadmap M22.402, which
holds the codecs to their standards, brings each stream that reaches this
crate in as a named test, refused or decoded within its budget, and as a
seed of the fuzz target `decode_jpeg2000`.

- `hayro-jpeg2000:hayro-jpeg2000/tests/main.rs` -> `tests/common/mod.rs` -- the harness, holding no test of its own: the reference pictures read by the png crate, each decode on a budget of its own whose bytes are checked to come back
- `hayro-jpeg2000:hayro-jpeg2000/tests/codestream.rs` -> `tests/codestream.rs` -- its 64 tests one to one, named as sentences, but `signed_16_samples` and the range check of `out_of_range` and `out_of_range_signed`, which read the planes, not public here, and are unit tests of `src/codestream/mod.rs` (the lines below)
- `hayro-jpeg2000:hayro-jpeg2000/tests/codestream.rs` `signed_16_samples` -> `src/codestream/mod.rs` `signed_samples_are_the_unsigned_ones_less_half_their_range`
- `hayro-jpeg2000:hayro-jpeg2000/tests/codestream.rs` `out_of_range` -> `tests/codestream.rs`, `src/codestream/mod.rs` `samples_carried_out_of_range_are_held_within_it` -- the picture against its reference in `tests/codestream.rs`'s `samples_out_of_range_are_clamped_to_their_reference`
- `hayro-jpeg2000:hayro-jpeg2000/tests/codestream.rs` `out_of_range_signed` -> `tests/codestream.rs`, `src/codestream/mod.rs` `samples_carried_out_of_range_are_held_within_it` -- the picture against its reference in `tests/codestream.rs`'s `signed_samples_out_of_range_are_clamped_to_their_reference`
- `hayro-jpeg2000:hayro-jpeg2000/tests/code_blocks.rs` -> `tests/code_blocks.rs` -- its tests one to one, named as sentences, but `bypass_data_exhausted_strict` (the line below)
- `hayro-jpeg2000:hayro-jpeg2000/tests/code_blocks.rs` `bypass_data_exhausted_strict` -- not ported: it asks the strict mode to refuse a bypass that runs out of data, and the crate has no strict mode (one lenient way, decision 0254); the same stream decoded leniently is `tests/code_blocks.rs`'s `bypass_data_running_out_decode_to_their_reference`
- `hayro-jpeg2000:hayro-jpeg2000/tests/packets.rs` -> `tests/packets.rs` -- its 45 tests one to one, named as sentences
- `hayro-jpeg2000:hayro-jpeg2000/tests/tile_parts.rs` -> `tests/tile_parts.rs` -- its 19 tests one to one, named as sentences
- `hayro-jpeg2000:hayro-jpeg2000/tests/mct.rs` -> `tests/mct.rs` -- its 10 tests one to one, named as sentences
- `hayro-jpeg2000:hayro-jpeg2000/tests/quantization.rs` -> `tests/quantisation.rs` -- its 10 tests one to one, named as sentences
- `hayro-jpeg2000:hayro-jpeg2000/tests/roi.rs` `reversible` -> `tests/quantisation.rs` `a_region_of_interest_decodes_to_its_reference`
- `hayro-jpeg2000:hayro-jpeg2000/tests/roi.rs` `tile_part_override` -> `tests/quantisation.rs` `a_tile_parts_rgn_overrides_the_main_headers`
- `hayro-jpeg2000:hayro-jpeg2000/tests/roi.rs` `irreversible` -> `tests/quantisation.rs` `an_irreversible_region_of_interest_decodes_to_its_reference`
- `hayro-jpeg2000:hayro-jpeg2000/tests/jp2.rs` -> `tests/jp2.rs` -- its 26 tests one to one, the header's colour space and alpha checked beside the samples
- `hayro-jpeg2000:hayro-jpeg2000/tests/palette.rs` -> `tests/palette.rs` -- its 10 tests one to one, named as sentences
- `hayro-jpeg2000:hayro-jpeg2000/tests/errors.rs` `too_few_exponents` -> `tests/errors.rs` `too_few_quantisation_exponents_are_refused`
- `hayro-jpeg2000:hayro-jpeg2000/tests/errors.rs` `palette_empty_cmap` -> `tests/errors.rs` `a_palette_with_an_empty_component_mapping_is_refused`
- `hayro-jpeg2000:hayro-jpeg2000/tests/errors.rs` `reduced_below_tile_levels` -> `tests/errors.rs` `a_reduction_below_a_tiles_levels_is_refused`
- `hayro-jpeg2000:hayro-jpeg2000/tests/errors.rs` `jp2_invalid_codestream` -> `tests/errors.rs` `a_codestream_box_with_a_broken_cod_is_refused`
- `hayro-jpeg2000:hayro-jpeg2000/tests/errors.rs` `palette_column_too_deep` -> `tests/palette.rs` `a_palette_column_too_deep_is_ignored` -- its stream decoded leniently, the column ignored; upstream's strict refusal does not apply, the crate having no strict mode
- `hayro-jpeg2000:hayro-jpeg2000/tests/errors.rs` `store_u8_into_short_buffer` -- not ported: it hands `DecodedImage::store_u8_into` a buffer too short, and the crate keeps no such call: the decode makes its own buffer (`Decoded::samples`)
- `hayro-jpeg2000:hayro-jpeg2000/tests/wavelet.rs` `reduced_resolution_1` -> `tests/scaling.rs` `half_the_size_decodes_to_upstreams_first_reduction`
- `hayro-jpeg2000:hayro-jpeg2000/tests/wavelet.rs` `reduced_resolution_2` -> `tests/scaling.rs` `a_quarter_of_the_size_decodes_to_upstreams_second_reduction`
- `hayro-jpeg2000:hayro-jpeg2000/tests/wavelet.rs` `reduced_resolution_3` -> `tests/scaling.rs` `an_eighth_of_the_size_decodes_to_upstreams_third_reduction`
- `hayro-jpeg2000:hayro-jpeg2000/tests/wavelet.rs` `reduced_resolution_4` -> `tests/scaling.rs` `a_sixteenth_of_the_size_decodes_to_upstreams_fourth_reduction`
- `hayro-jpeg2000:hayro-jpeg2000/tests/wavelet.rs` `reduced_lowest` -> `tests/scaling.rs` `the_smallest_size_decodes_to_upstreams_lowest_resolution`
- `hayro-jpeg2000:hayro-jpeg2000/tests/wavelet.rs` `reduced_subsampled` -> `tests/scaling.rs` `a_subsampled_image_at_an_offset_decodes_reduced_to_its_reference`
- `hayro-jpeg2000:hayro-jpeg2000/tests/wavelet.rs` `reduced_offset` -> `tests/scaling.rs` `an_image_at_a_large_offset_decodes_reduced_to_its_reference`
- `hayro-jpeg2000:hayro-jpeg2000/tests/wavelet.rs` `reduced_precinct_limited` -> `tests/scaling.rs` `precincts_limiting_code_blocks_decode_reduced_to_their_reference`
- `hayro-jpeg2000:hayro-jpeg2000/tests/wavelet.rs` `reduced_target_larger_than_image` -> `tests/scaling.rs` `a_size_larger_than_the_image_decodes_at_the_full_resolution`
- `hayro-jpeg2000:hayro-jpeg2000/tests/wavelet.rs` `reduced_palette` -> `tests/scaling.rs` `an_image_with_a_palette_decodes_at_the_full_resolution`
- `hayro-jpeg2000:hayro-jpeg2000/tests/wavelet.rs` `reduced_per_component_levels` -> `tests/scaling.rs` `components_of_differing_levels_decode_reduced_to_their_reference`
- `hayro-jpeg2000:hayro-jpeg2000/tests/integration.rs` `gray_alpha` -> `tests/jp2.rs` `grey_with_alpha_decodes_to_its_reference` -- the same stream and reference as `jp2.rs`'s test
- `hayro-jpeg2000:hayro-jpeg2000/tests/integration.rs` `scaled_12bit` -> `tests/codestream.rs` `twelve_bit_samples_decode_to_their_reference` -- the same stream and reference as `codestream.rs`'s `precision_12`
- `hayro-jpeg2000:hayro-jpeg2000/tests/integration.rs` `scaled_mixed` -> `tests/jp2.rs` `a_bits_per_component_box_decodes_to_its_reference` -- the same stream and reference as `jp2.rs`'s test
- `hayro-jpeg2000:hayro-jpeg2000/tests/integration.rs` `cmyk` -> `tests/colour.rs` `a_cmyk_file_is_cmyk` -- the colour space the header gives in place of upstream's colour-managed reference (moxcms to sRGB): atomos hands on the samples and the colour space, and the PDF side manages colour
- `hayro-jpeg2000:hayro-jpeg2000/tests/integration.rs` `cmyk_alpha` -> `tests/colour.rs` `a_cmyk_file_with_alpha_is_cmyk_with_alpha` -- the colour space and alpha in place of the colour-managed reference
- `hayro-jpeg2000:hayro-jpeg2000/tests/integration.rs` `icc_rgb` -> `tests/colour.rs` `an_rgb_profile_is_handed_on_with_its_channels` -- the profile handed on in place of the colour-managed reference
- `hayro-jpeg2000:hayro-jpeg2000/tests/integration.rs` `icc_method_3_ignored` -> `tests/colour.rs` `a_profile_of_method_3_is_ignored`
- `hayro-jpeg2000:hayro-jpeg2000/tests/integration.rs` `cmyk_method_3_ignored` -> `tests/colour.rs` `a_cmyk_specification_of_method_3_is_ignored`
- `hayro-jpeg2000:hayro-jpeg2000/tests/integration.rs` `colr_romm_rgb` -> `tests/colour.rs` `romm_rgb_is_handed_on_with_its_profile`
- `hayro-jpeg2000:hayro-jpeg2000/tests/integration.rs` `icc_gray` -> `tests/colour.rs` `a_grey_profile_is_handed_on_with_its_channel` -- the profile handed on in place of the colour-managed reference
- `hayro-jpeg2000:hayro-jpeg2000/tests/integration.rs` `colr_cielab` -> `tests/colour.rs` `cielab_is_handed_on_with_its_profile` -- the colour space and profile in place of the colour-managed reference
- `hayro-jpeg2000:hayro-jpeg2000/tests/integration.rs` `colr_cielab_alpha` -> `tests/colour.rs` `cielab_is_handed_on_with_its_profile`
- `hayro-jpeg2000:hayro-jpeg2000/tests/integration.rs` `colr_cielab_16bit` -> `tests/colour.rs` `cielab_is_handed_on_with_its_profile`
- `hayro-jpeg2000:hayro-jpeg2000/tests/integration.rs` `colr_cielab_signed` -> `tests/colour.rs` `signed_cielab_decodes_as_unsigned_cielab` -- its samples against the unsigned stream's, and its colour space and profile in `cielab_is_handed_on_with_its_profile`
- `hayro-jpeg2000:hayro-jpeg2000/tests/integration.rs` `colr_cielab_31bit` -> `tests/colour.rs` `cielab_is_handed_on_with_its_profile`
- `hayro-jpeg2000:hayro-jpeg2000/tests/integration.rs` `icc_invalid` -> `tests/colour.rs` `a_profile_naming_no_space_is_taken_for_rgb`
- `hayro-jpeg2000:hayro-jpeg2000/tests/cancel.rs` `cancelled` -> `tests/budget.rs` `a_request_made_stale_before_the_decode_stops_it` -- with `a_request_made_stale_before_the_read_stops_it`: a stale ticket of `atomos_budget` stops the read and the decode, the budget's bytes and fuel held at their boundaries beside it
- `hayro-jpeg2000:hayro-jpeg2000/src/j2c/tile.rs` `test_jpeg2000_standard_example_b4` -> `src/codestream/tile.rs` `the_tiles_of_t800_b4_have_the_rectangles_the_standard_gives`
- `hayro-jpeg2000:hayro-jpeg2000/src/math.rs` `active_level_matches_scalar` -- not ported: it holds `math.rs`'s SIMD dispatch to its scalar path, and the crate keeps the scalar path alone (`## Not taken`: `hayro-jpeg2000:hayro-jpeg2000/src/math.rs`)
- `hayro-jpeg2000:hayro-jpeg2000/src/math.rs` `all_jxl_descriptors_match_scalar` -- not ported: it holds the `jxl_simd` kernels to the scalar path, and the crate keeps the scalar path alone (`## Not taken`: `hayro-jpeg2000:hayro-jpeg2000/src/math.rs`)
- `hayro-jpeg2000:tests/pdfs/load/bitplane_overflow.jp2` -- not ported: a reproducer of a fault of the decoder, which upstream's load harness decodes whole; roadmap M22.402 brings it in as a named test and a seed of `decode_jpeg2000`
- `hayro-jpeg2000:tests/pdfs/load/different_resolution_levels.jp2` -- not ported: a reproducer of a fault of the decoder, which upstream's load harness decodes whole; roadmap M22.402 brings it in as a named test and a seed of `decode_jpeg2000`
- `hayro-jpeg2000:tests/pdfs/load/exponent_oob.jp2` -- not ported: a reproducer of a fault of the decoder, which upstream's load harness decodes whole; roadmap M22.402 brings it in as a named test and a seed of `decode_jpeg2000`
- `hayro-jpeg2000:tests/pdfs/load/exponent_underflow.jp2` -- not ported: a reproducer of a fault of the decoder, which upstream's load harness decodes whole; roadmap M22.402 brings it in as a named test and a seed of `decode_jpeg2000`
- `hayro-jpeg2000:tests/pdfs/load/gray_scale_no_alpha_with_2_channels.jp2` -- not ported: an input of the decoder's, which upstream's load harness decodes whole and `715b154b4b61` moves to `hayro-jpeg2000/tests/streams/integration_two_channels_without_alpha.jp2` under its test `integration::two_channels_without_alpha`; roadmap M22.402 brings it in as a named test and a seed of `decode_jpeg2000`
- `hayro-jpeg2000:tests/pdfs/load/idwt_capacity.jp2` -- not ported: a reproducer of a fault of the decoder, which upstream's load harness decodes whole; roadmap M22.402 brings it in as a named test and a seed of `decode_jpeg2000`
- `hayro-jpeg2000:tests/pdfs/load/image_offset_overflow.jp2` -- not ported: a reproducer of a fault of the decoder, which upstream's load harness decodes whole; roadmap M22.402 brings it in as a named test and a seed of `decode_jpeg2000`
- `hayro-jpeg2000:tests/pdfs/load/invalid_precinct_index.jp2` -- not ported: a reproducer of a fault of the decoder, which upstream's load harness decodes whole; roadmap M22.402 brings it in as a named test and a seed of `decode_jpeg2000`
- `hayro-jpeg2000:tests/pdfs/load/lab_conversion_overflow.jp2` -- not ported: a reproducer of a fault of the decoder, which upstream's load harness decodes whole; roadmap M22.402 brings it in as a named test and a seed of `decode_jpeg2000`
- `hayro-jpeg2000:tests/pdfs/load/lab_conversion_overflow_2.jp2` -- not ported: a reproducer of a fault of the decoder, which upstream's load harness decodes whole; roadmap M22.402 brings it in as a named test and a seed of `decode_jpeg2000`
- `hayro-jpeg2000:tests/pdfs/load/large_layer_count.jp2` -- not ported: a reproducer of a fault of the decoder, which upstream's load harness decodes whole; roadmap M22.402 brings it in as a named test and a seed of `decode_jpeg2000`
- `hayro-jpeg2000:tests/pdfs/load/large_tile_offsets.jp2` -- not ported: a reproducer of a fault of the decoder, which upstream's load harness decodes whole; roadmap M22.402 brings it in as a named test and a seed of `decode_jpeg2000`
- `hayro-jpeg2000:tests/pdfs/load/num_bitplanes_underflow.jp2` -- not ported: a reproducer of a fault of the decoder, which upstream's load harness decodes whole; roadmap M22.402 brings it in as a named test and a seed of `decode_jpeg2000`
- `hayro-jpeg2000:tests/pdfs/load/palette_num_components.jp2` -- not ported: an input of the decoder's, which upstream's load harness decodes whole and `715b154b4b61` moves to `hayro-jpeg2000/tests/streams/integration_palette_num_components.jp2` under its test `integration::palette_num_components`, 119 by 101 pixels of 3 channels; roadmap M22.402 brings it in as a named test and a seed of `decode_jpeg2000`
- `hayro-jpeg2000:tests/pdfs/load/pow2_overflow.jp2` -- not ported: a reproducer of a fault of the decoder, which upstream's load harness decodes whole; roadmap M22.402 brings it in as a named test and a seed of `decode_jpeg2000`
- `hayro-jpeg2000:tests/pdfs/load/ppx_ppy_underflow.jp2` -- not ported: a reproducer of a fault of the decoder, which upstream's load harness decodes whole; roadmap M22.402 brings it in as a named test and a seed of `decode_jpeg2000`
- `hayro-jpeg2000:tests/pdfs/load/precinct_overflow.jp2` -- not ported: a reproducer of a fault of the decoder, which upstream's load harness decodes whole; roadmap M22.402 brings it in as a named test and a seed of `decode_jpeg2000`
- `hayro-jpeg2000:tests/pdfs/load/progression_iterator_overflow.jp2` -- not ported: a reproducer of a fault of the decoder, which upstream's load harness decodes whole; roadmap M22.402 brings it in as a named test and a seed of `decode_jpeg2000`
- `hayro-jpeg2000:tests/pdfs/load/progression_iterator_overflow_2.jp2` -- not ported: a reproducer of a fault of the decoder, which upstream's load harness decodes whole; roadmap M22.402 brings it in as a named test and a seed of `decode_jpeg2000`
- `hayro-jpeg2000:tests/pdfs/load/segment_resolving_overflow.jp2` -- not ported: an input of the decoder's, which upstream's load harness decodes whole and `715b154b4b61` moves to `hayro-jpeg2000/tests/streams/malformed_coding_pass_count_overflow.jp2` under its test `malformed::coding_pass_count_overflow`; roadmap M22.402 brings it in as a named test and a seed of `decode_jpeg2000`
- `hayro-jpeg2000:tests/pdfs/load/too_many_coding_passes.jp2` -- not ported: a reproducer of a fault of the decoder, which upstream's load harness decodes whole; roadmap M22.402 brings it in as a named test and a seed of `decode_jpeg2000`
- `hayro-jpeg2000:tests/pdfs/load/unsupported_color_type.jp2` -- not ported: a reproducer of a fault of the decoder, which upstream's load harness decodes whole; roadmap M22.402 brings it in as a named test and a seed of `decode_jpeg2000`
- `hayro-jpeg2000:tests/pdfs/load/issue391.pdf` -- not ported: a PDF whose `/JPXDecode` image (and a JBIG2 image, `atomos-jbig2`'s) upstream's load harness renders, reaching this crate through `atomos-pdf-image`; roadmap M22.402 brings its JPEG 2000 stream in as a named test and a seed of `decode_jpeg2000`
- `hayro-jpeg2000:tests/pdfs/load/issue472.pdf` -- not ported: a PDF whose `/JPXDecode` image upstream's load harness renders, reaching this crate through `atomos-pdf-image`; roadmap M22.402 brings its JPEG 2000 stream in as a named test and a seed of `decode_jpeg2000`
- `hayro-jpeg2000:tests/pdfs/load/issue506.pdf` -- not ported: a PDF whose `/JPXDecode` image upstream's load harness renders, reaching this crate through `atomos-pdf-image`; roadmap M22.402 brings its JPEG 2000 stream in as a named test and a seed of `decode_jpeg2000`
- `hayro-jpeg2000:tests/pdfs/load/issue507.pdf` -- not ported: a PDF whose `/JPXDecode` image upstream's load harness renders, reaching this crate through `atomos-pdf-image`; roadmap M22.402 brings its JPEG 2000 stream in as a named test and a seed of `decode_jpeg2000`
- `hayro-jpeg2000:tests/pdfs/load/issue513.pdf` -- not ported: a PDF whose `/JPXDecode` image upstream's load harness renders, reaching this crate through `atomos-pdf-image`; roadmap M22.402 brings its JPEG 2000 stream in as a named test and a seed of `decode_jpeg2000`
- `hayro-jpeg2000:tests/pdfs/load/issue514.pdf` -- not ported: a PDF whose `/JPXDecode` image upstream's load harness renders, reaching this crate through `atomos-pdf-image`; roadmap M22.402 brings its JPEG 2000 stream in as a named test and a seed of `decode_jpeg2000`
- `hayro-jpeg2000:tests/pdfs/load/issue515.pdf` -- not ported: a PDF whose `/JPXDecode` image upstream's load harness renders, reaching this crate through `atomos-pdf-image`; roadmap M22.402 brings its JPEG 2000 stream in as a named test and a seed of `decode_jpeg2000`
- `hayro-jpeg2000:tests/pdfs/load/issue520.pdf` -- not ported: a PDF whose `/JPXDecode` image upstream's load harness renders, reaching this crate through `atomos-pdf-image`; roadmap M22.402 brings its JPEG 2000 stream in as a named test and a seed of `decode_jpeg2000`
- `hayro-jpeg2000:tests/pdfs/load/issue563.pdf` -- not ported: a PDF whose `/JPXDecode` image upstream's load harness renders, reaching this crate through `atomos-pdf-image`; roadmap M22.402 brings its JPEG 2000 stream in as a named test and a seed of `decode_jpeg2000`
- `hayro-jpeg2000:tests/pdfs/load/issue564.pdf` -- not ported: a PDF whose `/JPXDecode` image upstream's load harness renders, reaching this crate through `atomos-pdf-image`; roadmap M22.402 brings its JPEG 2000 stream in as a named test and a seed of `decode_jpeg2000`
- `hayro-jpeg2000:tests/pdfs/load/issue577.pdf` -- not ported: a PDF whose `/JPXDecode` image upstream's load harness renders, reaching this crate through `atomos-pdf-image`; roadmap M22.402 brings its JPEG 2000 stream in as a named test and a seed of `decode_jpeg2000`
- `hayro-jpeg2000:tests/pdfs/load/issue578.pdf` -- not ported: a PDF whose `/JPXDecode` image upstream's load harness renders, reaching this crate through `atomos-pdf-image`; roadmap M22.402 brings its JPEG 2000 stream in as a named test and a seed of `decode_jpeg2000`
- `hayro-jpeg2000:tests/pdfs/load/issue579.pdf` -- not ported: a PDF whose `/JPXDecode` image upstream's load harness renders, reaching this crate through `atomos-pdf-image`; roadmap M22.402 brings its JPEG 2000 stream in as a named test and a seed of `decode_jpeg2000`
- `hayro-jpeg2000:tests/pdfs/load/issue585.pdf` -- not ported: a PDF whose `/JPXDecode` image upstream's load harness renders, reaching this crate through `atomos-pdf-image`; roadmap M22.402 brings its JPEG 2000 stream in as a named test and a seed of `decode_jpeg2000`
- `hayro-jpeg2000:tests/pdfs/load/issue645.pdf` -- not ported: a PDF whose `/JPXDecode` image upstream's load harness renders, reaching this crate through `atomos-pdf-image`; roadmap M22.402 brings its JPEG 2000 stream in as a named test and a seed of `decode_jpeg2000`
- `hayro-jpeg2000:tests/pdfs/load/issue684.pdf` -- not ported: a PDF whose `/JPXDecode` image upstream's load harness renders, reaching this crate through `atomos-pdf-image`; roadmap M22.402 brings its JPEG 2000 stream in as a named test and a seed of `decode_jpeg2000`
- `hayro-jpeg2000:tests/pdfs/load/issue705.pdf` -- not ported: a PDF whose `/JPXDecode` image upstream's load harness renders, reaching this crate through `atomos-pdf-image`; roadmap M22.402 brings its JPEG 2000 stream in as a named test and a seed of `decode_jpeg2000`
- `hayro-jpeg2000` documentation examples: 1 -- the crate root's example (`Image::new`, `decode`, `data_u8`, `no_run`) ported as `src/lib.rs`'s doc test, which reads a fixture of `tests/fixtures/streams/` and runs: the size, colour space and sample count checked

## Names

- `hayro-jpeg2000:hayro-jpeg2000/src/lib.rs` `DecodeSettings` -> `src/lib.rs` `Settings`
- `hayro-jpeg2000:hayro-jpeg2000/src/lib.rs` `DecodeSettings::target_resolution` -> `src/lib.rs` `Settings::target_size` -- met exactly, where upstream's is a hint
- `hayro-jpeg2000:hayro-jpeg2000/src/lib.rs` `ColorSpace` -> `src/lib.rs` `ColourSpace`
- `hayro-jpeg2000:hayro-jpeg2000/src/lib.rs` `ColorSpace::Gray` -> `src/lib.rs` `ColourSpace::Grey`
- `hayro-jpeg2000:hayro-jpeg2000/src/lib.rs` `ColorSpace::RGB` -> `src/lib.rs` `ColourSpace::Rgb`
- `hayro-jpeg2000:hayro-jpeg2000/src/lib.rs` `ColorSpace::CMYK` -> `src/lib.rs` `ColourSpace::Cmyk`
- `hayro-jpeg2000:hayro-jpeg2000/src/lib.rs` `ColorSpace::num_channels` -> `src/lib.rs` `ColourSpace::channels`
- `hayro-jpeg2000:hayro-jpeg2000/src/lib.rs` `Image::new` -> `src/lib.rs` `Image::read`
- `hayro-jpeg2000:hayro-jpeg2000/src/lib.rs` `Image::from_codestream` -> `src/lib.rs` `Image::read_codestream`
- `hayro-jpeg2000:hayro-jpeg2000/src/lib.rs` `Image::color_space` -> `src/lib.rs` `Image::colour_space`
- `hayro-jpeg2000:hayro-jpeg2000/src/lib.rs` `Image::original_bit_depth` -> `src/lib.rs` `Image::bit_depth`
- `hayro-jpeg2000:hayro-jpeg2000/src/lib.rs` `DecodedImage::data_u8` -> `src/lib.rs` `Decoded::samples` -- the samples the decode made, in place of a conversion asked of the decoded image
- `hayro-jpeg2000:hayro-jpeg2000/src/error.rs` `DecodeError` -> `src/error.rs` `Error`
- `hayro-jpeg2000:hayro-jpeg2000/src/error.rs` `DecodeError::Cancelled` -> `src/error.rs` `Error::Stopped` -- the budget's stop
- `hayro-jpeg2000:hayro-jpeg2000/src/error.rs` `FormatError::InvalidSignature` -> `src/error.rs` `Error::NoSignature`
- `hayro-jpeg2000:hayro-jpeg2000/src/error.rs` `FormatError::InvalidFileType` -> `src/error.rs` `Error::NoFileType`
- `hayro-jpeg2000:hayro-jpeg2000/src/error.rs` `FormatError::InvalidBox` -> `src/error.rs` `Error::BrokenBox`
- `hayro-jpeg2000:hayro-jpeg2000/src/error.rs` `FormatError::MissingCodestream` -> `src/error.rs` `Error::NoCodestream`
- `hayro-jpeg2000:hayro-jpeg2000/src/error.rs` `FormatError::Unsupported` -> `src/error.rs` `Error::UnsupportedColourSpace` -- the one unsupported feature upstream raised it for, an enumerated colour space
- `hayro-jpeg2000:hayro-jpeg2000/src/error.rs` `MarkerError::Invalid` -> `src/error.rs` `Error::NoMarker`
- `hayro-jpeg2000:hayro-jpeg2000/src/error.rs` `MarkerError::Unsupported` -> `src/error.rs` `Error::UnknownMarker`
- `hayro-jpeg2000:hayro-jpeg2000/src/error.rs` `MarkerError::Expected` -> `src/error.rs` `Error::MarkerExpected`
- `hayro-jpeg2000:hayro-jpeg2000/src/error.rs` `MarkerError::Missing` -> `src/error.rs` `Error::MarkerMissing`
- `hayro-jpeg2000:hayro-jpeg2000/src/error.rs` `MarkerError::ParseFailure` -> `src/error.rs` `Error::BrokenMarker`
- `hayro-jpeg2000:hayro-jpeg2000/src/error.rs` `TileError::InvalidIndex` -> `src/error.rs` `Error::TileIndexBeyond`
- `hayro-jpeg2000:hayro-jpeg2000/src/error.rs` `TileError::InvalidOffsets` -> `src/error.rs` `Error::TileOffsetsInvalid`
- `hayro-jpeg2000:hayro-jpeg2000/src/error.rs` `TileError::PpmPptConflict` -> `src/error.rs` `Error::PpmBesidePpt`
- `hayro-jpeg2000:hayro-jpeg2000/src/error.rs` `ValidationError::InvalidDimensions` -> `src/error.rs` `Error::DimensionsInvalid`
- `hayro-jpeg2000:hayro-jpeg2000/src/error.rs` `ValidationError::TooManyChannels` -> `src/error.rs` `Error::TooManyChannels`
- `hayro-jpeg2000:hayro-jpeg2000/src/error.rs` `ValidationError::InvalidComponentMetadata` -> `src/error.rs` `Error::ComponentInvalid`
- `hayro-jpeg2000:hayro-jpeg2000/src/error.rs` `ValidationError::MissingPrecinctExponents` -> `src/error.rs` `Error::NoStepSizes` -- upstream raises it where a quantisation gives no step size
- `hayro-jpeg2000:hayro-jpeg2000/src/error.rs` `ValidationError::MissingStepSize` -> `src/error.rs` `Error::NoStepSizes`
- `hayro-jpeg2000:hayro-jpeg2000/src/error.rs` `ValidationError::InsufficientExponents` -> `src/error.rs` `Error::TooFewStepSizes`
- `hayro-jpeg2000:hayro-jpeg2000/src/error.rs` `ValidationError::InvalidExponents` -> `src/error.rs` `Error::ExponentInvalid`
- `hayro-jpeg2000:hayro-jpeg2000/src/error.rs` `DecodingError::TooManyBitplanes` -> `src/error.rs` `Error::TooManyBitplanes`
- `hayro-jpeg2000:hayro-jpeg2000/src/error.rs` `DecodingError::InvalidBitplaneCount` -> `src/error.rs` `Error::BitplaneCountInvalid`
- `hayro-jpeg2000:hayro-jpeg2000/src/error.rs` `DecodingError::InvalidPrecinct` -> `src/error.rs` `Error::PrecinctInvalid`
- `hayro-jpeg2000:hayro-jpeg2000/src/error.rs` `DecodingError::InvalidProgressionIterator` -> `src/error.rs` `Error::ProgressionInvalid`
- `hayro-jpeg2000:hayro-jpeg2000/src/error.rs` `ColorError::Mct` -> `src/error.rs` `Error::ComponentTransformImpossible`
- `hayro-jpeg2000:hayro-jpeg2000/src/error.rs` `ColorError::PaletteResolutionFailed` -> `src/error.rs` `Error::PaletteUnresolvable`
- `hayro-jpeg2000:hayro-jpeg2000/src/error.rs` `ColorError::SyccConversionFailed` -> `src/error.rs` `Error::YcbcrUnconvertible`
- `hayro-jpeg2000:hayro-jpeg2000/src/error.rs` `ColorError::LabConversionFailed` -> `src/error.rs` `Error::LabUnconvertible`
- `hayro-jpeg2000:hayro-jpeg2000/src/reader.rs` `BitReader` -> `src/reader.rs` `CodestreamReader`
- `hayro-jpeg2000:hayro-jpeg2000/src/reader.rs` `BitReader::peak_bits_with_stuffing` -> `src/reader.rs` `CodestreamReader::peek_bits_with_stuffing`
- `hayro-jpeg2000:hayro-jpeg2000/src/j2c/mod.rs` `parse_raw` -> `src/codestream/mod.rs` `read`
- `hayro-jpeg2000:hayro-jpeg2000/src/j2c/mod.rs` `ParsedCodestream` -> `src/codestream/mod.rs` `Codestream`
- `hayro-jpeg2000:hayro-jpeg2000/src/j2c/mod.rs` `ComponentData::container` -> `src/codestream/mod.rs` `ComponentData::samples` -- a plain list, not padded for SIMD
- `hayro-jpeg2000:hayro-jpeg2000/src/j2c/codestream.rs` `WaveletTransform` -> `src/codestream/header.rs` `Wavelet`
- `hayro-jpeg2000:hayro-jpeg2000/src/j2c/codestream.rs` `QuantizationStyle` -> `src/codestream/header.rs` `QuantisationStyle`
- `hayro-jpeg2000:hayro-jpeg2000/src/j2c/codestream.rs` `QuantizationStyle::NoQuantization` -> `src/codestream/header.rs` `QuantisationStyle::None`
- `hayro-jpeg2000:hayro-jpeg2000/src/j2c/codestream.rs` `QuantizationInfo` -> `src/codestream/header.rs` `QuantisationInfo`
- `hayro-jpeg2000:hayro-jpeg2000/src/j2c/codestream.rs` `QuantizationInfo::quantization_style` -> `src/codestream/header.rs` `QuantisationInfo::style`
- `hayro-jpeg2000:hayro-jpeg2000/src/j2c/codestream.rs` `ComponentSizeInfo` -> `src/codestream/header.rs` `ComponentSize`
- `hayro-jpeg2000:hayro-jpeg2000/src/j2c/codestream.rs` `ComponentInfo::wavelet_transform` -> `src/codestream/header.rs` `ComponentInfo::wavelet`
- `hayro-jpeg2000:hayro-jpeg2000/src/j2c/codestream.rs` `ComponentInfo::num_resolution_levels` -> `src/codestream/header.rs` `ComponentInfo::resolution_levels`
- `hayro-jpeg2000:hayro-jpeg2000/src/j2c/codestream.rs` `ComponentInfo::num_decomposition_levels` -> `src/codestream/header.rs` `ComponentInfo::decomposition_levels`
- `hayro-jpeg2000:hayro-jpeg2000/src/j2c/codestream.rs` `ComponentInfo::size_info` -> `src/codestream/header.rs` `ComponentInfo::size`
- `hayro-jpeg2000:hayro-jpeg2000/src/j2c/codestream.rs` `ComponentInfo::quantization_info` -> `src/codestream/header.rs` `ComponentInfo::quantisation`
- `hayro-jpeg2000:hayro-jpeg2000/src/j2c/codestream.rs` `SizeData::tile_x_coord` -> `src/codestream/header.rs` `SizeData::tile_x`
- `hayro-jpeg2000:hayro-jpeg2000/src/j2c/codestream.rs` `SizeData::tile_y_coord` -> `src/codestream/header.rs` `SizeData::tile_y`
- `hayro-jpeg2000:hayro-jpeg2000/src/j2c/codestream.rs` `SizeData::num_x_tiles` -> `src/codestream/header.rs` `SizeData::x_tile_count`
- `hayro-jpeg2000:hayro-jpeg2000/src/j2c/codestream.rs` `SizeData::num_y_tiles` -> `src/codestream/header.rs` `SizeData::y_tile_count`
- `hayro-jpeg2000:hayro-jpeg2000/src/j2c/codestream.rs` `SizeData::num_tiles` -> `src/codestream/header.rs` `SizeData::tile_count`
- `hayro-jpeg2000:hayro-jpeg2000/src/j2c/codestream.rs` `SizeData::component_sizes` -> `src/codestream/header.rs` `SizeData::components`
- `hayro-jpeg2000:hayro-jpeg2000/src/j2c/codestream.rs` `Header::size_data` -> `src/codestream/header.rs` `Header::size`
- `hayro-jpeg2000:hayro-jpeg2000/src/j2c/codestream.rs` `Header::global_coding_style` -> `src/codestream/header.rs` `Header::coding_style`
- `hayro-jpeg2000:hayro-jpeg2000/src/j2c/codestream.rs` `Header::component_infos` -> `src/codestream/header.rs` `Header::components`
- `hayro-jpeg2000:hayro-jpeg2000/src/j2c/codestream.rs` `Header::skipped_resolution_levels` -> `src/codestream/header.rs` `Header::reduction`
- `hayro-jpeg2000:hayro-jpeg2000/src/j2c/codestream.rs` `ProgressionChange::progression_order` -> `src/codestream/header.rs` `ProgressionChange::order`
- `hayro-jpeg2000:hayro-jpeg2000/src/j2c/codestream.rs` `CodingStyleDefault::num_layers` -> `src/codestream/header.rs` `CodingStyleDefault::layers`
- `hayro-jpeg2000:hayro-jpeg2000/src/j2c/codestream.rs` `CodingStyleDefault::mct` -> `src/codestream/header.rs` `CodingStyleDefault::component_transform`
- `hayro-jpeg2000:hayro-jpeg2000/src/j2c/codestream.rs` `CodingStyleDefault::component_parameters` -> `src/codestream/header.rs` `CodingStyleDefault::component`
- `hayro-jpeg2000:hayro-jpeg2000/src/j2c/codestream.rs` `CodingStyleParameters::num_decomposition_levels` -> `src/codestream/header.rs` `CodingStyleParameters::decomposition_levels`
- `hayro-jpeg2000:hayro-jpeg2000/src/j2c/codestream.rs` `CodingStyleParameters::transformation` -> `src/codestream/header.rs` `CodingStyleParameters::wavelet`
- `hayro-jpeg2000:hayro-jpeg2000/src/j2c/tile.rs` `parse` -> `src/codestream/tile.rs` `read_tiles`
- `hayro-jpeg2000:hayro-jpeg2000/src/j2c/tile.rs` `ResolutionTile::sub_band_rect` -> `src/codestream/tile.rs` `ResolutionTile::sub_band_rectangle`
- `hayro-jpeg2000:hayro-jpeg2000/src/j2c/tile.rs` `ResolutionTile::num_precincts` -> `src/codestream/tile.rs` `ResolutionTile::precinct_count`
- `hayro-jpeg2000:hayro-jpeg2000/src/j2c/tile.rs` `ResolutionTile::rect` -> `src/codestream/tile.rs` `ResolutionTile::rectangle`
- `hayro-jpeg2000:hayro-jpeg2000/src/j2c/tile.rs` `Tile::tile_parts` -> `src/codestream/tile.rs` `Tile::parts`
- `hayro-jpeg2000:hayro-jpeg2000/src/j2c/tile.rs` `Tile::component_infos` -> `src/codestream/tile.rs` `Tile::components`
- `hayro-jpeg2000:hayro-jpeg2000/src/j2c/tile.rs` `Tile::rect` -> `src/codestream/tile.rs` `Tile::rectangle`
- `hayro-jpeg2000:hayro-jpeg2000/src/j2c/tile.rs` `Tile::num_layers` -> `src/codestream/tile.rs` `Tile::layers`
- `hayro-jpeg2000:hayro-jpeg2000/src/j2c/tile.rs` `Tile::mct` -> `src/codestream/tile.rs` `Tile::component_transform`
- `hayro-jpeg2000:hayro-jpeg2000/src/j2c/tile.rs` `ComponentTile::component_info` -> `src/codestream/tile.rs` `ComponentTile::component`
- `hayro-jpeg2000:hayro-jpeg2000/src/j2c/tile.rs` `ComponentTile::rect` -> `src/codestream/tile.rs` `ComponentTile::rectangle`
- `hayro-jpeg2000:hayro-jpeg2000/src/j2c/rect.rs` `IntRect` -> `src/codestream/rectangle.rs` `Rectangle`
- `hayro-jpeg2000:hayro-jpeg2000/src/j2c/rect.rs` `IntRect::from_ltrb` -> `src/codestream/rectangle.rs` `Rectangle::from_edges`
- `hayro-jpeg2000:hayro-jpeg2000/src/j2c/rect.rs` `IntRect::from_xywh` -> `src/codestream/rectangle.rs` `Rectangle::from_corner`
- `hayro-jpeg2000:hayro-jpeg2000/src/j2c/build.rs` `Decomposition::rect` -> `src/codestream/structure.rs` `Decomposition::rectangle`
- `hayro-jpeg2000:hayro-jpeg2000/src/j2c/build.rs` `SubBand::sub_band_type` -> `src/codestream/structure.rs` `SubBand::kind`
- `hayro-jpeg2000:hayro-jpeg2000/src/j2c/build.rs` `SubBand::rect` -> `src/codestream/structure.rs` `SubBand::rectangle`
- `hayro-jpeg2000:hayro-jpeg2000/src/j2c/build.rs` `CodeBlock::rect` -> `src/codestream/structure.rs` `CodeBlock::rectangle`
- `hayro-jpeg2000:hayro-jpeg2000/src/j2c/build.rs` `CodeBlock::x_idx` -> `src/codestream/structure.rs` `CodeBlock::x`
- `hayro-jpeg2000:hayro-jpeg2000/src/j2c/build.rs` `CodeBlock::y_idx` -> `src/codestream/structure.rs` `CodeBlock::y`
- `hayro-jpeg2000:hayro-jpeg2000/src/j2c/build.rs` `CodeBlock::missing_bit_planes` -> `src/codestream/structure.rs` `CodeBlock::missing_bitplanes`
- `hayro-jpeg2000:hayro-jpeg2000/src/j2c/build.rs` `CodeBlock::number_of_coding_passes` -> `src/codestream/structure.rs` `CodeBlock::coding_passes`
- `hayro-jpeg2000:hayro-jpeg2000/src/j2c/build.rs` `CodeBlock::l_block` -> `src/codestream/structure.rs` `CodeBlock::length_bits`
- `hayro-jpeg2000:hayro-jpeg2000/src/j2c/build.rs` `CodeBlock::non_empty_layer_count` -> `src/codestream/structure.rs` `CodeBlock::non_empty_layers`
- `hayro-jpeg2000:hayro-jpeg2000/src/j2c/build.rs` `Segment::idx` -> `src/codestream/structure.rs` `Segment::index`
- `hayro-jpeg2000:hayro-jpeg2000/src/j2c/build.rs` `Segment::coding_pases` -> `src/codestream/structure.rs` `Segment::coding_passes`
- `hayro-jpeg2000:hayro-jpeg2000/src/j2c/build.rs` `Segment::data_length` -> `src/codestream/structure.rs` `Segment::length`
- `hayro-jpeg2000:hayro-jpeg2000/src/j2c/decode.rs` `TileDecompositions::sub_band_iter` -> `src/codestream/structure.rs` `TileDecompositions::sub_bands`
- `hayro-jpeg2000:hayro-jpeg2000/src/j2c/decode.rs` `DecompositionStorage` -> `src/codestream/structure.rs` `Storage`
- `hayro-jpeg2000:hayro-jpeg2000/src/j2c/progression.rs` `progression_iterator` -> `src/codestream/progression.rs` `progression`
- `hayro-jpeg2000:hayro-jpeg2000/src/j2c/progression.rs` `ProgressionData::layer_num` -> `src/codestream/progression.rs` `ProgressionData::layer`
- `hayro-jpeg2000:hayro-jpeg2000/src/j2c/segment.rs` `parse` -> `src/codestream/packet.rs` `read_packets`
- `hayro-jpeg2000:hayro-jpeg2000/src/j2c/arithmetic_decoder.rs` `ArithmeticDecoderContext` -> `src/codestream/arithmetic.rs` `Context`
- `hayro-jpeg2000:hayro-jpeg2000/src/j2c/arithmetic_decoder.rs` `ArithmeticDecoderContext::reset_with_index` -> `src/codestream/arithmetic.rs` `Context::reset_to`
- `hayro-jpeg2000:hayro-jpeg2000/src/j2c/bitplane.rs` `BitPlaneDecodeContext` -> `src/codestream/bitplane.rs` `BitPlaneDecoder` -- with `BitPlaneDecodeBuffers`
- `hayro-jpeg2000:hayro-jpeg2000/src/j2c/bitplane.rs` `decode` -> `src/codestream/bitplane.rs` `BitPlaneDecoder::decode`
- `hayro-jpeg2000:hayro-jpeg2000/src/j2c/decode.rs` `output_rect` -> `src/codestream/decode.rs` `output_rectangle`
- `hayro-jpeg2000:hayro-jpeg2000/src/j2c/idwt.rs` `IDWTOutput` -> `src/codestream/wavelet.rs` `WaveletBuffers` -- with the scratch buffers of upstream's decode context
- `hayro-jpeg2000:hayro-jpeg2000/src/jp2/mod.rs` `parse` -> `src/jp2/mod.rs` `read`
- `hayro-jpeg2000:hayro-jpeg2000/src/jp2/mod.rs` `ImageBoxes::color_specification` -> `src/jp2/mod.rs` `ImageBoxes::colour_specification`
- `hayro-jpeg2000:hayro-jpeg2000/src/jp2/colr.rs` `parse` -> `src/jp2/colour.rs` `read`
- `hayro-jpeg2000:hayro-jpeg2000/src/jp2/colr.rs` `ColorSpace` -> `src/jp2/colour.rs` `ColourSpecification`
- `hayro-jpeg2000:hayro-jpeg2000/src/jp2/colr.rs` `EnumeratedColorspace` -> `src/jp2/colour.rs` `EnumeratedColourSpace`
- `hayro-jpeg2000:hayro-jpeg2000/src/jp2/colr.rs` `CieLab::rl` -> `src/jp2/colour.rs` `CieLab::range_l`
- `hayro-jpeg2000:hayro-jpeg2000/src/jp2/colr.rs` `CieLab::ol` -> `src/jp2/colour.rs` `CieLab::offset_l`
- `hayro-jpeg2000:hayro-jpeg2000/src/jp2/colr.rs` `CieLab::ra` -> `src/jp2/colour.rs` `CieLab::range_a`
- `hayro-jpeg2000:hayro-jpeg2000/src/jp2/colr.rs` `CieLab::oa` -> `src/jp2/colour.rs` `CieLab::offset_a`
- `hayro-jpeg2000:hayro-jpeg2000/src/jp2/colr.rs` `CieLab::rb` -> `src/jp2/colour.rs` `CieLab::range_b`
- `hayro-jpeg2000:hayro-jpeg2000/src/jp2/colr.rs` `CieLab::ob` -> `src/jp2/colour.rs` `CieLab::offset_b`
- `hayro-jpeg2000:hayro-jpeg2000/src/jp2/icc.rs` `ICCMetadata::from_data` -> `src/jp2/colour.rs` `icc_channels` -- with `ICCColorSpace::num_components`: only the channel count is read
- `hayro-jpeg2000:hayro-jpeg2000/src/jp2/cdef.rs` `parse` -> `src/jp2/channel_definition.rs` `read`
- `hayro-jpeg2000:hayro-jpeg2000/src/jp2/cdef.rs` `ChannelDefinition::channel_index` -> `src/jp2/channel_definition.rs` `ChannelDefinition::channel`
- `hayro-jpeg2000:hayro-jpeg2000/src/jp2/cdef.rs` `ChannelDefinition::_association` -> `src/jp2/channel_definition.rs` `ChannelDefinition::association`
- `hayro-jpeg2000:hayro-jpeg2000/src/jp2/cmap.rs` `parse` -> `src/jp2/component_mapping.rs` `read`
- `hayro-jpeg2000:hayro-jpeg2000/src/jp2/cmap.rs` `ComponentMappingEntry` -> `src/jp2/component_mapping.rs` `ComponentMapping`
- `hayro-jpeg2000:hayro-jpeg2000/src/jp2/cmap.rs` `ComponentMappingType` -> `src/jp2/component_mapping.rs` `MappingKind`
- `hayro-jpeg2000:hayro-jpeg2000/src/jp2/cmap.rs` `ComponentMappingEntry::component_index` -> `src/jp2/component_mapping.rs` `ComponentMapping::component`
- `hayro-jpeg2000:hayro-jpeg2000/src/jp2/cmap.rs` `ComponentMappingEntry::mapping_type` -> `src/jp2/component_mapping.rs` `ComponentMapping::kind`
- `hayro-jpeg2000:hayro-jpeg2000/src/jp2/pclr.rs` `parse` -> `src/jp2/palette.rs` `read`
- `hayro-jpeg2000:hayro-jpeg2000/src/jp2/pclr.rs` `PaletteBox` -> `src/jp2/palette.rs` `Palette`
- `hayro-jpeg2000:hayro-jpeg2000/src/jp2/pclr.rs` `PaletteBox::columns` -> `src/jp2/palette.rs` `Palette::depths`

## Not taken

What of upstream's `src/` the crate did not take, a unit each of
`ci/adopted/hayro-jpeg2000.units`, and why.

- `hayro-jpeg2000:hayro-jpeg2000/src/cancel.rs` -- `CancelHandle` and its check of a flag: `atomos-budget`'s request ticket and work serve instead, spent through `src/work.rs`, and its lists held by `atomos-budget`'s `HeldVec`: a unit at least for every tile, packet, code-block and run of rows, a row priced by its samples and 16 beside them, a tag tree by its nodes (REQ-PDF-18)
- `hayro-jpeg2000:hayro-jpeg2000/src/integration.rs` -- the `image` crate's decoding hook and its colour management by `moxcms`: atomos decodes a PDF's JPEG 2000 images through `atomos-pdf-image`, and the PDF side manages colour from the colour space this crate hands on (decision 0254)
- `hayro-jpeg2000:hayro-jpeg2000/src/math.rs` -- its SIMD types (`fearless_simd`, `jxl_simd`): the scalar arithmetic is inlined where it is used, the crate forbids `unsafe`, and hayro's SIMD is left out by the owner's choice (roadmap M22.188)
- `hayro-jpeg2000:hayro-jpeg2000/src/sync.rs` -- the `Arc` or `Rc` that the cancel handle used under `no_std`: atomos always builds with `std`, the decoder shares nothing between threads, and the budget's ticket replaces the handle

## Files

- `hayro-jpeg2000:hayro-jpeg2000/src/lib.rs` -> `src/lib.rs` -- `Image::read` and `Image::read_codestream` read on a budget, `decode` reckoning the decode's bytes from the header and reserving them before any plane exists, `Settings` without `strict` and `cancel` and with `target_size` met exactly where upstream's `target_resolution` is a hint, `Decoded`'s interleaved 8-bit samples in place of `DecodedImage`, `ComponentData` and `DecoderContext`, and the profiles of ROMM-RGB and `CIELab` borrowed rather than cloned: the interface cut to what PDF needs, one lenient way, every decode bounded before it allocates and the size asked for met (decision 0254, REQ-PDF-17, REQ-PDF-18, REQ-PDF-23); not-forwarded: waits for the owner
- `hayro-jpeg2000:hayro-jpeg2000/src/lib.rs` -> `src/conversion.rs` -- upstream's palette resolution, channel ordering, sYCC, YCCK and `CIELab` conversions and interleaving on their scalar paths alone, the work spent per plane, the channels moved into their order where upstream cloned them, and the planes allocated in the bytes the decode reserved: no SIMD, and the conversion bounded in memory and work (REQ-PDF-17, REQ-PDF-18; roadmap M22.188)
- `hayro-jpeg2000:hayro-jpeg2000/src/j2c/mod.rs` -> `src/lib.rs` -- its `parse`'s guess of a raw codestream's colour space by its component count, in `Image::read_codestream`: the colour space belongs to the image's header, which the crate root reads
- `hayro-jpeg2000:hayro-jpeg2000/src/error.rs` -> `src/error.rs` -- upstream's seven nested enums made one `Error` with `thiserror`, each variant named for what happened, `Stopped(Stop)` in place of `Cancelled`, the variants only the strict mode raised and those no caller reached removed, and `TooManyTiles` added: one error a caller matches, the budget's stop one of its causes (decision 0254)
- `hayro-jpeg2000:hayro-jpeg2000/src/reader.rs` -> `src/reader.rs` -- its `BitReader` named `CodestreamReader` for what it reads -- a codestream's fields, markers and stuffed packet-header bits -- apart from the other codecs' bit readers; the reads made without indexing and the reader cut to what the decoder calls (`peek_bytes`, `peek_byte`, `read_stuff_bit` and `bit_pos` gone), a missing marker said as `NoMarker`: no panic on what the input states, and only what is used kept (decision 0254)
- `hayro-jpeg2000:hayro-jpeg2000/src/j2c/mod.rs` -> `src/codestream/mod.rs` -- the planes as plain lists in the bytes the caller reserved in place of a container padded for SIMD, the level shift scalar, `power_of_two` added for `math.rs`'s arithmetic, and an empty tail read leniently where upstream refused a missing codestream: no SIMD, and the planes held to the decode's reservation (REQ-PDF-17; roadmap M22.188)
- `hayro-jpeg2000:hayro-jpeg2000/src/j2c/codestream.rs` -> `src/codestream/header.rs` -- every list held of the budget, the step sizes and precinct sizes kept in arrays of the most T.800 allows, the reduced resolution chosen exactly (the most levels whose discarding still leaves the size asked) where upstream takes a logarithm that may fall below it, a grid of more than 65,535 tiles refused as T.800 A.4.2 bounds it, and no strict mode: the header read bounded, the size asked for met, one lenient way (REQ-PDF-17, REQ-PDF-23); not-forwarded: waits for the owner
- `hayro-jpeg2000:hayro-jpeg2000/src/j2c/tile.rs` -> `src/codestream/tile.rs` -- a tile kept only where a tile-part names it in place of a list of every tile of the grid, every list held, a unit of work per tile-part, per tile-part header marker and per component a coding style or quantisation is set for, the arithmetic checked or saturating, `TilePart` one struct, and no strict mode (no refusal of a missing EOC or of trailing data): a codestream of a few bytes stating 2^32 tiles no longer allocates and walks them (REQ-PDF-17, REQ-PDF-18); not-forwarded: waits for the owner
- `hayro-jpeg2000:hayro-jpeg2000/src/j2c/rect.rs` -> `src/codestream/rectangle.rs` -- the edges kept ordered as a rectangle is made, a corner plus a size saturating at the grid's end and an empty intersection made by the same clamp, where upstream's sums and differences are unchecked: no edge, width or height overflows whatever a codestream states (decision 0254); not-forwarded: waits for the owner
- `hayro-jpeg2000:hayro-jpeg2000/src/j2c/build.rs` -> `src/codestream/structure.rs` -- every list held of the budget before it grows, the work spent per precinct, and each precinct's record of the packets read (`layers_read`) in place of the progression's set of packets: a tile's structure bounded in memory and work, a packet named twice found by its precinct (REQ-PDF-17, REQ-PDF-18)
- `hayro-jpeg2000:hayro-jpeg2000/src/j2c/decode.rs` -> `src/codestream/structure.rs` -- its `TileDecompositions` and its `DecompositionStorage` as `Storage`, beside the structure they index, their lists held of the budget: the structure of a tile and its storage in one place (REQ-PDF-17)
- `hayro-jpeg2000:hayro-jpeg2000/src/j2c/progression.rs` -> `src/codestream/progression.rs` -- the lists held of the budget, the work spent on each progression's space before it is walked and on each change's walk of the components, and the packets named twice left to the precincts' record in place of a set: a progression order change naming a huge space paid before it is walked (REQ-PDF-17, REQ-PDF-18)
- `hayro-jpeg2000:hayro-jpeg2000/src/j2c/segment.rs` -> `src/codestream/packet.rs` -- the segments held of the budget, the work spent per packet, read or skipped, the packets named twice skipped by the precinct's record, the gathering of a code-block's segments shared with `bitplane.rs`, and no strict mode: the packets bounded in memory and work and read leniently (REQ-PDF-17, REQ-PDF-18)
- `hayro-jpeg2000:hayro-jpeg2000/src/j2c/tag_tree.rs` -> `src/codestream/tag_tree.rs` -- the nodes held of the budget, the tree paid for by its nodes before one is made and built breadth first of the nodes above a leaf alone, where upstream recursed into every empty quarter, the reading made without indexing and the tree no longer keeping its width and height: a precinct's tag trees bounded in memory and work, no panic on what the stream states (REQ-PDF-17, REQ-PDF-18; attack-r30 D5)
- `hayro-jpeg2000:hayro-jpeg2000/src/j2c/arithmetic_decoder.rs` -> `src/codestream/arithmetic.rs` -- the position a `usize` where upstream's is a `u32`, the state index held within Table C.2, the next state chosen by a branch rather than a mask, the table built without upstream's `qe!` macro and `reset` gone: the decisions upstream's, no register or position wrapping on long data; not-forwarded: waits for the owner
- `hayro-jpeg2000:hayro-jpeg2000/src/j2c/bitplane.rs` -> `src/codestream/bitplane.rs` -- the buffers held of the budget, `BitPlaneDecodeContext` and `BitPlaneDecodeBuffers` made one `BitPlaneDecoder` that also gathers a code-block's segments, the reconstruction scalar in place of `math.rs`'s SIMD, the context lookups built in code, and no strict mode, so no failure: a code-block's decode bounded and without SIMD, OpenJPEG's idea of packing a stripe column's state into one word kept (REQ-PDF-17; roadmap M22.188)
- `hayro-jpeg2000:hayro-jpeg2000/src/j2c/decode.rs` -> `src/codestream/decode.rs` -- the decode drawing on a budget, its planes allocated in the bytes the caller reserved and every other buffer held as it grows, the work spent per tile, code-block and row, the tiles no tile-part names decoded as empty ones, a copy in place of upstream's swap of a whole plane, and no `DecoderContext` and no strict mode: the decode bounded by its reservation, one lenient way (REQ-PDF-17, REQ-PDF-18)
- `hayro-jpeg2000:hayro-jpeg2000/src/j2c/idwt.rs` -> `src/codestream/wavelet.rs` -- its scalar path alone in place of the SIMD paths, the buffers held of the budget (`WaveletBuffers`, in place of `IDWTOutput` and the scratch buffers of upstream's decode context), the work spent per level and the slicing made so that nothing can panic: no SIMD, the transform bounded in memory and work (REQ-PDF-17, REQ-PDF-18; roadmap M22.188)
- `hayro-jpeg2000:hayro-jpeg2000/src/j2c/mct.rs` -> `src/codestream/component_transform.rs` -- its scalar path alone, the work spent per row, the rows walked by iterators in place of indexing, and a tile of fewer than three components left as it is where upstream's strict mode refuses it: no SIMD, nothing can panic, one lenient way (REQ-PDF-18; roadmap M22.188)
- `hayro-jpeg2000:hayro-jpeg2000/src/jp2/mod.rs` -> `src/jp2/mod.rs` -- the boxes' lists held of the budget, a broken box ignored while the budget's stop is passed on, `DecodedImage` left to the crate root's `Decoded`, and no strict mode: the boxes read leniently and bounded; the header box read before the codestream is set up, wherever the file places it, and the first header box and first codestream box taken, where upstream read each box as met and took the last (REQ-PDF-17, REQ-PDF-19; T.800 I.5.3, I.5.4; attack-r30 D14)
- `hayro-jpeg2000:hayro-jpeg2000/src/jp2/box.rs` -> `src/jp2/boxes.rs` -- the lengths checked through `usize::try_from`, and a box longer than the data left or of an unreadable extended length taking what is left where upstream's strict mode refuses it: no truncating cast, and lenient as files in the wild need (decision 0254)
- `hayro-jpeg2000:hayro-jpeg2000/src/jp2/colr.rs` -> `src/jp2/colour.rs` -- made one module with `icc.rs`, the ICC profile borrowed from the file in place of a copy, and the enumerated spaces the decoder does not convert folded into `EnumeratedColourSpace::Other`: no copy of a size the file states, one module for the colour specification (REQ-PDF-17)
- `hayro-jpeg2000:hayro-jpeg2000/src/jp2/icc.rs` -> `src/jp2/colour.rs` -- `ICCColorSpace`, `ICCMetadata` and their `num_components` made one `icc_channels`, a match on the profile header's colour space: only the channel count is used
- `hayro-jpeg2000:hayro-jpeg2000/src/jp2/cdef.rs` -> `src/jp2/channel_definition.rs` -- the definitions held of the budget once the box is checked to hold the count it states, the type made an `opacity` flag and the association a `u16` with the whole image as `u16::MAX`: no reservation from a stated count alone (REQ-PDF-17)
- `hayro-jpeg2000:hayro-jpeg2000/src/jp2/cmap.rs` -> `src/jp2/component_mapping.rs` -- the entries held of the budget, an empty box or a length no multiple of four refused before any is read: no reservation from a stated length alone (REQ-PDF-17)
- `hayro-jpeg2000:hayro-jpeg2000/src/jp2/pclr.rs` -> `src/jp2/palette.rs` -- the entries held of the budget in one list, row by row, in place of a list of lists, once the box is checked to hold every entry: one reservation, none from a stated count alone (REQ-PDF-17)
- own -> `src/work.rs` -- the work every decode spends, in place of hayro-jpeg2000's `cancel` module
