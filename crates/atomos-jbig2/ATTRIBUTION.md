# Attribution

| Upstream | Source | Version | Follows | Licence |
| --- | --- | --- | --- | --- |
| hayro-jbig2 | git+https://github.com/LaurenzV/hayro | abc33a272b68c018b12c9f56b918925fe97e54d4 | abc33a272b68c018b12c9f56b918925fe97e54d4 | Apache-2.0 OR MIT |

This crate, the one decoder of JBIG2 images in atomos (ITU-T T.88), is
adopted code: the JBIG2 codec of **hayro** (repository
<https://github.com/LaurenzV/hayro>), its crate `hayro-jbig2`, taken in,
restructured and held to atomos's whole standard, as [decision
0254](../../docs/decisions/0254-atomos-reads-edits-and-signs-pdf-with-its-own-engine-adopted-from-hayro.md)
and decision 0149 record (roadmap M22.188). It decodes the bilevel images
of scanned pages that PDF's `JBIG2Decode` filter holds, for
`atomos-pdf-image`. hayro is named here as the origin only; the code is
atomos's own, and compatible with nothing upstream.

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
file of hayro it follows and what is atomos's own, and this record says
what atomos changed (Apache-2.0 section 4(b)).

### The notices that apply

hayro's `NOTICE.md` names code it adapted from PDFBox (the encoding maps
of standard fonts, the list of common dictionary keys), pdf.js (CalRGB and
CalGray, the flate decoder, AES, MD5, SHA and RC4) and the png crate (PNG
predictors). None of it is in `hayro-jbig2`, so no entry pertains to this
crate and none travels with it (Apache-2.0 section 4(d)).

## What atomos changed

The code follows hayro's commit `abc33a272b68c018b12c9f56b918925fe97e54d4`
of its `main` ("hayro-syntax: Remove the type parameter of `MaybeRef`"),
the commit every hayro crate of atomos follows. hayro publishes
`hayro-jbig2` on crates.io; the release nearest below the commit is 0.5.0
(`published`; crates.io's `hayro-jbig2-0.5.0.crate`, SHA-256
`6401fb0161ebf988b07b23e5b65589f130b3aa4cc812d474af5792729f468af6`, the
manifest's `checksum`), by which an advisory judges the code. The commit
is 21 commits to `hayro-jbig2` after that release: every file of `src/`
but `integer_decoder.rs`, `memory.rs`, `simd.rs`, `symbol_id_decoder.rs`
and `sync.rs` changed since it, and the release's `src/lazy.rs` is gone at
the commit. `ci/adopted/hayro-jbig2.sha256` keeps the followed files at
the commit, their paths from the repository's root, and
`ci/adopted/hayro-jbig2.units` its units there. The upstream watch reads
hayro's commits after this one that change a kept file, or whose subject
names this crate as hayro writes its subjects (`hayro-jbig2: ...`), each
a work item (roadmap M24.9).

Of hayro's commits after the one followed, `715b154b4b61` adds the unit
tests `code_overflow` and `long_prefixes` to
`hayro-jbig2/src/huffman_table.rs` in place of the workspace's JBIG2 regression inputs (`## Upstream tests`),
and `8eb51c104513` adds `Page::decode_progressive`, a decode taken one
step at a time so that its caller can pause between steps; here the
budget's work and the request's ticket bound and stop a decode, which
runs whole.

What is atomos's own throughout: the budget (`atomos-budget`) in place of
upstream's memory limit and cancellation -- every bitmap (page, region,
symbol, pattern, grey-scale plane, collective bitmap) and every list
whose length the stream states reserved before it is allocated and held
as long as it lives (`atomos_budget::HeldVec`), work priced by time --
a unit the work of 1,024 pixels arithmetic-decoded, each row, symbol,
instance, grid cell, word copied and segment charged its own measured
share (`fuel`) -- a stale request stopped at its next spend -- the page packed one bit a
pixel with its reservation, one lenient decode in place of a strict and
a lenient one, typed errors made with `thiserror`, no indexing, `unwrap`
or truncating cast on what the data decides, `#![forbid(unsafe_code)]`,
and the code base's names.

The interface is cut to what PDF needs. `File` reads a file of Annex D.1
and D.2, its global segments decoded with it; `Globals` holds a PDF
stream's `/JBIG2Globals`, decoded once and shared; `Page::embedded` reads
a page of Annex D.3, the PDF case, with optional globals, and `decode`
and `decode_at_size` (in place of `DecodeOptions::with_size`, for the
size the PDF image states) decode it; `PageBitmap` (REQ-PDF-24) is the
page as packed rows, 1 black, with their reservation. Upstream's
`DecodeSettings`, `DecodeOptions`, the word-per-pixel
`data_u8`/`store_u8_into` and the packed `store_packed_into` with its
inverted bits are not taken: the packed rows are the one output, and
`DecodeSettings::strict` and every path it switched on go (one way: the
lenient decoding PDF's readers need). One `Error` enum named for what
happened holds what upstream's nine enums said, `Stopped(Stop)` atomos's
own and upstream's `MemoryLimitExceeded` and `Cancelled` folded into it.
A bitmap keeps upstream's size limit of 2^22 pixels a side and leaves the
area to the budget. A generic region coded by MMR is decoded through
`atomos-ccitt` in place of `hayro-ccitt`. The arithmetic decoder of Annex
E stays a module of its own, as upstream has it.

`src/huffman_tables_generated.rs` is kept as generated data: the trees of
Tables B.1 to B.15 of T.88 Annex B.5, generated by upstream's
`generate_huffman_tables.py`, which is not carried; a test builds each
table from its Annex B lines and compares the codes. Its `nz` refuses a
nought by a constant subtraction that fails to compile rather than by
`unwrap`, which the product's code may not call (CONTRIBUTING §6).
Generating the tables from a source the repository holds (CONTRIBUTING
§5 rule 7) is roadmap M22.404.

Not taken beyond the units of `## Not taken`: `examples/jbig2png.rs`, a
command-line converter and no part of the library; the generator script
above; the `std` feature and the `no_std` build; the `simd` and `image`
features. The PDF side of upstream, `hayro-syntax`'s
`src/filter/jbig2.rs`, is `atomos-pdf-image`'s, not this crate's.

No product crate calls this crate yet: it is adopted ahead of its
callers. It is linked only through `atomos-pdf-image`, which the fuzz
targets alone link; the row of `atomos-pdf-image` in
`ci/dependency-direction.tsv` admits it -- "No row links it before roadmap
M22.402 (its codecs' conformance and differential tests) is done: the
decoders read hostile files" -- and the code that will call it is the PDF
interpreter of roadmap M22.192, which draws a page's images through
`atomos-pdf-image`.

## Changes taken

None.

## Upstream tests

The release's crate carries no tests (its manifest excludes them); the
tests and their data are the commit's. Upstream's tests are one target,
`hayro-jbig2/tests/main.rs`, and its 13 modules, 201 tests, and the
`#[cfg(test)]` modules of `src/bitmap.rs`, `src/segment.rs` and
`src/memory.rs`, 6 tests. Each is ported to the test named; one atomos
test function covers upstream's tests of one partition, its assertion
messages naming each stream. Of these 207 none is left out but
`data_u8`: at this commit the strict tests all decode leniently too, so
none is strict-only.

`tests/fixtures/streams/` holds all 194 of upstream's JBIG2 files
(`hayro-jbig2/tests/streams/*.jbig2`, 131,798 bytes) and
`tests/fixtures/references/` its 4 reference pictures
(`hayro-jbig2/tests/references/*.png`: honeycomb, maze, sphere, truchet;
1,607 bytes), each byte for byte under its upstream name. Upstream's
`tests/README.md` says what they are: "Each test decodes a JBIG2 file from
`streams/` and compares the result against an image in `references/`";
"The streams are generated by a JBIG2 encoder written for this test
suite", each marked "SerenityOS" (a rewritten version of a SerenityOS
test file, covering the same features with different images),
"Coverage" or "Custom"; "The format of these tests was heavily inspired
by the JBIG2 tests of SerenityOS"; the references optimised with oxipng.
Atomos's own tests write their streams segment by segment and bit by bit
(`tests/common/mod.rs`'s `segment`, `embedded`, `one_pixel_dictionary`),
and the arithmetic decoder's unit test reads T.88 Annex H.2's test
sequence.

hayro keeps the reproducers of its decoders' faults outside the crate,
in its workspace's `tests/pdfs/load/`, which `tests/tests/load.rs` loads
at the commit followed: each `.jb2` read with `File::new` and every page
decoded, each PDF rendered. Nine JBIG2 streams and three PDFs holding a
`/JBIG2Decode` image reach the code adopted, and `load.rs`'s
`jbig2_globals_chain` reaches it through hayro-syntax's JBIG2 filter. None
is carried here yet, and none is byte for byte a fixture of this crate.
Upstream's commit `715b154b4b61`, after the one followed, deletes the nine
streams and `issue1321.pdf` and `issue202.pdf` from the workspace and adds
the unit tests `code_overflow` and `long_prefixes` to
`hayro-jbig2/src/huffman_table.rs`; `issue391.pdf` and
`jbig2_globals_chain` left the workspace's load tests with `72ede87bbf25`
before it. Each is a line below: roadmap M22.402, which holds the codecs
to their standards, brings each stream that reaches this crate in as a
named test, refused or decoded within its budget, and as a seed of the
fuzz target `decode_jbig2`.

- `hayro-jbig2:hayro-jbig2/tests/main.rs` -> `tests/common/mod.rs` -- the harness (the reference reader, `check`, `check_crop`, `check_size`, `check_pages`, `check_malformed`, `check_lenient`, the memory checks), holding no test of its own; the references read with the png crate in place of the `image` crate
- `hayro-jbig2:hayro-jbig2/tests/generic.rs` -> `tests/generic.rs` -- its 26 tests in seven functions: the four `template0`..`template3` in `every_template_with_nominal_adaptive_pixels_decodes_to_its_reference`; the `*_custom_at` and `template0_ext*` without TPGDON in `every_template_with_custom_adaptive_pixels_decodes_to_its_reference`; every `*_tpgdon` in `typical_prediction_with_every_template_decodes_to_its_reference`; `mmr` in `an_mmr_region_decodes_to_its_reference`; the three `unknown_length*` in `a_region_of_unknown_length_decodes_to_its_reference`; the two `trailing_7fff_stripped*` in `arithmetic_data_with_its_trailing_bytes_stripped_decodes_to_its_reference`; `row_ending_in_full_chunks` in `a_row_ending_in_whole_words_decodes_to_its_reference`
- `hayro-jbig2:hayro-jbig2/tests/refinement.rs` -> `tests/refinement.rs` -- its 11 tests: the six template tests in `every_refinement_template_decodes_to_its_reference`; `lossless`, `refined_region`, `page`, `page_part` in `every_kind_of_reference_refines_to_its_reference`; `trailing_7fff_stripped_many` in `refinement_data_with_its_trailing_bytes_stripped_decodes_to_its_reference`
- `hayro-jbig2:hayro-jbig2/tests/composite.rs` -> `tests/composite.rs` -- its 15 tests: the eight operator tests in `every_combination_operator_with_every_region_decodes_to_its_reference`; `page_replace` and the four default-pixel tests in `default_pixels_and_operators_decide_the_page_and_decode_to_its_reference`; the two `*_outside_page` in `regions_past_the_pages_edges_are_cut_off`
- `hayro-jbig2:hayro-jbig2/tests/halftone.rs` -> `tests/halftone.rs` -- its 29 tests: `basic`, `replace_word_aligned`, `global`, `template1`..`template3` in `every_grey_scale_template_decodes_to_its_reference`; the two `halftone_10_bitplanes*` in `ten_bit_planes_decode_to_their_reference`; `mmr_bitplane_boundary` in `mmr_bit_planes_end_where_the_next_starts`; `skip_unused` and the five `rotated_grid*` in `skipped_cells_decode_to_their_reference`; the two `then_refine*` in `a_halftone_region_then_refined_decodes_to_its_reference`; `combination_operators` and the four `tiles_*` in `every_pattern_operator_decodes_to_its_reference`; the seven pattern size tests in `patterns_of_every_size_decode_to_their_reference`
- `hayro-jbig2:hayro-jbig2/tests/huffman.rs` -> `tests/huffman.rs` -- its 23 tests: the standard-table tests in `every_standard_table_decodes_to_its_reference`; the custom-table tests in `every_custom_table_decodes_to_its_reference`; `symbol_id_run_codes`, `trailing_unused_symbols` in `symbol_id_run_codes_decode_to_their_reference`; the eleven `text_refine*` in `every_refinement_in_a_huffman_text_region_decodes_to_its_reference`
- `hayro-jbig2:hayro-jbig2/tests/symbol.rs` -> `tests/symbol.rs` -- its 27 tests: the generic dictionaries in `every_dictionary_of_generic_symbols_decodes_to_its_reference`; the refined and aggregated ones in `every_refined_and_aggregated_symbol_decodes_to_its_reference`; the four `*refine_text_refine*` in `symbols_refined_in_a_text_region_decode_to_their_reference`; the five context-reuse tests in `retained_contexts_carry_from_one_dictionary_to_the_next`
- `hayro-jbig2:hayro-jbig2/tests/text.rs` -> `tests/text.rs` -- its 21 tests: the seven corner tests in `every_reference_corner_decodes_to_its_reference`; the seven `refine*` in `every_refined_instance_decodes_to_its_reference`; `negative_ds_offset`, `many_instances`, `instance_far_left`, `large_integer`, `composition` in `placements_at_the_integers_edges_decode_to_their_reference`; the two `then_refine*` in `a_text_region_then_refined_decodes_to_its_reference`
- `hayro-jbig2:hayro-jbig2/tests/page.rs` -> `tests/page.rs` -- its 10 tests: the five `striped*` in `every_striped_page_decodes_to_its_reference`; the three `size_override_*` that decode in `a_size_given_by_the_image_cuts_off_and_fills_the_page`; `size_override_empty` in `a_given_size_of_no_pixel_or_past_the_largest_is_refused`; `packed_output` in `the_page_is_packed_one_bit_a_pixel_with_rows_of_whole_bytes` (1 black here, where upstream's packed bytes were inverted, and no row pitch)
- `hayro-jbig2:hayro-jbig2/tests/file.rs` `random_access` -> `tests/file.rs` `a_file_of_random_access_decodes_to_its_reference`
- `hayro-jbig2:hayro-jbig2/tests/file.rs` `page_association_32bit` -> `tests/file.rs` `a_page_association_of_four_bytes_decodes_to_its_reference`
- `hayro-jbig2:hayro-jbig2/tests/file.rs` `pages` -> `tests/file.rs` `each_page_of_a_file_decodes_to_its_reference`
- `hayro-jbig2:hayro-jbig2/tests/lenient.rs` -> `tests/lenient.rs` -- its 20 tests in four functions, one a partition: segments against the standard, data cut short or running on, values out of range, pages that end wrongly; every lenient test is taken, the decode being lenient only, but `unknown_length_intermediate`, which is held refused in its own function: T.88 7.2.7 leaves the length open to an immediate generic region alone (archreview-r184 Q2-5, the coordinator's ruling of 2027-01-01)
- `hayro-jbig2:hayro-jbig2/tests/malformed.rs` -> `tests/malformed.rs` -- its 7 tests in `malformed_streams_end_within_their_budget`, each stream held to a budget and every byte asked back
- `hayro-jbig2:hayro-jbig2/tests/memory.rs` -> `tests/budget.rs` -- its 7 tests in `memory_streams_decode_or_are_refused_within_their_bytes`; atomos counts what upstream did not -- a template's contexts, 4 bytes each, and the packed page -- so `immediate_regions` decodes within exactly the page, one region of 512 by 512 pixels and template 0's contexts (and is refused one byte below), where upstream allowed 48 KiB; the six refusals keep upstream's limits
- `hayro-jbig2:hayro-jbig2/tests/cancel.rs` `cancelled` -> `tests/budget.rs` `a_cancelled_request_stops_the_decode` -- on a ticket of `atomos_budget::Cancellation`
- `hayro-jbig2:hayro-jbig2/tests/cancel.rs` `data_u8` -- not ported: it cancels the expansion of a decoded page to a byte a pixel (`PageBitmap::data_u8` and `store_u8_into`), which the crate does not keep: the page is given out packed, one bit a pixel (REQ-PDF-24)
- `hayro-jbig2:hayro-jbig2/src/bitmap.rs` `combine_far_away` -> `src/bitmap.rs` `a_bitmap_placed_far_outside_changes_nothing`
- `hayro-jbig2:hayro-jbig2/src/segment.rs` `test_segment_header_example_1` -> `src/segment.rs` `the_first_example_header_reads_as_the_specification_says`
- `hayro-jbig2:hayro-jbig2/src/segment.rs` `test_segment_header_example_2` -> `src/segment.rs` `the_second_example_header_reads_as_the_specification_says`
- `hayro-jbig2:hayro-jbig2/src/memory.rs` `segment_memory_is_released` -> `tests/budget.rs` `memory_streams_decode_or_are_refused_within_their_bytes` -- a list's bytes given back when it is dropped (atomos-budget's `held` `a_list_holds_its_capacity_and_refuses_past_its_budget`, the one list type), a region's once it is on the page
- `hayro-jbig2:hayro-jbig2/src/memory.rs` `retained_memory_is_kept` -> `tests/budget.rs` `memory_streams_decode_or_are_refused_within_their_bytes` -- intermediate regions and a dictionary in the globals kept while they live
- `hayro-jbig2:hayro-jbig2/src/memory.rs` `released_memory_can_be_charged_again` -- not ported: atomos-budget's `held` `a_list_holds_its_capacity_and_refuses_past_its_budget` holds it for the one list type every codec takes, `atomos_budget::HeldVec`
- `hayro-jbig2:tests/pdfs/load/conflicting_huffman_codes.jb2` -- not ported: a reproducer of a fault of the decoder, which upstream's load harness decodes whole; roadmap M22.402 brings it in as a named test and a seed of `decode_jbig2`
- `hayro-jbig2:tests/pdfs/load/custom_huffman_table_oob.jb2` -- not ported: a reproducer of a fault of the decoder, which upstream's load harness decodes whole; roadmap M22.402 brings it in as a named test and a seed of `decode_jbig2`
- `hayro-jbig2:tests/pdfs/load/generic_refinement_decoding_overflow.jb2` -- not ported: a reproducer of a fault of the decoder, which upstream's load harness decodes whole; roadmap M22.402 brings it in as a named test and a seed of `decode_jbig2`
- `hayro-jbig2:tests/pdfs/load/huffman_code_overflow.jb2` -- not ported: a reproducer of a fault of the decoder, which upstream's load harness decodes whole; roadmap M22.402 brings it in as a named test and a seed of `decode_jbig2`
- `hayro-jbig2:tests/pdfs/load/integer_decode_overflow.jb2` -- not ported: a reproducer of a fault of the decoder, which upstream's load harness decodes whole; roadmap M22.402 brings it in as a named test and a seed of `decode_jbig2`
- `hayro-jbig2:tests/pdfs/load/invalid_strip_delta.jb2` -- not ported: a reproducer of a fault of the decoder, which upstream's load harness decodes whole; roadmap M22.402 brings it in as a named test and a seed of `decode_jbig2`
- `hayro-jbig2:tests/pdfs/load/refinement_tpgr_overflow.jb2` -- not ported: a reproducer of a fault of the decoder, which upstream's load harness decodes whole; roadmap M22.402 brings it in as a named test and a seed of `decode_jbig2`
- `hayro-jbig2:tests/pdfs/load/too_many_symbol_instances.jb2` -- not ported: a reproducer of a fault of the decoder, which upstream's load harness decodes whole; roadmap M22.402 brings it in as a named test and a seed of `decode_jbig2`
- `hayro-jbig2:tests/pdfs/load/zero_dimension_bitmap.jb2` -- not ported: a reproducer of a fault of the decoder, which upstream's load harness decodes whole; roadmap M22.402 brings it in as a named test and a seed of `decode_jbig2`
- `hayro-jbig2:tests/pdfs/load/issue1321.pdf` -- not ported: a PDF whose `/JBIG2Decode` image upstream's load harness renders, reaching this crate through `atomos-pdf-image`; roadmap M22.402 brings its JBIG2 stream in as a named test and a seed of `decode_jbig2`
- `hayro-jbig2:tests/pdfs/load/issue202.pdf` -- not ported: a PDF whose `/JBIG2Decode` image upstream's load harness renders, reaching this crate through `atomos-pdf-image`; roadmap M22.402 brings its JBIG2 stream in as a named test and a seed of `decode_jbig2`
- `hayro-jbig2:tests/pdfs/load/issue391.pdf` -- not ported: a PDF whose `/JBIG2Decode` image (and JPEG 2000 images, `atomos-jpeg2000`'s) upstream's load harness renders, reaching this crate through `atomos-pdf-image`; roadmap M22.402 brings its JBIG2 stream in as a named test and a seed of `decode_jbig2`
- `hayro-jbig2:tests/tests/load.rs` `jbig2_globals_chain` -- not ported: a PDF of 100,000 empty `/JBIG2Decode` streams chained by their `/JBIG2Globals`, a test of hayro-syntax's `src/filter/jbig2.rs`, which `atomos-pdf-image` follows; roadmap M22.402 brings it in beside that crate's filter
- `hayro-jbig2` documentation examples: 0 -- upstream's sources at the commit carry none; the crate root's one example (a page of 8 by 2 pixels) is atomos's own

## Names

- `hayro-jbig2:hayro-jbig2/src/lib.rs` `Page::new_embedded` -> `src/lib.rs` `Page::embedded`
- `hayro-jbig2:hayro-jbig2/src/lib.rs` `Page::decode_with` -> `src/lib.rs` `Page::decode_at_size` -- the size given itself, in place of a `DecodeOptions`
- `hayro-jbig2:hayro-jbig2/src/lib.rs` `decode_dictionary_segment` -> `src/page.rs` `Dictionaries::decode_segment`
- `hayro-jbig2:hayro-jbig2/src/error.rs` `DecodeError` -> `src/error.rs` `Error`
- `hayro-jbig2:hayro-jbig2/src/error.rs` `DecodeError::Cancelled` -> `src/error.rs` `Error::Stopped` -- with `DecodeError::MemoryLimitExceeded`, the budget's stop
- `hayro-jbig2:hayro-jbig2/src/error.rs` `DecodeError::MemoryLimitExceeded` -> `src/error.rs` `Error::Stopped` -- with `DecodeError::Cancelled`, the budget's stop
- `hayro-jbig2:hayro-jbig2/src/error.rs` `DecodeError::Unsupported` -> `src/error.rs` `Error::UnsupportedColourExtension` -- the one unsupported feature the lenient decode refuses
- `hayro-jbig2:hayro-jbig2/src/error.rs` `ParseError::UnexpectedEof` -> `src/error.rs` `Error::Truncated`
- `hayro-jbig2:hayro-jbig2/src/error.rs` `FormatError::InvalidHeader` -> `src/error.rs` `Error::NotAFile`
- `hayro-jbig2:hayro-jbig2/src/error.rs` `FormatError::ReservedBits` -> `src/error.rs` `Error::ReservedBits`
- `hayro-jbig2:hayro-jbig2/src/error.rs` `FormatError::MissingPageInfo` -> `src/error.rs` `Error::NoPageInformation`
- `hayro-jbig2:hayro-jbig2/src/error.rs` `FormatError::UnknownPageHeight` -> `src/error.rs` `Error::UnknownPageHeight`
- `hayro-jbig2:hayro-jbig2/src/error.rs` `FormatError::EmptyPage` -> `src/error.rs` `Error::EmptyPage`
- `hayro-jbig2:hayro-jbig2/src/error.rs` `SegmentError::InvalidReferredCount` -> `src/error.rs` `Error::ReferredCount`
- `hayro-jbig2:hayro-jbig2/src/error.rs` `SegmentError::InvalidReference` -> `src/error.rs` `Error::ForwardReference`
- `hayro-jbig2:hayro-jbig2/src/error.rs` `SegmentError::MissingEndMarker` -> `src/error.rs` `Error::MissingEndMarker`
- `hayro-jbig2:hayro-jbig2/src/error.rs` `SegmentError::MissingPatternDictionary` -> `src/error.rs` `Error::MissingPatternDictionary`
- `hayro-jbig2:hayro-jbig2/src/error.rs` `HuffmanError::InvalidCode` -> `src/error.rs` `Error::HuffmanCode`
- `hayro-jbig2:hayro-jbig2/src/error.rs` `HuffmanError::ConflictingCodes` -> `src/error.rs` `Error::HuffmanCode` -- a broken table said as a code no table holds
- `hayro-jbig2:hayro-jbig2/src/error.rs` `HuffmanError::InvalidSelection` -> `src/error.rs` `Error::HuffmanSelection`
- `hayro-jbig2:hayro-jbig2/src/error.rs` `HuffmanError::MissingTables` -> `src/error.rs` `Error::MissingHuffmanTables`
- `hayro-jbig2:hayro-jbig2/src/error.rs` `HuffmanError::UnexpectedOob` -> `src/error.rs` `Error::OutOfBand`
- `hayro-jbig2:hayro-jbig2/src/error.rs` `SymbolError::UnexpectedOob` -> `src/error.rs` `Error::OutOfBand`
- `hayro-jbig2:hayro-jbig2/src/error.rs` `RegionError::InvalidCombinationOperator` -> `src/error.rs` `Error::CombinationOperator`
- `hayro-jbig2:hayro-jbig2/src/error.rs` `RegionError::InvalidDimension` -> `src/error.rs` `Error::RegionSize`
- `hayro-jbig2:hayro-jbig2/src/error.rs` `TemplateError::InvalidAtPixel` -> `src/error.rs` `Error::AdaptivePixel`
- `hayro-jbig2:hayro-jbig2/src/error.rs` `SymbolError::TooManySymbols` -> `src/error.rs` `Error::TooManySymbols`
- `hayro-jbig2:hayro-jbig2/src/error.rs` `SymbolError::OutOfRange` -> `src/error.rs` `Error::SymbolOutOfRange`
- `hayro-jbig2:hayro-jbig2/src/error.rs` `SymbolError::Invalid` -> `src/error.rs` `Error::SymbolDictionary`
- `hayro-jbig2:hayro-jbig2/src/error.rs` `SymbolError::InvalidStripDelta` -> `src/error.rs` `Error::StripDelta`
- `hayro-jbig2:hayro-jbig2/src/error.rs` `OverflowError::BitmapDimension` -> `src/error.rs` `Error::BitmapTooLarge`
- `hayro-jbig2:hayro-jbig2/src/error.rs` `OverflowError::GridDimension` -> `src/error.rs` `Error::GridTooLarge`
- `hayro-jbig2:hayro-jbig2/src/error.rs` `OverflowError::PlacementCoordinate` -> `src/error.rs` `Error::Placement`
- `hayro-jbig2:hayro-jbig2/src/error.rs` `OverflowError::Index` -> `src/error.rs` `Error::Index`
- `hayro-jbig2:hayro-jbig2/src/error.rs` `OverflowError::SymbolCount` -> `src/error.rs` `Error::MoreSymbolsThanStated`
- `hayro-jbig2:hayro-jbig2/src/file.rs` `parse_file` -> `src/file.rs` `read`
- `hayro-jbig2:hayro-jbig2/src/segment.rs` `parse_segment_header` -> `src/segment.rs` `read_header`
- `hayro-jbig2:hayro-jbig2/src/segment.rs` `parse_segment_data` -> `src/segment.rs` `read_data`
- `hayro-jbig2:hayro-jbig2/src/segment.rs` `SegmentType::Profiles` -> `src/segment.rs` `SegmentType::Other` -- one variant for every type the decode reads past
- `hayro-jbig2:hayro-jbig2/src/segment.rs` `SegmentType::ColourPalette` -> `src/segment.rs` `SegmentType::Other`
- `hayro-jbig2:hayro-jbig2/src/segment.rs` `SegmentType::Extension` -> `src/segment.rs` `SegmentType::Other`
- `hayro-jbig2:hayro-jbig2/src/segment.rs` `SegmentType::Reserved` -> `src/segment.rs` `SegmentType::Other`
- `hayro-jbig2:hayro-jbig2/src/file.rs` `parse_segments_sequential` -> `src/segment.rs` `read_sequential`
- `hayro-jbig2:hayro-jbig2/src/page_info.rs` `parse_page_information` -> `src/page_info.rs` `read`
- `hayro-jbig2:hayro-jbig2/src/reader.rs` `Reader` -> `src/segment_reader.rs` `SegmentReader`
- `hayro-jbig2:hayro-jbig2/src/reader.rs` `Reader::byte_pos` -> `src/segment_reader.rs` `SegmentReader::byte_position`
- `hayro-jbig2:hayro-jbig2/src/arithmetic_decoder.rs` `ArithmeticRegisters` -> `src/arithmetic_decoder.rs` `Registers`
- `hayro-jbig2:hayro-jbig2/src/arithmetic_decoder.rs` `ArithmeticStream` -> `src/arithmetic_decoder.rs` `Stream`
- `hayro-jbig2:hayro-jbig2/src/arithmetic_decoder.rs` `ArithmeticDecoderContext` -> `src/arithmetic_decoder.rs` `Context`
- `hayro-jbig2:hayro-jbig2/src/arithmetic_decoder.rs` `ArithmeticDecoder::is_exhausted` -> `src/arithmetic_decoder.rs` `ArithmeticDecoder::ensure_data` -- an error in place of a `bool`
- `hayro-jbig2:hayro-jbig2/src/arithmetic_decoder.rs` `ArithmeticStream::is_exhausted` -> `src/arithmetic_decoder.rs` `Stream::ensure_data` -- an error in place of a `bool`
- `hayro-jbig2:hayro-jbig2/src/huffman_table.rs` `HuffmanTable::decode_no_oob` -> `src/huffman_table.rs` `HuffmanTable::decode_no_out_of_band`
- `hayro-jbig2:hayro-jbig2/src/gray_scale.rs` `decode_gray_scale_image` -> `src/grey_scale.rs` `decode`
- `hayro-jbig2:hayro-jbig2/src/gray_scale.rs` `GrayScaleParams` -> `src/grey_scale.rs` `GreyScaleParameters`
- `hayro-jbig2:hayro-jbig2/src/gray_scale.rs` `GrayScaleImage` -> `src/grey_scale.rs` `GreyScaleImage`
- `hayro-jbig2:hayro-jbig2/src/decode/mod.rs` `AdaptiveTemplatePixel` -> `src/decode/mod.rs` `AdaptivePixel`
- `hayro-jbig2:hayro-jbig2/src/decode/mod.rs` `Template::nominal_at_pixels` -> `src/decode/mod.rs` `Template::nominal_adaptive_pixels`
- `hayro-jbig2:hayro-jbig2/src/decode/generic.rs` `parse` -> `src/decode/generic.rs` `read`
- `hayro-jbig2:hayro-jbig2/src/decode/generic.rs` `parse_adaptive_template_pixels` -> `src/decode/generic.rs` `read_adaptive_pixels`
- `hayro-jbig2:hayro-jbig2/src/decode/generic.rs` `ContextGatherer::get_buf_pixel` -> `src/decode/generic.rs` `ContextGatherer::word_pixel`
- `hayro-jbig2:hayro-jbig2/src/decode/generic_refinement.rs` `parse` -> `src/decode/generic_refinement.rs` `read`
- `hayro-jbig2:hayro-jbig2/src/decode/symbol.rs` `parse` -> `src/decode/symbol.rs` `read`
- `hayro-jbig2:hayro-jbig2/src/decode/text.rs` `parse` -> `src/decode/text.rs` `read`
- `hayro-jbig2:hayro-jbig2/src/decode/text.rs` `TextRegionParams` -> `src/decode/text.rs` `TextRegionParameters`
- `hayro-jbig2:hayro-jbig2/src/decode/text.rs` `TextInt` -> `src/decode/text.rs` `TextInteger`
- `hayro-jbig2:hayro-jbig2/src/decode/text.rs` `TextCoding::read_no_oob` -> `src/decode/text.rs` `TextCoding::read_no_out_of_band`
- `hayro-jbig2:hayro-jbig2/src/decode/pattern.rs` `parse` -> `src/decode/pattern.rs` `read`
- `hayro-jbig2:hayro-jbig2/src/decode/halftone.rs` `parse` -> `src/decode/halftone.rs` `read`
- `hayro-jbig2:hayro-jbig2/src/decode/halftone.rs` `HalftoneGridPositionAndSize` -> `src/decode/halftone.rs` `HalftoneGrid` -- with `HalftoneGridVector`, one struct
- `hayro-jbig2:hayro-jbig2/src/decode/halftone.rs` `HalftoneGridVector` -> `src/decode/halftone.rs` `HalftoneGrid` -- with `HalftoneGridPositionAndSize`, one struct

## Not taken

What of upstream's `src/` the crate did not take, a unit each of
`ci/adopted/hayro-jbig2.units`, and why.

- `hayro-jbig2:hayro-jbig2/src/cancel.rs` -- `CancelHandle` and its work counter, which checked a cancel flag every 65,536 units of work and spent nothing: `atomos-budget`'s work and request ticket serve instead, spent by `src/fuel.rs` at every row, symbol, instance, cell and segment (REQ-PDF-18)
- `hayro-jbig2:hayro-jbig2/src/integration.rs` -- the hook into the `image` crate and its `image` feature: atomos decodes a PDF's JBIG2 images through `atomos-pdf-image`, and JBIG2 is no picture format atomos opens on its own (decision 0254)
- `hayro-jbig2:hayro-jbig2/src/memory.rs` -- `MemoryBudget`, a count of bytes beside the allocations with a limit of 1 GiB: `atomos-budget` reserves every allocation before it is made, through `atomos_budget::HeldVec` and each bitmap's reservation (REQ-PDF-17)
- `hayro-jbig2:hayro-jbig2/src/simd.rs` -- the vector types of the `simd` feature (`fearless_simd`): the scalar paths serve, the crate forbids `unsafe` and has no feature, and hayro's SIMD is left out by the owner's choice (roadmap M22.188)
- `hayro-jbig2:hayro-jbig2/src/sync.rs` -- the `Arc` or `Rc` that `cancel.rs`'s handle used under `no_std`: atomos always builds with `std`, and the budget's ticket replaces the handle

## Files

- `hayro-jbig2:hayro-jbig2/src/lib.rs` -> `src/lib.rs` -- the interface cut to `File`, `Globals`, `Page` and `PageBitmap`, read and decoded on a budget in place of `DecodeSettings`'s strict mode, memory limit and cancel handle, `decode_at_size` in place of `DecodeOptions`, a file's globals decoded with it rather than lazily, and the page given out packed one bit a pixel, 1 black, with its reservation in place of `data_u8`, `store_u8_into` and the inverted `store_packed_into`: one bounded, lenient way for PDF's images (decision 0254, REQ-PDF-17, REQ-PDF-18, REQ-PDF-24)
- `hayro-jbig2:hayro-jbig2/src/lib.rs` -> `src/page.rs` -- upstream's page size, page state, dictionaries and decoding of a page's segments in a module of their own, their lists held to the budget, every segment and every symbol gathered for a segment paid in fuel, the dictionary segments decoded by `Dictionaries` itself, an intermediate region the data end inside left out with the page kept and said incomplete, and the strict reading's checks gone: a page's decode bounded in memory and work, and lenient as PDF's readers are (REQ-PDF-17, REQ-PDF-18, REQ-PDF-20)
- `hayro-jbig2:hayro-jbig2/src/error.rs` -> `src/error.rs` -- upstream's nine enums made one `Error` named for what happened and made with `thiserror`, the variants only the strict reading raised removed, `MemoryLimitExceeded` and `Cancelled` folded into `Stopped`: one enum a caller matches, the budget's stop one of its causes (decision 0254)
- `hayro-jbig2:hayro-jbig2/src/file.rs` -> `src/file.rs` -- the file header and both organisations read into lists held to the budget, each segment paying a unit, a segment cut short ending the list as upstream's lenient reading has it, and the strict reading gone: a file's segments bounded in memory and work and read leniently (REQ-PDF-17, REQ-PDF-18)
- `hayro-jbig2:hayro-jbig2/src/segment.rs` -> `src/segment.rs` -- segment headers, the search for the end of a region of unknown length and the sort read into lists held to the budget, each segment paying a unit, the types the decode reads past made one `Other`, the strict refusal of reserved types gone and an unknown length refused on every type but the immediate generic region's, the one T.88 7.2.7 leaves it open to: a stream's segments bounded and read leniently (REQ-PDF-17, REQ-PDF-18)
- `hayro-jbig2:hayro-jbig2/src/file.rs` -> `src/segment.rs` -- its `parse_segments_sequential` as `read_sequential`, beside the other readings of segments, on the budget: the segments of an embedded stream and of a sequential file read in one place (REQ-PDF-17)
- `hayro-jbig2:hayro-jbig2/src/page_info.rs` -> `src/page_info.rs` -- unchanged but for names
- `hayro-jbig2:hayro-jbig2/src/reader.rs` -> `src/segment_reader.rs` -- unchanged but for names, format and bounds
- `hayro-jbig2:hayro-jbig2/src/bitmap.rs` -> `src/bitmap.rs` -- each bitmap's words reserved before they are allocated and held as long as it lives, the combination of regions fuelled and its arithmetic checked, and the area limit left to the budget where upstream refused a fixed area: a bitmap's memory and work bounded by the request's budget (REQ-PDF-17, REQ-PDF-18)
- `hayro-jbig2:hayro-jbig2/src/arithmetic_decoder.rs` -> `src/arithmetic_decoder.rs` -- unchanged but for names, format and bounds
- `hayro-jbig2:hayro-jbig2/src/integer_decoder.rs` -> `src/integer_decoder.rs` -- unchanged but for names and bounds
- `hayro-jbig2:hayro-jbig2/src/symbol_id_decoder.rs` -> `src/integer_decoder.rs` -- the symbol ID decoder of Annex A.3 beside the integer decoders, its contexts, whose count the stream's code length decides, reserved from the budget: no allocation unreserved (REQ-PDF-17)
- `hayro-jbig2:hayro-jbig2/src/huffman_table.rs` -> `src/huffman_table.rs` -- a table a stream defines built as a held tree, its nodes reserved and its assignment fuelled, and the strict refusal of the reserved flag gone: a custom table bounded in memory and work and read leniently (REQ-PDF-17, REQ-PDF-18)
- `hayro-jbig2:hayro-jbig2/src/huffman_tables_generated.rs` -> `src/huffman_tables_generated.rs` -- unchanged but for format and bounds
- `hayro-jbig2:hayro-jbig2/src/gray_scale.rs` -> `src/grey_scale.rs` -- its SIMD paths replaced by the scalar ones, the planes held to the budget and every row and plane fuelled: the grey-scale image bounded without SIMD, which the crate does not take (REQ-PDF-17, REQ-PDF-18; roadmap M22.188)
- `hayro-jbig2:hayro-jbig2/src/decode/mod.rs` -> `src/decode/mod.rs` -- the region segment information read without the strict refusal of reserved flags, a template byte past 3 read as template 3 in place of `unreachable!`, and a byte's sign taken by `signed` in place of a cast: one lenient way, and no panic on what the data decides (decision 0254); not-forwarded: waits for the owner
- `hayro-jbig2:hayro-jbig2/src/decode/generic.rs` -> `src/decode/generic.rs` -- MMR through `atomos-ccitt` in place of `hayro-ccitt`, the contexts and MMR rows held to the budget, every row fuelled, the adaptive pixels checked and the strict reading's refusals gone: a generic region bounded in memory and work, decoded by the one fax decoder (REQ-PDF-17, REQ-PDF-18)
- `hayro-jbig2:hayro-jbig2/src/decode/generic_refinement.rs` -> `src/decode/generic_refinement.rs` -- the contexts held to the budget, every row fuelled, the reference's offsets in `i64` where upstream clamps them to stay in `i32`, and the strict refusal of reserved flags gone: a refinement bounded in memory and work, its coordinates unable to overflow (REQ-PDF-17, REQ-PDF-18)
- `hayro-jbig2:hayro-jbig2/src/decode/symbol.rs` -> `src/decode/symbol.rs` -- the symbols, widths and contexts held to the budget with the dictionary that keeps them, every height class, symbol and export run fuelled, the decoding of a symbol made methods of one `SymbolDecode`, each retained symbol a `Symbol` held at its whole allocation -- its bitmap's header and its `Arc`'s counts beside its words --, and the strict refusal of reserved flags gone: a dictionary bounded in memory and work, however many symbols it states (REQ-PDF-17, REQ-PDF-18; attack-r30 F7)
- `hayro-jbig2:hayro-jbig2/src/decode/text.rs` -> `src/decode/text.rs` -- the symbol code lengths and contexts held to the budget, every strip and instance fuelled, and the strict refusals gone: a text region bounded in memory and work, however many instances it states, and read leniently (REQ-PDF-17, REQ-PDF-18)
- `hayro-jbig2:hayro-jbig2/src/decode/pattern.rs` -> `src/decode/pattern.rs` -- the patterns held to the budget and every pattern fuelled by its pixels: a dictionary bounded in memory and work (REQ-PDF-17, REQ-PDF-18)
- `hayro-jbig2:hayro-jbig2/src/decode/halftone.rs` -> `src/decode/halftone.rs` -- the skip mask and the grey values held to the budget, every grid cell fuelled, the placement checked, the strict refusal of a grey value past the patterns gone and the grid's position and vector one struct: a halftone region bounded in memory and work (REQ-PDF-17, REQ-PDF-18)
- own -> `src/fuel.rs` -- the work a decode spends, in place of hayro-jbig2's `cancel.rs`
