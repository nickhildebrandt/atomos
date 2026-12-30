# Attribution

| Upstream | Source | Version | Follows | Licence |
| --- | --- | --- | --- | --- |
| hayro-jbig2 | crates.io | 0.5.0 | 0.5.0 | Apache-2.0 OR MIT |

This crate, the one decoder of JBIG2 images in atomos (ITU-T T.88), is
adopted code: the JBIG2 codec of **hayro** (repository
<https://github.com/LaurenzV/hayro>), its crate `hayro-jbig2`, taken in,
restructured and held to atomos's whole standard, as [decision
0254](../../docs/decisions/0254-atomos-reads-edits-and-signs-pdf-with-its-own-engine-adopted-from-hayro.md)
and decision 0149 record. hayro is named here as the origin only; the code
is atomos's own, and compatible with nothing upstream.

**The code was taken at upstream commit
`abc33a272b68c018b12c9f56b918925fe97e54d4`** of hayro's `main`
(2026-12-22, "hayro-syntax: Remove the type parameter of `MaybeRef`
(#2178)"), the commit the PDF syntax (`atomos-pdf-syntax`) was taken at.
The watch follows releases, as crates.io publishes them: the crate's
manifest declares **`hayro-jbig2` 0.5.0** as the upstream it follows
(C-ORIGIN-1) (crates.io's `hayro-jbig2-0.5.0.crate`,
SHA-256 `6401fb0161ebf988b07b23e5b65589f130b3aa4cc812d474af5792729f468af6`)
as both the version taken from and the version followed. The commit is
newer than that release: every file of `src/` but `integer_decoder.rs`,
`memory.rs`, `simd.rs`, `symbol_id_decoder.rs` and `sync.rs` changed
since it, and the release's `lazy.rs` is gone at the commit, so the next
release's watch flags every file named below, and each is read against
what is here: `ci/adopted.py` fails the `deps` stage where a newer
release changes a file named below, or where an advisory names the
version followed. The watch reads upstream's commit subjects too (Q13):
hayro writes `<crate>: <summary>`, and those of `hayro-jbig2:` are this
crate's to read. The release's crate carries no tests (its manifest
excludes them); the tests and their data below are the commit's.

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

hayro's `NOTICE.md` names code it adapted from PDFBox (the encoding maps
of standard fonts, the list of common dictionary keys), pdf.js (CalRGB and
CalGray, the flate decoder, AES, MD5, SHA and RC4) and the png crate (PNG
predictors). None of it is in `hayro-jbig2`, so no entry pertains to this
crate and none travels with it.

## What was taken, file by file

One line per upstream file and the module of this crate that follows it.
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

hayro-jbig2:

- `src/lib.rs` -> the crate root: `File` (Annex D.1 and D.2, its global
  segments decoded with it), `Globals` (a PDF stream's `/JBIG2Globals`,
  decoded once and shared), `Page` (`Page::embedded` for Annex D.3, the
  PDF case, with optional globals; `decode`, and `decode_at_size` in place
  of `DecodeOptions::with_size`, for the size the PDF image states) and
  `PageBitmap` (atomos's own: packed rows, 1 black, with their
  reservation, REQ-PDF-24). Upstream's `DecodeSettings`, `DecodeOptions`,
  the word-per-pixel `data_u8`/`store_u8_into` and the packed
  `store_packed_into` with its inverted bits are not taken: the packed
  rows are the one output.
- `src/error.rs` -> `error`: one `Error` enum named for what happened, with
  `Stopped(Stop)` atomos's own and upstream's `MemoryLimitExceeded` and
  `Cancelled` folded into it.
- `src/file.rs` -> `file`: the file header and both organisations.
- `src/segment.rs` -> `segment`: segment headers, the search for the end
  of a region of unknown length, the sequential reading and the sort;
  each segment spends a unit.
- `src/page_info.rs` -> `page_info`.
- `src/reader.rs` -> `segment_reader`: its `Reader` named
  `SegmentReader` for what it reads, a segment's bytes and fields.
- `src/bitmap.rs` -> `bitmap`: words reserved before they are allocated;
  the combination of regions word by word; the size limit of 2^22 a side
  kept, the area limit left to the budget.
- `src/arithmetic_decoder.rs` -> `arithmetic_decoder`: the MQ decoder of
  Annex E, in a module of its own as upstream has it.
- `src/integer_decoder.rs` and `src/symbol_id_decoder.rs` ->
  `integer_decoder`: the integer decoders of Annex A.2 and A.3, the symbol
  ID contexts reserved.
- `src/huffman_table.rs` -> `huffman_table`: the trees of section B.3,
  their nodes reserved and their assignment fuelled; tables segments.
- `src/huffman_tables_generated.rs` -> `huffman_tables_generated`, kept as
  generated data: the trees of Tables B.1 to B.15 of T.88 Annex B.5,
  generated by upstream's `generate_huffman_tables.py` (not carried); a
  test builds each table from its Annex B lines and compares the codes.
  Its `nz` refuses a nought by a `match` that fails to compile rather than
  by `unwrap`, which the product's code may not call (CONTRIBUTING §6).
  Generating the tables from a source the repository holds (CONTRIBUTING
  §5 rule 7) is roadmap M22.404.
- `src/gray_scale.rs` -> `grey_scale`: the grey-scale image of Annex C.5
  and its Gray-coded bit planes.
- `src/decode/mod.rs` -> `decode`: region segment information, templates,
  adaptive pixels.
- `src/decode/generic.rs` -> `decode::generic`: generic regions, MMR
  through `atomos-ccitt` in place of `hayro-ccitt`.
- `src/decode/generic_refinement.rs` -> `decode::generic_refinement`.
- `src/decode/symbol.rs` -> `decode::symbol`.
- `src/decode/text.rs` -> `decode::text`.
- `src/decode/pattern.rs` -> `decode::pattern`.
- `src/decode/halftone.rs` -> `decode::halftone`.
- `src/memory.rs` (`MemoryBudget`) -> replaced by `atomos-budget`; its
  allocation wrapper is `atomos_budget::HeldVec`.
- `src/cancel.rs` (`CancelHandle`, the work counter) -> replaced by the
  budget's work and ticket; `fuel` is atomos's own.

Not taken, each named by its upstream file or item:

- `src/simd.rs` and the `simd` feature (`fearless_simd`): the scalar code
  path is kept, no feature exists.
- `src/sync.rs`: its `Arc` or `Rc` served `cancel.rs` under `no_std`;
  atomos always has `std`.
- `src/integration.rs` and the `image` feature: the hook into the `image`
  crate; atomos decodes images through `atomos-pdf-image`.
- `src/lazy.rs` of 0.5.0: gone at the commit.
- `examples/jbig2png.rs`: a command-line converter, no part of the
  library.
- `generate_huffman_tables.py`: the generator of the tables kept as data.
- `DecodeSettings::strict` and every path it switched on: one way, the
  lenient decoding PDF's readers need.
- the `std` feature and the `no_std` build.

The PDF side of upstream, `hayro-syntax`'s `filter/jbig2.rs`, is
`atomos-pdf-image`'s, not this crate's.

## The upstream tests, file by file

Upstream's tests are one target, `tests/main.rs`, and its modules, and the
`#[cfg(test)]` modules of `src/bitmap.rs`, `src/segment.rs` and
`src/memory.rs`. Each is ported to the test named, under this crate's
`tests/` unless a module of `src/` is named; one test function covers
upstream's tests of one partition, its assertion messages naming each
stream:

- `tests/main.rs` (the harness: the reference reader, `check`,
  `check_crop`, `check_size`, `check_pages`, `check_malformed`,
  `check_lenient`, the memory checks) -> `tests/common/mod.rs`, the
  references read with the png crate in place of the `image` crate.
- `tests/generic.rs` (26 tests) -> `generic.rs`: the four
  `template0`..`template3` ->
  `every_template_with_nominal_adaptive_pixels_decodes_to_its_reference`;
  the `*_custom_at` and `template0_ext*` without TPGDON ->
  `every_template_with_custom_adaptive_pixels_decodes_to_its_reference`;
  every `*_tpgdon` ->
  `typical_prediction_with_every_template_decodes_to_its_reference`; `mmr`
  -> `an_mmr_region_decodes_to_its_reference`; the three
  `unknown_length*` -> `a_region_of_unknown_length_decodes_to_its_reference`;
  the two `trailing_7fff_stripped*` ->
  `arithmetic_data_with_its_trailing_bytes_stripped_decodes_to_its_reference`;
  `row_ending_in_full_chunks` ->
  `a_row_ending_in_whole_words_decodes_to_its_reference`.
- `tests/refinement.rs` (11) -> `refinement.rs`: the six template tests
  -> `every_refinement_template_decodes_to_its_reference`; `lossless`,
  `refined_region`, `page`, `page_part` ->
  `every_kind_of_reference_refines_to_its_reference`;
  `trailing_7fff_stripped_many` ->
  `refinement_data_with_its_trailing_bytes_stripped_decodes_to_its_reference`.
- `tests/composite.rs` (15) -> `composite.rs`: the eight operator tests
  -> `every_combination_operator_with_every_region_decodes_to_its_reference`;
  `page_replace` and the four default-pixel tests ->
  `default_pixels_and_operators_decide_the_page_and_decode_to_its_reference`;
  the two `*_outside_page` -> `regions_past_the_pages_edges_are_cut_off`.
- `tests/halftone.rs` (29) -> `halftone.rs`: `basic`,
  `replace_word_aligned`, `global`, `template1`..`template3` ->
  `every_grey_scale_template_decodes_to_its_reference`; the two
  `halftone_10_bitplanes*` -> `ten_bit_planes_decode_to_their_reference`;
  `mmr_bitplane_boundary` -> `mmr_bit_planes_end_where_the_next_starts`;
  `skip_unused` and the five `rotated_grid*` ->
  `skipped_cells_decode_to_their_reference`; the two `then_refine*` ->
  `a_halftone_region_then_refined_decodes_to_its_reference`;
  `combination_operators` and the four `tiles_*` ->
  `every_pattern_operator_decodes_to_its_reference`; the seven pattern
  size tests -> `patterns_of_every_size_decode_to_their_reference`.
- `tests/huffman.rs` (23) -> `huffman.rs`: the standard-table tests ->
  `every_standard_table_decodes_to_its_reference`; the custom-table tests
  -> `every_custom_table_decodes_to_its_reference`;
  `symbol_id_run_codes`, `trailing_unused_symbols` ->
  `symbol_id_run_codes_decode_to_their_reference`; the eleven
  `text_refine*` ->
  `every_refinement_in_a_huffman_text_region_decodes_to_its_reference`.
- `tests/symbol.rs` (27) -> `symbol.rs`: the generic dictionaries ->
  `every_dictionary_of_generic_symbols_decodes_to_its_reference`; the
  refined and aggregated ones ->
  `every_refined_and_aggregated_symbol_decodes_to_its_reference`; the four
  `*refine_text_refine*` ->
  `symbols_refined_in_a_text_region_decode_to_their_reference`; the five
  context-reuse tests ->
  `retained_contexts_carry_from_one_dictionary_to_the_next`.
- `tests/text.rs` (21) -> `text.rs`: the seven corner tests ->
  `every_reference_corner_decodes_to_its_reference`; the seven `refine*`
  -> `every_refined_instance_decodes_to_its_reference`;
  `negative_ds_offset`, `many_instances`, `instance_far_left`,
  `large_integer`, `composition` ->
  `placements_at_the_integers_edges_decode_to_their_reference`; the two
  `then_refine*` -> `a_text_region_then_refined_decodes_to_its_reference`.
- `tests/page.rs` (10) -> `page.rs`: the five `striped*` ->
  `every_striped_page_decodes_to_its_reference`; the three
  `size_override_*` that decode ->
  `a_size_given_by_the_image_cuts_off_and_fills_the_page`;
  `size_override_empty` ->
  `a_given_size_of_no_pixel_or_past_the_largest_is_refused`;
  `packed_output` ->
  `the_page_is_packed_one_bit_a_pixel_with_rows_of_whole_bytes` (1 black
  here, where upstream's packed bytes were inverted, and no row pitch).
- `tests/file.rs` (3) -> `file.rs`: `random_access`,
  `page_association_32bit`, `pages`, one test each.
- `tests/lenient.rs` (20) -> `lenient.rs`, in four partitions: segments
  against the standard, data cut short or running on, values out of
  range, pages that end wrongly. Every lenient test is taken; the decode
  is lenient only.
- `tests/malformed.rs` (7) -> `malformed.rs`:
  `malformed_streams_end_within_their_budget`, each stream held to a
  budget and every byte asked back.
- `tests/memory.rs` (7) -> `budget.rs`:
  `memory_streams_decode_or_are_refused_within_their_bytes`. atomos
  counts what upstream did not -- a template's contexts, 4 bytes each, and
  the packed page -- so `immediate_regions` decodes within exactly the
  page, one region of 512 by 512 pixels and template 0's contexts (and is
  refused one byte below), where upstream allowed 48 KiB; the six
  refusals keep upstream's limits.
- `tests/cancel.rs`: `cancelled` -> `budget.rs`'s
  `a_cancelled_request_stops_the_decode`, on a ticket of
  `atomos_budget::Cancellation`; `data_u8` does not apply: it cancelled
  the expansion to a byte a pixel, which is not taken.
- `src/bitmap.rs`'s `combine_far_away` -> `bitmap`'s
  `a_bitmap_placed_far_outside_changes_nothing`.
- `src/segment.rs`'s `test_segment_header_example_1` and `_2` ->
  `segment`'s `the_first_example_header_reads_as_the_specification_says`
  and `the_second_example_header_reads_as_the_specification_says`.
- `src/memory.rs`'s `segment_memory_is_released`,
  `retained_memory_is_kept`, `released_memory_can_be_charged_again` ->
  `held`'s `a_list_holds_its_capacity_and_refuses_past_its_budget` and
  `budget.rs`'s byte boundaries (bytes given back when a region, a page or
  a refusal is dropped, kept while a dictionary lives).

No upstream test is left out but `data_u8` (above): at this commit the
strict tests all decode leniently too, so none is strict-only.

## The test data carried

`tests/fixtures/streams/` holds all 194 of upstream's JBIG2 files
(`tests/streams/*.jbig2`, 131,798 bytes) and `tests/fixtures/references/`
its 4 reference pictures (`tests/references/*.png`: honeycomb, maze,
sphere, truchet; 1,607 bytes), each under its upstream name. Upstream's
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

## Not taken

What of its upstream's `src/` the crate did not take, a unit each, and why
(CONTRIBUTING §5d rule 47; the units are `ci/adopted/hayro-jbig2.units`).

- `hayro-jbig2:src/cancel.rs` -- `CancelHandle` and the work counter, replaced by the budget's work and ticket; `fuel` is atomos's own
- `hayro-jbig2:src/integration.rs` -- the hook into the `image` crate and the `image` feature; atomos decodes images through `atomos-pdf-image`
- `hayro-jbig2:src/lazy.rs` -- of 0.5.0, gone at the commit taken
- `hayro-jbig2:src/memory.rs` -- `MemoryBudget`, replaced by `atomos-budget`; its allocation wrapper is `held`, atomos's own
- `hayro-jbig2:src/simd.rs` -- the `simd` feature (`fearless_simd`): the scalar code path is kept, no feature exists
- `hayro-jbig2:src/sync.rs` -- its `Arc` or `Rc` served `cancel.rs` under `no_std`; atomos always has `std`

## Files

- `hayro-jbig2:src/lib.rs` -> `src/lib.rs` -- the crate root: `File`, `Globals`, `Page` and `PageBitmap` (atomos's own: packed rows, 1 black, with their reservation)
- `hayro-jbig2:src/lib.rs` -> `src/page.rs` -- its page size, page state, dictionaries and the decoding of a page's segments
- `hayro-jbig2:src/error.rs` -> `src/error.rs` -- one enum named for what happened, `Stopped` atomos's own and upstream's `MemoryLimitExceeded` and `Cancelled` folded into it
- `hayro-jbig2:src/file.rs` -> `src/file.rs` -- the file header and both organisations
- `hayro-jbig2:src/segment.rs` -> `src/segment.rs` -- segment headers, the search for the end of a region of unknown length and the sort; each segment spends a unit
- `hayro-jbig2:src/file.rs` -> `src/segment.rs` -- its `parse_segments_sequential`
- `hayro-jbig2:src/page_info.rs` -> `src/page_info.rs`
- `hayro-jbig2:src/reader.rs` -> `src/segment_reader.rs` -- its `Reader` named `SegmentReader`
- `hayro-jbig2:src/bitmap.rs` -> `src/bitmap.rs` -- words reserved before they are allocated; the combination of regions word by word
- `hayro-jbig2:src/arithmetic_decoder.rs` -> `src/arithmetic_decoder.rs` -- the MQ decoder of Annex E
- `hayro-jbig2:src/integer_decoder.rs` -> `src/integer_decoder.rs` -- the integer decoders of Annex A.2
- `hayro-jbig2:src/symbol_id_decoder.rs` -> `src/integer_decoder.rs` -- the symbol ID decoder of Annex A.3, its contexts reserved
- `hayro-jbig2:src/huffman_table.rs` -> `src/huffman_table.rs` -- the trees of section B.3, their nodes reserved and their assignment fuelled; tables segments
- `hayro-jbig2:src/huffman_tables_generated.rs` -> `src/huffman_tables_generated.rs` -- kept as generated data, its `nz` refusing a nought at compile time
- `hayro-jbig2:src/gray_scale.rs` -> `src/grey_scale.rs` -- the grey-scale image of Annex C.5 and its Gray-coded bit planes
- `hayro-jbig2:src/decode/mod.rs` -> `src/decode/mod.rs` -- region segment information, templates, adaptive pixels
- `hayro-jbig2:src/decode/generic.rs` -> `src/decode/generic.rs` -- MMR through `atomos-ccitt` in place of `hayro-ccitt`
- `hayro-jbig2:src/decode/generic_refinement.rs` -> `src/decode/generic_refinement.rs`
- `hayro-jbig2:src/decode/symbol.rs` -> `src/decode/symbol.rs`
- `hayro-jbig2:src/decode/text.rs` -> `src/decode/text.rs`
- `hayro-jbig2:src/decode/pattern.rs` -> `src/decode/pattern.rs`
- `hayro-jbig2:src/decode/halftone.rs` -> `src/decode/halftone.rs`
- own -> `src/fuel.rs` -- the work a decode spends, in place of hayro-jbig2's `cancel.rs`
