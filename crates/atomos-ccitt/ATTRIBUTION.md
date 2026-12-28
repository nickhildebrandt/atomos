# Attribution

| Upstream | Source | Version | Follows | Licence |
| --- | --- | --- | --- | --- |
| hayro-ccitt | git+https://github.com/LaurenzV/hayro | abc33a272b68c018b12c9f56b918925fe97e54d4 | abc33a272b68c018b12c9f56b918925fe97e54d4 | Apache-2.0 OR MIT |
| hayro-syntax | git+https://github.com/LaurenzV/hayro | abc33a272b68c018b12c9f56b918925fe97e54d4 | abc33a272b68c018b12c9f56b918925fe97e54d4 | Apache-2.0 OR MIT |

This crate, the one decoder of CCITT fax images in atomos (ITU-T T.4,
Group 3, and T.6, Group 4), is adopted code: the CCITT codec of **hayro**
(repository <https://github.com/LaurenzV/hayro>), its crate `hayro-ccitt`,
taken in, restructured and held to atomos's whole standard, as [decision
0254](../../docs/decisions/0254-atomos-reads-edits-and-signs-pdf-with-its-own-engine-adopted-from-hayro.md)
and decision 0149 record. hayro is named here as the origin only; the code
is atomos's own, and compatible with nothing upstream. PDF's
`CCITTFaxDecode` filter (`atomos-pdf-image`) and JBIG2's MMR coding
(`atomos-jbig2`) decode through it.

The code comes from hayro's commit
`abc33a272b68c018b12c9f56b918925fe97e54d4` ("hayro-syntax: Remove the type
parameter of `MaybeRef`", hayro-syntax pull request 2178), the commit the
PDF syntax (`atomos-pdf-syntax`) follows, and the manifest declares it in
rule 47's Git form: the repository as the source, that commit as the
version and as the point followed, and **`hayro-ccitt` 0.6.0** as the
release nearest below it on crates.io (`hayro-ccitt-0.6.0.crate`, SHA-256
`7386a71562102ab9cdf8c0d48b30112f0fcd44660539c6b671a1d48a91c58833`), by
which advisories are judged. The files followed are hashed at the commit
in `ci/adopted/hayro-ccitt.sha256`, by their paths from the repository's
root. Its packed rows are cut from hayro-syntax's `filter/ccitt.rs`,
which `atomos-pdf-image` lists, so the manifest declares hayro-syntax too,
as every crate that declares it does.

No product crate links this crate yet: it is linked by `atomos-jbig2` and
`atomos-pdf-image`, which fuzz targets alone link. The row of
`ci/dependency-direction.tsv` that admits it is `atomos-pdf-image`'s,
"No row links it before roadmap M22.402 (its codecs' conformance and
differential tests) is done: the decoders read hostile files", and the
code that will call it is the PDF interpreter's, roadmap M22.192, which
draws a page's images through `atomos-pdf-image`.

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

hayro's `NOTICE.md` names code it adapted from PDFBox (the encoding maps
of standard fonts, the list of common dictionary keys), pdf.js (CalRGB and
CalGray, the flate decoder, AES, MD5, SHA and RC4) and the png crate (PNG
predictors). None of it is in `hayro-ccitt` or in the part of
hayro-syntax's `filter/ccitt.rs` cut into `src/packed.rs`, so no entry
pertains to this crate and none travels with it.

## What atomos changed

What is atomos's own throughout: the budget (`atomos-budget`) in place of
upstream's cancellation -- the two change lists reserved before they are
made, the fuel spent per row and per code, a stale request stopped at its
next spend -- `/DamagedRowsBeforeError` and the damaged rows of ISO
32000-2 table 11, the packed rows reserved in strips, typed errors made
with `thiserror`, no indexing, `unwrap` or truncating cast on what the data
decides, `#![forbid(unsafe_code)]`, and the code base's names.

The commit followed is newer than the release `hayro-ccitt` 0.6.0: every
file of upstream's `src/` but `bit_reader.rs`, `cancel.rs` and `sync.rs`
changed since that release -- the sink of rows renamed `RowSink`, `/Rows`
an `Option`, `/Rows` 0 decoding nothing, the overflow error folded into
the invalid code, the cancellation check and the white fill of a row
written once -- and the files here follow the commit's.

The decoder's state, upstream's `context.rs`, is `decoder`: the reference
and coding rows, `a0`, `b1`, `b2`, the one- and two-dimensional rows, with
the reservation, the fuel and the replacement of a damaged row atomos's
own. Upstream's recovery of a broken Group 3 row, which had no limit and
kept the row's decoded part filled white, is ISO 32000-2 table 11's
damaged row here: replaced by the previous row if that was not damaged,
else by a white row, and stopped once more follow one another than
`/DamagedRowsBeforeError` tolerates (upstream ignores the entry). The run
codes are read one at a time (the decoder sums the make-up codes and fuels
each), the zero runs counted 32 bits at a time, and `only_zeros_left` is
atomos's own. T.4 tables 2 and 3 are written as T.4 prints the codes, as
bit strings, the length no longer a column of its own, and the lookups
built once at run time in place of a `const fn`; the codes are written by
hand, and generating them from a source the repository holds (CONTRIBUTING
§5 rule 7) is roadmap M22.404.

Of hayro-syntax's `filter/ccitt.rs`, its `BitPackDecoder` alone is cut
into `packed` (`PackedRows`): rows packed one bit a pixel, reserved of the
budget in strips before the buffer grows, and `fill_to` atomos's own, its
rows' work spent and their bytes reserved before one is made. The rest of
that file, the filter's reading of the PDF dictionary and its eight-bit
expansion, is the PDF side's (`atomos-pdf-image`), which lists the file;
its hash is in `ci/adopted/hayro-syntax.sha256` by that crate.

Not taken within the files followed, each named by its item:
`DecodeSettings::strict` and every path it switched on -- one way, the
lenient decoding PDF's readers need; a broken row is a damaged row (above)
or an error, never a stricter second mode -- and the `std` feature and the
`no_std` build, since atomos always has `std`.

Departures from upstream's behaviour, each atomos's own. Data of nothing
but zero bits holds no row: under Group 3 and Group 4 alike, the padding
after the last row ends the image, where upstream read it as a row and
failed (Group 3 with no data at all, Group 4 with six bits of padding or
more and `/Rows` absent). `/Columns` up to 2^32 - 1 is refused by the
budget before the change lists are made (8 bytes a column), where upstream
allocated them as the row grew.

hayro's commit 715b154b4b6149a2697cf08971760f322144180b, after the one
followed ("tests: Move the malformed image streams into the decoder
crates", hayro pull request 2188), moves malformed image streams out of
the workspace's `tests/pdfs/load/` and adds
`hayro-ccitt/tests/streams/malformed_g3_2d_truncated.bin` with a test
`truncated` in `tests/g3_2d.rs`; it changes no file followed here, and the
watch lists it among the commits after the one followed.

## Changes taken

None.

## Upstream tests

Upstream's tests are one target, `hayro-ccitt/tests/main.rs`, and its
modules, 58 tests in 10 files; the crate's `src/` holds no `#[cfg(test)]`
module and no documentation example. Each is ported to the test named,
under this crate's `tests/`. At this commit every one runs with `strict:
false`, the one way taken here, so none is strict-only and none is left
out. Upstream's `tests/README.md` says what the data are: "Each test
decodes a raw CCITT stream from `streams/` and compares the result against
an image in `references/`", the references optimised with oxipng.
Atomos's own tests write their streams bit by bit from T.4's tables
(`tests/common/mod.rs`'s `bits`).

- `hayro-ccitt:hayro-ccitt/tests/main.rs` -> `tests/common/mod.rs` -- the harness: the reference reader, the collecting sink that checks each row's changes, `check`, `check_consumed`, `check_malformed`; the references read with the png crate in place of the `image` crate
- `hayro-ccitt:hayro-ccitt/tests/codes.rs` `g3_1d` -> `tests/codes.rs` `every_run_length_decodes_in_one_dimension`
- `hayro-ccitt:hayro-ccitt/tests/codes.rs` `g3_2d` -> `tests/codes.rs` `every_run_length_decodes_in_group_3_two_dimensional_coding`
- `hayro-ccitt:hayro-ccitt/tests/codes.rs` `g4` -> `tests/codes.rs` `every_run_length_decodes_in_group_4`
- `hayro-ccitt:hayro-ccitt/tests/edges.rs` `g4` -> `tests/codes.rs` `changes_at_the_row_edges_decode_in_group_4`
- `hayro-ccitt:hayro-ccitt/tests/edges.rs` `g3_1d` -> `tests/codes.rs` `changes_at_the_row_edges_decode_in_one_dimension`
- `hayro-ccitt:hayro-ccitt/tests/edges.rs` `g3_2d` -> `tests/codes.rs` `changes_at_the_row_edges_decode_in_group_3_two_dimensional_coding`
- `hayro-ccitt:hayro-ccitt/tests/modes.rs` `pass_g4` -> `tests/codes.rs` `pass_mode_decodes_in_group_4_and_group_3`
- `hayro-ccitt:hayro-ccitt/tests/modes.rs` `pass_g3_2d` -> `tests/codes.rs` `pass_mode_decodes_in_group_4_and_group_3`
- `hayro-ccitt:hayro-ccitt/tests/modes.rs` `vertical_g4` -> `tests/codes.rs` `vertical_mode_decodes_in_group_4_and_group_3`
- `hayro-ccitt:hayro-ccitt/tests/modes.rs` `vertical_g3_2d` -> `tests/codes.rs` `vertical_mode_decodes_in_group_4_and_group_3`
- `hayro-ccitt:hayro-ccitt/tests/modes.rs` `horizontal_g4` -> `tests/codes.rs` `horizontal_mode_decodes_in_group_4_and_group_3`
- `hayro-ccitt:hayro-ccitt/tests/modes.rs` `horizontal_g3_2d` -> `tests/codes.rs` `horizontal_mode_decodes_in_group_4_and_group_3`
- `hayro-ccitt:hayro-ccitt/tests/dimensions.rs` `width_1_g4` -> `tests/codes.rs` `a_picture_one_pixel_wide_decodes_under_each_coding`
- `hayro-ccitt:hayro-ccitt/tests/dimensions.rs` `width_1_g3_1d` -> `tests/codes.rs` `a_picture_one_pixel_wide_decodes_under_each_coding`
- `hayro-ccitt:hayro-ccitt/tests/dimensions.rs` `width_1_g3_2d` -> `tests/codes.rs` `a_picture_one_pixel_wide_decodes_under_each_coding`
- `hayro-ccitt:hayro-ccitt/tests/dimensions.rs` `height_1_g4` -> `tests/codes.rs` `a_picture_one_pixel_high_decodes_under_each_coding`
- `hayro-ccitt:hayro-ccitt/tests/dimensions.rs` `height_1_g3_1d` -> `tests/codes.rs` `a_picture_one_pixel_high_decodes_under_each_coding`
- `hayro-ccitt:hayro-ccitt/tests/dimensions.rs` `height_1_g3_2d` -> `tests/codes.rs` `a_picture_one_pixel_high_decodes_under_each_coding`
- `hayro-ccitt:hayro-ccitt/tests/dimensions.rs` `max_columns_g4` -> `tests/codes.rs` `the_largest_column_count_is_refused_by_the_budget_before_it_is_allocated` -- upstream asked only that the decode ends; here the budget refuses the change lists
- `hayro-ccitt:hayro-ccitt/tests/g3_1d.rs` `plain` -> `tests/group3.rs` `one_dimensional_rows_decode_without_end_of_lines`
- `hayro-ccitt:hayro-ccitt/tests/g3_1d.rs` `eol` -> `tests/group3.rs` `one_dimensional_rows_decode_with_end_of_lines`
- `hayro-ccitt:hayro-ccitt/tests/g3_1d.rs` `eol_fill` -> `tests/group3.rs` `fill_before_each_end_of_line_is_read_past`
- `hayro-ccitt:hayro-ccitt/tests/g3_1d.rs` `long_fill` -> `tests/group3.rs` `long_fill_before_each_end_of_line_is_read_past`
- `hayro-ccitt:hayro-ccitt/tests/g3_1d.rs` `rtc` -> `tests/group3.rs` `one_dimensional_rows_end_at_their_return_to_control`
- `hayro-ccitt:hayro-ccitt/tests/g3_1d.rs` `byte_align` -> `tests/group3.rs` `byte_aligned_one_dimensional_rows_decode`
- `hayro-ccitt:hayro-ccitt/tests/g3_1d.rs` `byte_align_eol` -> `tests/group3.rs` `byte_aligned_one_dimensional_rows_decode_with_end_of_lines`
- `hayro-ccitt:hayro-ccitt/tests/g3_1d.rs` `byte_align_eol_fill` -> `tests/group3.rs` `byte_aligned_one_dimensional_rows_decode_with_end_of_lines`
- `hayro-ccitt:hayro-ccitt/tests/g3_1d.rs` `byte_align_rtc` -> `tests/group3.rs` `byte_aligned_one_dimensional_rows_end_at_their_return_to_control`
- `hayro-ccitt:hayro-ccitt/tests/g3_2d.rs` `plain` -> `tests/group3.rs` `two_dimensional_rows_decode_without_end_of_lines`
- `hayro-ccitt:hayro-ccitt/tests/g3_2d.rs` `eol` -> `tests/group3.rs` `two_dimensional_rows_decode_with_end_of_lines`
- `hayro-ccitt:hayro-ccitt/tests/g3_2d.rs` `eol_fill` -> `tests/group3.rs` `two_dimensional_rows_decode_with_end_of_lines`
- `hayro-ccitt:hayro-ccitt/tests/g3_2d.rs` `rtc` -> `tests/group3.rs` `two_dimensional_rows_end_at_their_return_to_control`
- `hayro-ccitt:hayro-ccitt/tests/g3_2d.rs` `byte_align` -> `tests/group3.rs` `byte_aligned_two_dimensional_rows_decode`
- `hayro-ccitt:hayro-ccitt/tests/g3_2d.rs` `byte_align_eol` -> `tests/group3.rs` `byte_aligned_two_dimensional_rows_decode`
- `hayro-ccitt:hayro-ccitt/tests/g3_2d.rs` `byte_align_eol_fill` -> `tests/group3.rs` `byte_aligned_two_dimensional_rows_decode`
- `hayro-ccitt:hayro-ccitt/tests/g3_2d.rs` `all_1d` -> `tests/group3.rs` `two_dimensional_data_of_one_dimensional_rows_decodes`
- `hayro-ccitt:hayro-ccitt/tests/g3_2d.rs` `irregular_tags` -> `tests/group3.rs` `irregular_tag_bits_decode`
- `hayro-ccitt:hayro-ccitt/tests/g4.rs` `plain` -> `tests/group4.rs` `group_4_rows_decode`
- `hayro-ccitt:hayro-ccitt/tests/g4.rs` `eofb` -> `tests/group4.rs` `group_4_rows_end_at_their_end_of_block`
- `hayro-ccitt:hayro-ccitt/tests/g4.rs` `eofb_pad_bits` -> `tests/group4.rs` `what_follows_the_end_of_block_is_not_read`
- `hayro-ccitt:hayro-ccitt/tests/g4.rs` `eofb_trailing_data` -> `tests/group4.rs` `what_follows_the_end_of_block_is_not_read`
- `hayro-ccitt:hayro-ccitt/tests/g4.rs` `byte_align` -> `tests/group4.rs` `byte_aligned_group_4_rows_decode`
- `hayro-ccitt:hayro-ccitt/tests/g4.rs` `byte_align_eofb` -> `tests/group4.rs` `byte_aligned_group_4_rows_decode`
- `hayro-ccitt:hayro-ccitt/tests/g4.rs` `eol` -> `tests/group4.rs` `end_of_lines_before_group_4_rows_are_read_past`
- `hayro-ccitt:hayro-ccitt/tests/g4.rs` `truncated` -> `tests/group4.rs` `a_cut_stream_decodes_without_a_panic`
- `hayro-ccitt:hayro-ccitt/tests/recovery.rs` `corrupt_line_g3_1d` -> `tests/damaged.rs` `a_corrupt_row_read_as_a_run_past_its_end_is_white` -- its changed byte reads as a valid make-up code, so the row is no damaged row and upstream's reference holds
- `hayro-ccitt:hayro-ccitt/tests/recovery.rs` `truncated_line_g3_1d` -> `tests/damaged.rs` `a_row_cut_short_is_replaced_by_the_row_before_it`, `tests/damaged.rs` `with_none_tolerated_the_first_damaged_row_stops_the_decode` -- against upstream's base picture with row 40 replaced by row 39 as table 11 says, in place of upstream's reference of the row's decoded part filled white
- `hayro-ccitt:hayro-ccitt/tests/recovery.rs` `truncated_line_g3_2d` -> `tests/damaged.rs` `a_two_dimensional_row_cut_short_is_replaced_by_the_row_before_it` -- against upstream's base picture with row 40 replaced by row 39, row 41, coded against the true row 40, held to its width only
- `hayro-ccitt:hayro-ccitt/tests/recovery.rs` `eol_flag_without_eols` -> `tests/damaged.rs` `end_of_line_said_but_absent_decodes_without_them`
- `hayro-ccitt:hayro-ccitt/tests/recovery.rs` `run_past_line_end_g3_1d` -> `tests/damaged.rs` `a_run_past_the_row_end_is_cut_at_it`
- `hayro-ccitt:hayro-ccitt/tests/recovery.rs` `truncated_line_g4` -> `tests/group4.rs` `data_cut_inside_a_row_gives_the_row_filled_white`
- `hayro-ccitt:hayro-ccitt/tests/settings.rs` `rows_fewer_than_data` -> `tests/parameters.rs` `fewer_rows_asked_than_coded_stop_the_decode_there`
- `hayro-ccitt:hayro-ccitt/tests/settings.rs` `eofb_before_rows` -> `tests/parameters.rs` `an_end_of_block_before_the_rows_asked_ends_the_decode`
- `hayro-ccitt:hayro-ccitt/tests/settings.rs` `rows_unknown_rtc` -> `tests/parameters.rs` `without_rows_the_return_to_control_ends_the_decode`
- `hayro-ccitt:hayro-ccitt/tests/settings.rs` `rows_unknown_rtc_2d` -> `tests/parameters.rs` `without_rows_the_return_to_control_ends_the_decode`
- `hayro-ccitt:hayro-ccitt/tests/settings.rs` `end_of_block_without_eofb` -> `tests/parameters.rs` `an_end_of_block_expected_and_absent_is_no_error`
- `hayro-ccitt:hayro-ccitt/tests/settings.rs` `end_of_block_without_rtc` -> `tests/parameters.rs` `an_end_of_block_expected_and_absent_is_no_error`
- `hayro-ccitt:hayro-ccitt/tests/cancel.rs` `cancelled` -> `tests/budget.rs` `a_stale_request_stops_the_decode_before_its_first_row` -- on a ticket of `atomos_budget::Cancellation`
- `hayro-ccitt:hayro-ccitt/tests/streams/` -> `tests/fixtures/streams/` -- all 49 coded streams (49,946 bytes), each as `<name>.hex`: upstream's bytes unchanged, written as hexadecimal digits, two a byte, in lines of 64 digits (101,480 bytes of text), so that every file of the repository outside the fuzz corpora is text or plainly binary (§1); the tests' helper reads them back to the bytes
- `hayro-ccitt:hayro-ccitt/tests/references/` -> `tests/fixtures/references/` -- 11 of the 13 reference pictures (3,873 bytes), each under its upstream name; the other two are the lines below
- `hayro-ccitt:hayro-ccitt/tests/references/g3_1d_truncated_line.png` -- not ported: it holds upstream's recovery of a cut row, which the damaged rows of table 11 replace; its test reads the base picture with the row replaced instead
- `hayro-ccitt:hayro-ccitt/tests/references/g3_2d_truncated_line.png` -- not ported: it holds upstream's recovery of a cut row, which the damaged rows of table 11 replace; its test reads the base picture with the row replaced instead
- `hayro-ccitt:tests/pdfs/load/issue52.pdf` -- not ported: hayro's workspace loads and draws it with no expectation but no panic, its CCITT stream reaching this decoder through hayro-syntax's filter; its stream cut out and decoded here against a reference is roadmap M22.402's, and the class (no panic, the decode bounded) is held by `tests/properties.rs` `any_bytes_decode_within_their_budget`
- `hayro-ccitt:tests/pdfs/load/issue156.pdf` -- not ported: hayro's workspace loads and draws it with no expectation but no panic, its CCITT stream reaching this decoder through hayro-syntax's filter; its stream cut out and decoded here against a reference is roadmap M22.402's, and the class (no panic, the decode bounded) is held by `tests/properties.rs` `any_bytes_decode_within_their_budget`
- `hayro-ccitt:tests/pdfs/load/issue676.pdf` -- not ported: hayro's workspace loads and draws it with no expectation but no panic, its CCITT stream reaching this decoder through hayro-syntax's filter; its stream cut out and decoded here against a reference is roadmap M22.402's, and the class (no panic, the decode bounded) is held by `tests/properties.rs` `any_bytes_decode_within_their_budget`
- `hayro-ccitt:tests/pdfs/load/issue677.pdf` -- not ported: hayro's workspace loads and draws it with no expectation but no panic, its inline image's CCITT data (`/CCF`) reaching this decoder through hayro-syntax's filter; its data cut out and decoded here against a reference is roadmap M22.402's, and the class (no panic, the decode bounded) is held by `tests/properties.rs` `any_bytes_decode_within_their_budget`
- `hayro-ccitt:tests/pdfs/load/issue678.pdf` -- not ported: hayro's workspace loads and draws it with no expectation but no panic, its CCITT stream reaching this decoder through hayro-syntax's filter; its stream cut out and decoded here against a reference is roadmap M22.402's, and the class (no panic, the decode bounded) is held by `tests/properties.rs` `any_bytes_decode_within_their_budget`
- `hayro-ccitt:tests/pdfs/load/issue679.pdf` -- not ported: hayro's workspace loads and draws it with no expectation but no panic, its CCITT stream reaching this decoder through hayro-syntax's filter; its stream cut out and decoded here against a reference is roadmap M22.402's, and the class (no panic, the decode bounded) is held by `tests/properties.rs` `any_bytes_decode_within_their_budget`
- `hayro-ccitt:tests/pdfs/load/issue681.pdf` -- not ported: hayro's workspace loads and draws it with no expectation but no panic, its CCITT stream reaching this decoder through hayro-syntax's filter; its stream cut out and decoded here against a reference is roadmap M22.402's, and the class (no panic, the decode bounded) is held by `tests/properties.rs` `any_bytes_decode_within_their_budget`
- `hayro-ccitt:tests/pdfs/load/issue683.pdf` -- not ported: hayro's workspace loads and draws it with no expectation but no panic, its CCITT stream reaching this decoder through hayro-syntax's filter; its stream cut out and decoded here against a reference is roadmap M22.402's, and the class (no panic, the decode bounded) is held by `tests/properties.rs` `any_bytes_decode_within_their_budget`
- `hayro-ccitt` documentation examples: 0 -- upstream's `src/` and README carry none; `src/lib.rs`'s example here is atomos's own
- `hayro-syntax` documentation examples: 0 -- `hayro-syntax/src/filter/ccitt.rs`, the one file of hayro-syntax this crate cuts from, carries none

All 58 of upstream's tests are ported, into 47 tests; the eight PDFs of
hayro's workspace that carry CCITT data are not ported.

## Names

- `hayro-ccitt:hayro-ccitt/src/lib.rs` `DecodeSettings` -> `src/lib.rs` `Parameters` -- named for ISO 32000-2 table 11's entries
- `hayro-ccitt:hayro-ccitt/src/lib.rs` `DecodeSettings::rows_are_byte_aligned` -> `src/lib.rs` `Parameters::encoded_byte_align` -- table 11's `/EncodedByteAlign`
- `hayro-ccitt:hayro-ccitt/src/lib.rs` `DecodeSettings::encoding` -> `src/lib.rs` `Parameters::coding`
- `hayro-ccitt:hayro-ccitt/src/lib.rs` `EncodingMode` -> `src/lib.rs` `Coding`
- `hayro-ccitt:hayro-ccitt/src/lib.rs` `EncodingMode::Group3_1D` -> `src/lib.rs` `Coding::Group3OneDimensional`
- `hayro-ccitt:hayro-ccitt/src/lib.rs` `EncodingMode::Group3_2D` -> `src/lib.rs` `Coding::Group3TwoDimensional`
- `hayro-ccitt:hayro-ccitt/src/lib.rs` `RowSink::push_row` -> `src/lib.rs` `RowSink::row` -- fallible here, so that a sink's budget stops the decode
- `hayro-ccitt:hayro-ccitt/src/error.rs` `DecodeError` -> `src/error.rs` `Error`
- `hayro-ccitt:hayro-ccitt/src/error.rs` `DecodeError::UnexpectedEof` -> `src/error.rs` `Error::UnexpectedEnd`
- `hayro-ccitt:hayro-ccitt/src/error.rs` `DecodeError::Cancelled` -> `src/error.rs` `Error::Stopped` -- folded into the budget's stop, which carries why
- `hayro-ccitt:hayro-ccitt/src/bit_reader.rs` `BitReader::peek_u32` -> `src/bit_reader.rs` `BitReader::peek`
- `hayro-ccitt:hayro-ccitt/src/bit_reader.rs` `BitReader::byte_pos` -> `src/bit_reader.rs` `BitReader::byte_position`
- `hayro-ccitt:hayro-ccitt/src/codes.rs` `BitReader::decode_run` -> `src/codes.rs` `BitReader::run_code` -- one code at a time, read with the colour's lookup; the decoder sums a run's codes
- `hayro-ccitt:hayro-ccitt/src/codes.rs` `BitReader::decode_mode` -> `src/codes.rs` `BitReader::mode`
- `hayro-ccitt:hayro-ccitt/src/codes.rs` `BitReader::skip_eols` -> `src/codes.rs` `BitReader::skip_end_of_lines` -- one method, its bound an argument
- `hayro-ccitt:hayro-ccitt/src/codes.rs` `BitReader::skip_eols_max` -> `src/codes.rs` `BitReader::skip_end_of_lines`
- `hayro-ccitt:hayro-ccitt/src/codes.rs` `BitReader::skip_to_eol` -> `src/codes.rs` `BitReader::skip_to_end_of_line`
- `hayro-ccitt:hayro-ccitt/src/context.rs` `DecoderContext` -> `src/decoder.rs` `Decoder`
- `hayro-ccitt:hayro-ccitt/src/context.rs` `DecoderContext::settings` -> `src/decoder.rs` `Decoder::parameters`
- `hayro-ccitt:hayro-ccitt/src/context.rs` `DecoderContext::pixels_decoded` -> `src/decoder.rs` `Decoder::decoded`
- `hayro-ccitt:hayro-ccitt/src/context.rs` `DecoderContext::has_eols` -> `src/decoder.rs` `Decoder::has_end_of_lines`
- `hayro-ccitt:hayro-ccitt/src/context.rs` `DecoderContext::fill_line_white` -> `src/decoder.rs` `Decoder::fill_row_white`
- `hayro-ccitt:hayro-ccitt/src/context.rs` `DecoderContext::next_line` -> `src/decoder.rs` `Decoder::next_row`
- `hayro-ccitt:hayro-ccitt/src/context.rs` `decode_1d_line` -> `src/decoder.rs` `Decoder::one_dimensional_row`
- `hayro-ccitt:hayro-ccitt/src/context.rs` `decode_2d_line` -> `src/decoder.rs` `Decoder::two_dimensional_row`
- `hayro-ccitt:hayro-ccitt/src/context.rs` `Color` -> `src/decoder.rs` `Colour`

## Not taken

- `hayro-ccitt:hayro-ccitt/src/cancel.rs` -- `CancelCheck` and `CancelHandle`: the budget's ticket (`atomos_budget::Cancellation`) stops a decode instead, which `Budget::spend` checks at every row and every 1,024 codes
- `hayro-ccitt:hayro-ccitt/src/sync.rs` -- its `Arc` or `Rc` served `cancel.rs` under `no_std`; atomos always has `std`, and the budget's ticket is shared by the standard library's `Arc`

## Files

- `hayro-ccitt:hayro-ccitt/src/lib.rs` -> `src/lib.rs` -- `decode` under `Parameters` (with `/DamagedRowsBeforeError` added, `strict` and the cancel handle gone) drawing on a budget, `RowSink` fallible, `Decoded` saying the bytes read and the rows given: a decode of a hostile file is bounded by its budget and a sink's refusal stops it (REQ-PDF-17, REQ-PDF-18), and PDF's lenient reading is the one way
- `hayro-ccitt:hayro-ccitt/src/error.rs` -> `src/error.rs` -- `DamagedRows` and `Stopped(Stop)` added and upstream's `Cancelled` folded into `Stopped`, made with `thiserror`: a decode stops for table 11's damaged rows or for the budget, and says which
- `hayro-ccitt:hayro-ccitt/src/bit_reader.rs` -> `src/bit_reader.rs` -- the refill without indexing or unwrapping, positions that saturate and a bit read as a `bool`: no read of the data's bytes can panic or overflow, whatever the data
- `hayro-ccitt:hayro-ccitt/src/codes.rs` -> `src/codes.rs` -- one run code read at a time, the zero runs counted 32 bits at a time and `only_zeros_left` added: the decoder sums and fuels each make-up code (REQ-PDF-18), and padding after the last row is no row
- `hayro-ccitt:hayro-ccitt/src/context.rs` -> `src/decoder.rs` -- the change lists reserved of the budget, the fuel per row and per 1,024 codes, and the replacement of a damaged row: the decode is bounded by its budget (REQ-PDF-17, REQ-PDF-18), and table 11's damaged rows replace upstream's recovery
- `hayro-ccitt:hayro-ccitt/src/group3.rs` -> `src/group3.rs` -- a broken row is ISO 32000-2 table 11's damaged row, replaced by the row before it or white and bounded by `/DamagedRowsBeforeError`, in place of upstream's recovery without a limit; the fuel spent per row: a reader of a PDF decodes as table 11 says, and endless broken rows end
- `hayro-ccitt:hayro-ccitt/src/group4.rs` -> `src/group4.rs` -- each row begun by spending its fuel and its end-of-lines counted, the strict mode gone and padding after the last row ending the image: the decode is bounded by its budget (REQ-PDF-18), and the lenient reading is the one way
- `hayro-ccitt:hayro-ccitt/src/tables.rs` -> `src/tables.rs` -- T.4 tables 2 and 3 written as T.4 prints the codes, as bit strings, and the lookups built once at run time without casts in place of a `const fn`: a reader checks each code against T.4's printed table (their generation is roadmap M22.404)
- `hayro-syntax:hayro-syntax/src/filter/ccitt.rs` (listed by atomos-pdf-image) -> `src/packed.rs` -- its `BitPackDecoder` alone, as `PackedRows`, with the strips reserved of the budget before the buffer grows, the painting without indexing, and `fill_to`, whose white rows are filled in one step with their work spent before they are made: the rows of a hostile file take no memory the budget has not granted (REQ-PDF-17, REQ-PDF-24)
