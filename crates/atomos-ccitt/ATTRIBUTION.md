# Attribution

| Upstream | Source | Version | Follows | Licence |
| --- | --- | --- | --- | --- |
| hayro-ccitt | crates.io | 0.6.0 | 0.6.0 | Apache-2.0 OR MIT |

This crate, the one decoder of CCITT fax images in atomos (ITU-T T.4,
Group 3, and T.6, Group 4), is adopted code: the CCITT codec of **hayro**
(repository <https://github.com/LaurenzV/hayro>), its crate `hayro-ccitt`,
taken in, restructured and held to atomos's whole standard, as [decision
0254](../../docs/decisions/0254-atomos-reads-edits-and-signs-pdf-with-its-own-engine-adopted-from-hayro.md)
and decision 0149 record. hayro is named here as the origin only; the code
is atomos's own, and compatible with nothing upstream.

**The code was taken at upstream commit
`abc33a272b68c018b12c9f56b918925fe97e54d4`** of hayro's `main`
(2026-12-22, "hayro-syntax: Remove the type parameter of `MaybeRef`
(#2178)"), the commit the PDF syntax (`atomos-pdf-syntax`) was taken at.
The watch follows releases, as crates.io publishes them: the crate's
manifest declares **`hayro-ccitt` 0.6.0** as the upstream it follows
(C-ORIGIN-1) (crates.io's `hayro-ccitt-0.6.0.crate`,
SHA-256 `7386a71562102ab9cdf8c0d48b30112f0fcd44660539c6b671a1d48a91c58833`)
as both the version taken from and the version followed. The commit is
newer than that release: every file of `src/` but `bit_reader.rs`,
`cancel.rs` and `sync.rs` changed since it -- the sink of rows renamed
`RowSink`, `/Rows` an `Option`, `/Rows` 0 decoding nothing, the overflow
error folded into the invalid code, the cancellation check and the white
fill of a row written once -- so the next release's watch flags every
file named below, and each is read against what is here: `ci/adopted.py`
fails the `deps` stage where a newer release changes a file named below,
or where an advisory names the version followed. The watch reads
upstream's commit subjects too (Q13): hayro writes `<crate>: <summary>`,
and those of `hayro-ccitt:` are this crate's to read. The release's crate
carries no tests (its manifest excludes `/tests/`); the tests and their
data below are the commit's.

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
predictors). None of it is in `hayro-ccitt`, so no entry pertains to this
crate and none travels with it.

## What was taken, file by file

One line per upstream file and the module of this crate that follows it.
What is atomos's own throughout: the budget (`atomos-budget`) in place of
upstream's cancellation -- the two change lists reserved before they are
made, the fuel spent per row and per code, a stale request stopped at its
next spend -- `/DamagedRowsBeforeError` and the damaged rows of ISO
32000-2 table 11, the packed rows reserved in strips, typed errors made
with `thiserror`, no indexing, `unwrap` or truncating cast on what the data
decides, `#![forbid(unsafe_code)]`, and the code base's names.

hayro-ccitt:

- `src/lib.rs` -> the crate root: `decode`, its `Parameters` (upstream's
  `DecodeSettings`, named for ISO 32000-2 table 11's entries and with
  `/DamagedRowsBeforeError` added), `Coding` (upstream's `EncodingMode`),
  `RowSink` (fallible here, so that a sink's budget stops the decode) and
  `Decoded` (atomos's own: the bytes read and the rows given).
- `src/error.rs` -> `error`: `Error`, with `DamagedRows` and
  `Stopped(Stop)` atomos's own and upstream's `Cancelled` folded into
  `Stopped`.
- `src/bit_reader.rs` -> `bit_reader`.
- `src/codes.rs` -> `codes`: one run code read at a time (the decoder sums
  the make-up codes and fuels each); the zero runs counted 32 bits at a
  time; `only_zeros_left` atomos's own.
- `src/context.rs` -> `decoder`: the reference and coding rows, `a0`,
  `b1`, `b2`, the one- and two-dimensional rows; the reservation, the fuel
  and the replacement of a damaged row atomos's own.
- `src/group3.rs` -> `group3`: upstream's recovery of a broken row, which
  had no limit and kept the row's decoded part filled white, is ISO
  32000-2 table 11's damaged row here: replaced by the previous row if
  that was not damaged, else by a white row, and stopped once more follow
  one another than `/DamagedRowsBeforeError` tolerates (upstream ignores
  the entry).
- `src/group4.rs` -> `group4`.
- `src/tables.rs` -> `tables`: T.4 tables 2 and 3 written as T.4 prints
  the codes, as bit strings, the length no longer a column of its own;
  the lookups built once at run time in place of a `const fn`. The codes
  are written by hand; generating them from a source the repository holds
  (CONTRIBUTING §5 rule 7) is roadmap M22.404.

hayro-syntax:

- `filter/ccitt.rs` of hayro-syntax 0.10.0, its `BitPackDecoder` alone ->
  `packed` (`PackedRows`): rows packed one bit a pixel, now reserved of the
  budget in strips before the buffer grows, and `fill_to` atomos's own,
  its rows' work spent and their bytes reserved before one is made. The
  rest of that file, the filter's reading of the PDF dictionary and its
  eight-bit expansion, is the PDF side's (`atomos-pdf-image`), not this
  crate's. A file of an upstream is listed by one crate alone
  (C-ORIGIN-1): `atomos-pdf-image`, whose `ccitt` follows the most of it,
  lists it, so `packed.rs` stands below as atomos's own, cut from it, and
  the file's hash and its watch are that crate's
  (`ci/adopted/hayro-syntax.sha256`).

Not taken, each named by its upstream file or item:

- `src/cancel.rs` (`CancelCheck`, `CancelHandle`): replaced by the
  budget's ticket (`atomos_budget::Cancellation`), which `Budget::spend`
  checks at every row and every 1,024 codes.
- `src/sync.rs`: its `Arc` or `Rc` served `cancel.rs` under `no_std`;
  atomos always has `std`.
- `DecodeSettings::strict` and every path it switched on: one way, the
  lenient decoding PDF's readers need; a broken row is a damaged row
  (above) or an error, never a stricter second mode.
- the `std` feature and the `no_std` build.

Departures from upstream's behaviour, each atomos's own:

- Data of nothing but zero bits holds no row: under Group 3 and Group 4
  alike, the padding after the last row ends the image, where upstream
  read it as a row and failed (Group 3 with no data at all, Group 4 with
  six bits of padding or more and `/Rows` absent).
- `/Columns` up to 2^32 - 1 is refused by the budget before the change
  lists are made (8 bytes a column), where upstream allocated them as the
  row grew.

## The upstream tests, file by file

Upstream's tests are one target, `tests/main.rs`, and its modules; the
crate's `src/` holds no `#[cfg(test)]` module. Each is ported to the test
named, under this crate's `tests/`:

- `tests/main.rs` (the harness: the reference reader, the collecting sink
  that checks each row's changes, `check`, `check_consumed`,
  `check_malformed`) -> `tests/common/mod.rs`, the references read with
  the png crate in place of the `image` crate.
- `tests/codes.rs` (`g3_1d`, `g3_2d`, `g4`) -> `codes.rs`:
  `every_run_length_decodes_in_one_dimension`,
  `every_run_length_decodes_in_group_3_two_dimensional_coding`,
  `every_run_length_decodes_in_group_4`.
- `tests/edges.rs` (`g4`, `g3_1d`, `g3_2d`) -> `codes.rs`:
  `changes_at_the_row_edges_decode_in_group_4`, `..._in_one_dimension`,
  `..._in_group_3_two_dimensional_coding`.
- `tests/modes.rs` (`pass_g4`, `pass_g3_2d`, `vertical_g4`,
  `vertical_g3_2d`, `horizontal_g4`, `horizontal_g3_2d`) -> `codes.rs`:
  `pass_mode_decodes_in_group_4_and_group_3`,
  `vertical_mode_decodes_in_group_4_and_group_3`,
  `horizontal_mode_decodes_in_group_4_and_group_3`.
- `tests/dimensions.rs` (`width_1_*`, `height_1_*`, `max_columns_g4`) ->
  `codes.rs`: `a_picture_one_pixel_wide_decodes_under_each_coding`,
  `a_picture_one_pixel_high_decodes_under_each_coding`,
  `the_largest_column_count_is_refused_by_the_budget_before_it_is_allocated`
  (upstream asked only that it ends; here the budget refuses the lists).
- `tests/g3_1d.rs` (`plain`, `eol`, `eol_fill`, `long_fill`, `rtc`,
  `byte_align`, `byte_align_eol`, `byte_align_eol_fill`,
  `byte_align_rtc`) -> `group3.rs`, one test each but the two
  `byte_align_eol*`, which are one.
- `tests/g3_2d.rs` (`plain`, `eol`, `eol_fill`, `rtc`, `byte_align`,
  `byte_align_eol`, `byte_align_eol_fill`, `all_1d`, `irregular_tags`) ->
  `group3.rs`: `eol` and `eol_fill` one test, the three `byte_align*` one.
- `tests/g4.rs` (`plain`, `eofb`, `eofb_pad_bits`, `eofb_trailing_data`,
  `byte_align`, `byte_align_eofb`, `eol`, `truncated`) -> `group4.rs`:
  `group_4_rows_decode`, `group_4_rows_end_at_their_end_of_block`,
  `what_follows_the_end_of_block_is_not_read` (both pad and trailing
  data), `byte_aligned_group_4_rows_decode` (both),
  `end_of_lines_before_group_4_rows_are_read_past`,
  `a_cut_stream_decodes_without_a_panic`.
- `tests/recovery.rs` -> `damaged.rs` and `group4.rs`:
  `corrupt_line_g3_1d` -> `a_corrupt_row_read_as_a_run_past_its_end_is_white`
  (its changed byte reads as a valid make-up code, so the row is no
  damaged row and upstream's reference holds);
  `truncated_line_g3_1d` ->
  `a_row_cut_short_is_replaced_by_the_row_before_it` and
  `truncated_line_g3_2d` ->
  `a_two_dimensional_row_cut_short_is_replaced_by_the_row_before_it`, each
  against upstream's base picture with row 40 replaced by row 39 as table
  11 says, in place of upstream's reference of the row's decoded part
  filled white (in two dimensions row 41, coded against the true row 40,
  is held to its width only), and
  `with_none_tolerated_the_first_damaged_row_stops_the_decode`;
  `eol_flag_without_eols` -> `end_of_line_said_but_absent_decodes_without_them`;
  `run_past_line_end_g3_1d` -> `a_run_past_the_row_end_is_cut_at_it`;
  `truncated_line_g4` -> `group4.rs`'s
  `data_cut_inside_a_row_gives_the_row_filled_white`.
- `tests/settings.rs` (`rows_fewer_than_data`, `eofb_before_rows`,
  `rows_unknown_rtc`, `end_of_block_without_eofb`,
  `end_of_block_without_rtc`, `rows_unknown_rtc_2d`) -> `parameters.rs`:
  `fewer_rows_asked_than_coded_stop_the_decode_there`,
  `an_end_of_block_before_the_rows_asked_ends_the_decode`,
  `without_rows_the_return_to_control_ends_the_decode` (both
  `rows_unknown_rtc*`), `an_end_of_block_expected_and_absent_is_no_error`
  (both `end_of_block_without_*`).
- `tests/cancel.rs` (`cancelled`) -> `budget.rs`:
  `a_stale_request_stops_the_decode_before_its_first_row`, on a ticket of
  `atomos_budget::Cancellation`.

No upstream test is left out: at this commit every one runs with
`strict: false`, the one way taken here, so none is strict-only.

## The test data carried

`tests/fixtures/streams/` holds all 49 of upstream's coded streams
(`tests/streams/*.bin`, 49,946 bytes), each as `<name>.hex`: upstream's
bytes unchanged, written as hexadecimal digits, two a byte, in lines of
64 digits (101,480 bytes of text), so that every file of the repository
outside the fuzz corpora is text or plainly binary (§1); the tests' helper
reads them back to the bytes. `tests/fixtures/references/` holds 11
of upstream's 13 reference pictures (`tests/references/*.png`, 3,873 bytes), each
under its upstream name. Upstream's `tests/README.md` says what they are:
"Each test decodes a raw CCITT stream from `streams/` and compares the
result against an image in `references/`", the references optimised with
oxipng. `g3_1d_truncated_line.png` and `g3_2d_truncated_line.png` are not
carried: they hold upstream's recovery, which the damaged rows of table 11
replace, and their tests read the base picture instead. Atomos's own tests
write their streams bit by bit from T.4's tables (`tests/common/mod.rs`'s
`bits`).

## Not taken

What of its upstream's `src/` the crate did not take, a unit each, and why
(CONTRIBUTING §5d rule 47; the units are `ci/adopted/hayro-ccitt.units`).

- `hayro-ccitt:src/cancel.rs` -- `CancelCheck` and `CancelHandle`, replaced by the budget's ticket (`atomos_budget::Cancellation`), which `Budget::spend` checks at every row and every 1,024 codes
- `hayro-ccitt:src/sync.rs` -- its `Arc` or `Rc` served `cancel.rs` under `no_std`; atomos always has `std`

## Files

- `hayro-ccitt:src/lib.rs` -> `src/lib.rs` -- the crate root: `decode`, its `Parameters` (upstream's `DecodeSettings`, with `/DamagedRowsBeforeError` added), `Coding` (upstream's `EncodingMode`), `RowSink` and `Decoded`
- `hayro-ccitt:src/error.rs` -> `src/error.rs` -- `DamagedRows` and `Stopped` atomos's own, upstream's `Cancelled` folded into `Stopped`
- `hayro-ccitt:src/bit_reader.rs` -> `src/bit_reader.rs`
- `hayro-ccitt:src/codes.rs` -> `src/codes.rs` -- one run code read at a time; the zero runs counted 32 bits at a time
- `hayro-ccitt:src/context.rs` -> `src/decoder.rs` -- the reference and coding rows, `a0`, `b1`, `b2`; the reservation, the fuel and the replacement of a damaged row atomos's own
- `hayro-ccitt:src/group3.rs` -> `src/group3.rs` -- upstream's recovery of a broken row is ISO 32000-2 table 11's damaged row here
- `hayro-ccitt:src/group4.rs` -> `src/group4.rs`
- `hayro-ccitt:src/tables.rs` -> `src/tables.rs` -- T.4 tables 2 and 3 written as T.4 prints the codes; the lookups built once at run time
- own -> `src/packed.rs` -- `PackedRows`, cut from the `BitPackDecoder` of hayro-syntax 0.10.0's `src/filter/ccitt.rs`, which `atomos-pdf-image` lists as its `ccitt` follows it; the strips reserved of the budget and `fill_to` atomos's own
