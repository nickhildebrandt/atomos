# Attribution

| Upstream | Source | Version | Follows | Licence |
| --- | --- | --- | --- | --- |
| rar-reader | crates.io | 0.1.0 | 0.1.0 | BSD-2-Clause |
| libarchive | git+https://github.com/libarchive/libarchive | v3.8.11 | v3.8.12 | BSD-2-Clause |

This crate reads the archive formats atomos reads itself: tar and ZIP
(decision 0135), GNU `ar` -- a Debian package's container and a static
library --, RAR and 7z. Its tar, ZIP, 7z and `ar` readers are atomos's
own; its RAR reader, the module `rar` and the module `ppmd` beside it, is
adopted code, as decision 0339 records: **rar-reader** 0.1.0 by Josh Lambert
(repository <https://github.com/centrevilletech/rar-reader>, commit
`8dcf66ab6b5a94b49bdffef077047595c6d994c6`; crates.io's
`rar-reader-0.1.0.crate`, SHA-256
`6c7fe14c4af845152fdef04b4b16be2745c7539d946972cd6c72f7fae58982f7`), taken
in, restructured and held to atomos's rules. rar-reader is itself a port to
Rust of **libarchive**'s RAR readers at tag `v3.8.11` (commit
`03036ffa409a2aa1c5bbad35be2202641a040fda`):
`libarchive/archive_read_support_format_rar.c` (RAR 1.5 to 4.x) and
`libarchive/archive_read_support_format_rar5.c` (RAR 5), and of its PPMd
variant H, `libarchive/archive_ppmd7.c` with `archive_ppmd7_private.h` and
`archive_ppmd_private.h`, which is Igor Pavlov's public-domain Ppmd7 after
Dmitry Shkarin's public-domain PPMd var.H. The RAR and PPMd code is about
four fifths of the crate's lines. The crate follows libarchive to tag
`v3.8.12` (commit `68acf70c1fb6e490e45bbd0c29590945c29a069d`), whose two RAR 5
fixes it takes (`## Changes taken`), so libarchive is declared beside
rar-reader as a second upstream, its followed files hashed in
`ci/adopted/libarchive.sha256` and its units in `ci/adopted/libarchive.units`,
as rar-reader's are in `ci/adopted/rar-reader.sha256` and
`ci/adopted/rar-reader.units`.

No code of unRAR, UnRAR.dll or WinRAR, nor anything else under RARLAB's
unRAR licence, is in rar-reader or here, and none was read for this crate:
RARLAB's licence forbids its code to make a RAR-compatible archiver, and
atomos writes no RAR. The code is atomos's own, held to atomos's whole
standard, and compatible with nothing upstream. Both upstreams are watched:
the manifest declares each (C-ORIGIN-1), and the watch reads a newer
release of either for a change to a file it keeps.

## Licence

rar-reader and the libarchive files it ports are under the **2-clause BSD
licence**; the PPMd code is in the public domain. atomos's changes are
licensed Apache-2.0, atomos's own licence (`LICENSES/Apache-2.0.txt`); the
BSD licence permits that, and its notice must travel with the source and
with every binary. rar-reader's notice, word for word from its `LICENSE`:

    Copyright (c) 2003-2007 Tim Kientzle
    Copyright (c) 2011 Andres Mejia
    Copyright (c) 2018 Grzegorz Antoniak (http://antoniak.org)
    Copyright (c) 2026 Josh Lambert
    All rights reserved.

    Redistribution and use in source and binary forms, with or without
    modification, are permitted provided that the following conditions
    are met:
    1. Redistributions of source code must retain the above copyright
       notice, this list of conditions and the following disclaimer.
    2. Redistributions in binary form must reproduce the above copyright
       notice, this list of conditions and the following disclaimer in the
       documentation and/or other materials provided with the distribution.

    THIS SOFTWARE IS PROVIDED BY THE AUTHOR(S) ``AS IS'' AND ANY EXPRESS OR
    IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES
    OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED.
    IN NO EVENT SHALL THE AUTHOR(S) BE LIABLE FOR ANY DIRECT, INDIRECT,
    INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT
    NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE,
    DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY
    THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
    (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF
    THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.

libarchive's `archive_read_support_format_rar.c` at `v3.8.12` carries, word
for word, this notice (its conditions and disclaimer are those above):

    Copyright (c) 2003-2007 Tim Kientzle
    Copyright (c) 2011 Andres Mejia
    All rights reserved.

and `archive_read_support_format_rar5.c` this:

    Copyright (c) 2018 Grzegorz Antoniak (http://antoniak.org)
    All rights reserved.

The PPMd code's headers, as libarchive (`archive_ppmd7.c`,
`archive_ppmd7_private.h`, `archive_ppmd_private.h`) and rar-reader carry
them:

    Ppmd7.c -- PPMdH codec
    2010-03-12 : Igor Pavlov : Public domain
    This code is based on PPMd var.H (2001): Dmitry Shkarin : Public domain

libarchive's `COPYING` states that every C source not listed otherwise is
under its 2-clause BSD notice; its BLAKE2 files, which this crate does not
take, are under CC0 1.0, the OpenSSL licence or Apache 2.0 at the user's
choice. libarchive's test archives under `tests/fixtures/rar/` are
libarchive's, under the 2-clause BSD licence above, copyright the libarchive
contributors who made them.

RAR and WinRAR are trademarks of win.rar GmbH; neither rar-reader nor atomos
is affiliated with it or with RARLAB.

### The LZMA SDK

7z's BCJ2 decoder, `src/sevenz/bcj2.rs`, is a port to Rust of Igor
Pavlov's **LZMA SDK** 9.20 (2010-11-18), its `C/Bcj2.c` (2008-10-04),
which is in the public domain, as its header says:

    Bcj2.c -- Converter for x86 code (BCJ2)
    2008-10-04 : Igor Pavlov : Public domain

It decodes as `Bcj2_Decode` does, made a reader of four streams rather than
a function over four buffers; nothing else of the SDK is in this crate.
7z's PPMd range decoder, beside RAR's in `src/ppmd.rs`, follows the SDK's
public-domain `Ppmd7Dec.c` (2010-03-12) as rar-reader's model follows
`Ppmd7.c`. The port is atomos's own code under atomos's licence; the
public domain asks for no notice, and this one says where it comes from.

## What atomos changed

The RAR reader is the module `rar` of this crate, beside tar's, ZIP's and
`ar`'s readers, so that RAR is held to the crate's one `Limits`, uses the one
CRC-32 (`atomos-checksum`, decision 0234) and shares code page 437 with ZIP; the
PPMd model is the crate's module `ppmd`, not `rar`'s, since 7z's PPMd is the
same model. RAR is read and never written. What it does otherwise than
rar-reader, and why (decision 0339 lists each):

- Errors are values of the module's `Error` that say what was found and
  what the format allows, and an entry's decoding error names the entry,
  its cause under it.
- `Limits` gains rar-reader's `memory` (a decoder's dictionary, filters and
  PPMd model; 320 MiB by default) and `volumes` (1,000); the bounds on
  entries, a name's and a header's bytes, an entry's size, all entries'
  together and the ratio are the crate's own, every one refused at `read`.
  The self-extractor search is a constant, 4 MiB, not a caller's setting.
- No file is opened here: `rar::read` and `rar::read_volumes` take sources,
  and `volume_name` names the next volume as a file name's bytes;
  `open_path`, `extract_to_vec`, `test`, `sanitized_path`, `NameEncoding`
  and rar-reader's command-line program are not kept.
- A name in no recorded encoding that is no UTF-8 is read as code page 437
  for every system, as ZIP's are, where rar-reader replaced its bytes for a
  UNIX one: two names stay two names. A RAR 4 link's target is bounded by
  `Limits::name_bytes`, not by a mebibyte.
- A RAR 5 dictionary is bounded by `Limits::memory` alone, up to the
  format's 4 GiB, where libarchive refuses one over 64 MiB.
- RAR 4's window keeps its history when a PPMd block asks for a model
  larger than it, as RAR and unRAR keep it, where libarchive allocates it
  again zeroed and loses the bytes not yet handed on.
- A RAR 4 entry whose data the volume cuts off is listed with the bytes
  the volume holds -- its ratio held to those -- and its data refused, as
  libarchive lists it; a service block cut so is refused, as in RAR 5.
- RAR 5's checksums keyed by the password are not handed on: they are no
  checksum of the data. A BLAKE2sp digest is handed on as
  `UncheckedBlake2sp`, checked nowhere, the entry's data held to its size
  alone, as the owner decided (D-20261224-1353-2, answering Q-658).
- In a RAR 5 solid stream an entry whose data is not its CRC-32 leaves the
  stream to go on from, and one that cannot be decoded refuses the entries
  after it at once, by its name.
- The decoders' unreachable defensive branches are removed with the proof
  of each in a comment, so that every line kept is reached by a test.
- A RAR time is jiff's, an instant for RAR 5 and a civil date and time
  for RAR 4, the one calendar (decision 0107): rar-reader's own count of
  days is not kept.

What libarchive does not read, this does not read either, each refused by
name: RAR 1.5 and 2.x compression, RAR 4 solid streams after their first
entry (roadmap M12.99), RAR 4 filter programs beyond the five standard ones,
PPMd blocks with a filter, RAR 7's compression, and encryption.

libarchive `v3.8.12` changed `archive_read_support_format_rar5.c` after
`v3.8.11`, the version rar-reader ports; `archive_read_support_format_rar.c`
changed only in its error texts and integer types, `archive_ppmd7.c` and
the two PPMd headers not at all. This crate follows `v3.8.12`:

- A solid stream whose dictionary grows from one entry to the next keeps
  the larger window, its history moved to where the larger mask expects it,
  and never shrinks it (libarchive pull request 3898, taken in `rar::rar5`;
  `## Changes taken`).
- A table's lengths are checked before the table is built (libarchive pull
  request 3909, taken in `rar::rar5`); its resumption of a decoder after a
  refused table does not apply: a failed entry drops its solid stream's
  state.
- A grown window's new memory left uninitialised in C (libarchive pull
  request 3888) does not apply: a window here is zeroed when it is made.
- An extra record shorter than its kind (libarchive pull request 3894):
  each record is read only within its own size, and such an archive is
  refused whole where libarchive skips the entry.
- Error messages and integer types (libarchive pull requests 3874 and
  3805): the errors here say what was found, and the CRC-32 is
  `atomos-checksum`'s.

`tests/fixtures/rar/make-fixtures.sh` decodes the test archives again from
a clone of libarchive, from tag `v3.8.11` and, for the seven `v3.8.12`
added, from `v3.8.12`; each was checked byte for byte against libarchive's
file at its tag.

## Changes taken

- `libarchive` pull request 3898, commit `508594d1ae35295f265ceccb27111d3c359c503e` -> `src/rar/rar5/mod.rs` -- a solid RAR 5 stream whose dictionary grows keeps the larger window with its history moved to where the larger mask expects it, and a smaller dictionary never shrinks it (`Decoder::grow`, `Decoder::decode_file`), where rar-reader refused a dictionary that changed
- `libarchive` pull request 3909, commit `b1d6572cd9bc20b516958892358f88edb81dfe1d` -> `src/rar/rar5/mod.rs` -- a Huffman table's lengths checked for an oversubscribed code before the table is touched (`DecodeTable::create`); the resumption of a failed entry's decoder that the same change forbids is not reached here, where a failed entry drops its stream's state
- `libarchive` pull request 3894, commit `deb2af67770cbca45365e0d1f5742ba5c24a7c44` -> `src/rar/rar5/header.rs` -- a hash or time record shorter than its fields is refused; this reader already read each record within its own size, and refuses the archive where libarchive skips the entry
- `libarchive` issue 2565, commit `a612bf62f86a6faa47bd57c52b94849f0a404d8c` -> `tests/rar.rs` -- a RAR 4 filter's block past the window (libarchive pull request 2599, in `v3.8.11`), which `rar::rar4::filters` refuses; its test archive is held by the crate's tests
- `libarchive` issue 2249 -> `tests/rar/oracles.rs` -- a RAR 5 archive holding a ZIP that libarchive took for the ZIP, read as RAR in `v3.8.11`; the pinned bsdtar 3.7.4 still has the defect, so the oracle leaves that archive out
- `libarchive` issue 2711 -> `tests/rar/oracles.rs` -- a RAR 5 file header whose one extra record is of an unknown kind, passed over in `v3.8.11`; the pinned bsdtar 3.7.4 still refuses it, so the oracle leaves that archive out
- `libarchive` advisory GHSA-9h2c-464f-j3hj, commit `71f6b7c1d804285d591877a443bba20ddc3a0b00` -> `tests/rar/oracles.rs` -- a RAR 5 block whose body holds bytes no field claims is skipped whole before the next header, where libarchive parsed the same bytes again and stalled (libarchive pull request 3091, in `v3.8.11`); this reader reads each block within its own size, and the oracle leaves the two archives out, which 7-Zip does not open
- `libarchive` advisory CVE-2026-4111, commit `ec19fcbd20b18bd3b0fdcf2b3fb97789cd1bf575` -> `tests/rar.rs` -- a RAR 5 decoder that loops without progress (libarchive pull request 2877, in `v3.8.11`); this decoder's stall detector stops one, and the crate's tests hold `test_read_format_rar5_loop_bug.rar` refused

## Upstream tests

rar-reader 0.1.0 has 57 tests: 38 unit tests in its `src/` and 19 in its
`tests/`, each below with its fate, and 5 documentation examples.
libarchive's RAR tests are its `libarchive/test/test_read_format_rar*.c`
at `v3.8.12`, 23 files of 128 tests, each below by file or one by one, and
the test archives they read, `libarchive/test/*.rar.uu`: the 121 that
`tests/fixtures/rar/` holds, decoded from uuencoding under their names
(114 of tag `v3.8.11`, the seven `v3.8.12` added beside them), and the 17
it does not hold, each with its reason. `tests/rar.rs` reads the archives
as libarchive's tests say they read, and `tests/rar/oracles.rs` holds the
reader to the pinned bsdtar and 7-Zip.

- `rar-reader:src/bits.rs` `reads_msb_first_across_refills` -> `src/rar/bits.rs` `bits_are_read_most_significant_first_across_refills`
- `rar-reader:src/bits.rs` `alignment_and_end` -> `src/rar/bits.rs` `alignment_skips_to_the_next_byte_and_the_end_gives_none`
- `rar-reader:src/blake2sp.rs` `rfc7693_abc` -- not ported: tests BLAKE2sp, which the crate does not keep (`## Not taken`: `rar-reader:src/blake2sp.rs`)
- `rar-reader:src/blake2sp.rs` `pieces_do_not_change_the_digest` -- not ported: tests BLAKE2sp, which the crate does not keep (`## Not taken`: `rar-reader:src/blake2sp.rs`)
- `rar-reader:src/crc32.rs` `known_values` -- not ported: tests rar-reader's CRC-32, which the crate does not keep (`## Not taken`: `rar-reader:src/crc32.rs`); `atomos-checksum`'s tests hold the one CRC-32
- `rar-reader:src/crc32.rs` `tables_agree_with_bitwise_and_chaining` -- not ported: tests rar-reader's CRC-32, which the crate does not keep (`## Not taken`: `rar-reader:src/crc32.rs`); `atomos-checksum`'s tests hold the one CRC-32
- `rar-reader:src/ppmd7.rs` `tables_match_the_reference_construction` -> `src/ppmd.rs` `the_tables_are_built_as_ppmd7_construct_builds_them`
- `rar-reader:src/ppmd7.rs` `any_input_decodes_without_panicking` -> `src/ppmd.rs` -- the property `a_model_of_any_bytes_decodes_without_panicking`, beside the model's other unit tests and properties
- `rar-reader:src/rar4/filters.rs` `rarvm_numbers` -> `src/rar/rar4/filters.rs` `numbers_are_read_in_their_four_forms`
- `rar-reader:src/rar4/filters.rs` `delta_undoes_a_per_channel_difference` -> `src/rar/rar4/filters.rs` `delta_undoes_each_channel_s_differences`
- `rar-reader:src/rar4/filters.rs` `e8_turns_absolute_calls_back_into_relative_ones` -> `src/rar/rar4/filters.rs` `e8_turns_absolute_calls_back_into_relative_ones`
- `rar-reader:src/rar4/filters.rs` `rgb_and_audio_stay_in_bounds` -> `src/rar/rar4/filters.rs` `each_standard_filter_runs_over_its_block` -- with `rgb_predicts_from_the_pixel_above_and_adds_the_green_back`
- `rar-reader:src/rar4/filters.rs` `audio_predicts_a_constant_signal` -> `src/rar/rar4/filters.rs` `audio_predicts_a_constant_signal_and_moves_its_weights`
- `rar-reader:src/rar4/filters.rs` `program_checks` -> `src/rar/rar4/filters.rs` `a_program_is_held_to_its_check_byte_and_its_static_data`
- `rar-reader:src/rar4/header.rs` `packed_unicode_forms` -> `src/rar/rar4/header.rs` `the_packed_unicode_form_reads_each_of_its_four_codes`
- `rar-reader:src/rar4/header.rs` `packed_unicode_run_with_extra` -> `src/rar/rar4/header.rs` `a_run_with_its_extra_byte_adds_it_to_each_copied_byte`
- `rar-reader:src/rar4/header.rs` `truncated_packed_unicode_is_safe` -> `src/rar/rar4/header.rs` `a_packed_form_cut_anywhere_decodes_as_far_as_it_goes`
- `rar-reader:src/rar4/header.rs` `code_page_names` -> `src/rar/rar4/header.rs` `a_name_in_no_recorded_encoding_is_utf_8_or_code_page_437` -- code page 437 for every system, not only Windows's
- `rar-reader:src/rar4/header.rs` `exttime_adds_fraction_and_second` -> `src/rar/rar4/header.rs` `extended_times_add_their_fraction_and_their_second`
- `rar-reader:src/rar4/huffman.rs` `canonical_codes_in_length_then_symbol_order` -> `src/rar/rar4/huffman.rs` `codes_are_given_in_order_of_length_then_of_symbol`
- `rar-reader:src/rar4/huffman.rs` `long_codes_walk_the_tree_past_the_table` -> `src/rar/rar4/huffman.rs` `codes_longer_than_the_table_walk_the_tree`
- `rar-reader:src/rar4/huffman.rs` `over_subscribed_and_empty_codes` -> `src/rar/rar4/huffman.rs` `a_code_that_is_the_prefix_of_another_is_refused`
- `rar-reader:src/rar4/huffman.rs` `incomplete_code_and_truncation` -> `src/rar/rar4/huffman.rs` `an_incomplete_code_is_refused_when_it_is_first_read` -- with `input_that_ends_inside_a_code_gives_no_symbol`
- `rar-reader:src/rar4/mod.rs` `fls_and_window_sizes` -> `src/rar/rar4/mod.rs` `the_window_is_twice_the_highest_power_of_two_in_the_size`
- `rar-reader:src/rar4/mod.rs` `overlapping_and_wrapping_matches` -> `src/rar/rar4/mod.rs` `matches_overlap_their_output_and_wrap_around_the_window`
- `rar-reader:src/rar5/header.rs` `vint_values_and_errors` -> `src/rar/rar5/header.rs` `numbers_are_read_seven_bits_a_byte_within_64_bits`
- `rar-reader:src/rar5/header.rs` `extra_records_stay_in_bounds` -> `src/rar/rar5/header.rs` `no_field_is_read_past_its_structure`
- `rar-reader:src/rar5/mod.rs` `decode_table_from_lengths` -> `src/rar/rar5/mod.rs` `a_decode_table_is_built_of_its_lengths_or_left_as_it_was`
- `rar-reader:src/rar5/mod.rs` `long_codes_use_the_slow_path` -> `src/rar/rar5/mod.rs` `codes_are_read_through_the_quick_lookup_or_bit_by_bit`
- `rar-reader:src/rar5/mod.rs` `bit_reads_and_block_end` -> `src/rar/rar5/mod.rs` `bits_are_read_within_the_block_and_its_end_is_seen`
- `rar-reader:src/rar5/mod.rs` `code_lengths` -> `src/rar/rar5/mod.rs` `a_match_s_length_takes_its_code_s_bits`
- `rar-reader:src/rar5/mod.rs` `window_limits` -> `src/rar/rar5/mod.rs` `a_window_the_format_or_the_limit_does_not_allow_is_refused`
- `rar-reader:src/sanitize.rs` `accepts_ordinary_names` -- not ported: tests `sanitize_path`, which the crate does not keep (`## Not taken`: `rar-reader:src/sanitize.rs`)
- `rar-reader:src/sanitize.rs` `refuses_unsafe_names` -- not ported: tests `sanitize_path`, which the crate does not keep (`## Not taken`: `rar-reader:src/sanitize.rs`)
- `rar-reader:src/time.rs` `dos_time_fields` -> `src/rar/time.rs` `a_dos_time_is_read_as_mktime_reads_it`
- `rar-reader:src/time.rs` `unix_and_filetime` -> `src/rar/time.rs` `unix_seconds_and_filetimes_are_read_to_the_nanosecond`
- `rar-reader:src/volume.rs` `new_scheme_keeps_width_and_case` -> `src/rar/volume.rs` `the_part_scheme_counts_on_in_the_first_s_width_and_case`
- `rar-reader:src/volume.rs` `old_scheme` -> `src/rar/volume.rs` `the_older_scheme_runs_from_r00_to_z99_and_no_further`
- `rar-reader:tests/fixtures.rs` `rar4_stored_links_and_directories` -> `tests/rar.rs` `rar4_stored_files_links_and_directories_read_as_libarchive_lists_them`
- `rar-reader:tests/fixtures.rs` `rar4_lzss_and_ppmd_levels` -> `tests/rar.rs` `rar4_lzss_and_ppmd_entries_decode_to_libarchive_s_page`
- `rar-reader:tests/fixtures.rs` `rar4_large_streams` -> `tests/rar.rs` `the_large_ppmd_and_lzss_streams_decode_whole_into_a_sink_that_counts`
- `rar-reader:tests/fixtures.rs` `rar4_filters` -> `tests/rar.rs` `rar4_s_standard_filters_decode_a_program_whole`
- `rar-reader:tests/fixtures.rs` `rar4_names_and_windows_attributes` -> `tests/rar.rs` `rar4_names_in_its_unicode_encoding_read_as_their_text` -- with `rar4_archives_of_windows_with_a_sub_block_or_no_end_read_whole`
- `rar-reader:tests/fixtures.rs` `rar4_volumes_both_namings` -> `tests/rar.rs` `rar4_volume_sets_join_each_entry_s_parts_whatever_their_names` -- the older names by `src/rar/volume.rs`'s tests
- `rar-reader:tests/fixtures.rs` `volume_callback_gets_each_index` -> `tests/rar.rs` `rar5_volume_sets_are_asked_for_in_order_and_read_whole`
- `rar-reader:tests/fixtures.rs` `rar5_compressed_stored_and_hashes` -> `tests/rar.rs` `rar5_stored_and_compressed_entries_read_as_libarchive_makes_them_again` -- with `a_blake2sp_digest_is_handed_on_and_the_data_read_as_its_other_copy`: the digest handed on, not checked
- `rar-reader:tests/fixtures.rs` `rar5_solid_in_any_order` -> `tests/rar.rs` `a_rar5_solid_stream_reads_in_any_order`
- `rar-reader:tests/fixtures.rs` `rar5_links_versions_and_names` -> `tests/rar.rs` `rar5_links_versions_and_names_read_as_libarchive_lists_them`
- `rar-reader:tests/fixtures.rs` `encryption_is_reported` -> `tests/rar.rs` `an_encrypted_entry_is_listed_and_its_data_refused_by_name` -- with `an_archive_whose_headers_are_encrypted_is_refused_by_name`
- `rar-reader:tests/fixtures.rs` `self_extractor_stub_and_offset_start` -> `tests/rar.rs` `an_archive_after_an_executable_stub_is_found_and_one_beyond_the_search_is_not`
- `rar-reader:tests/fixtures.rs` `rar4_refusals_libarchive_also_refuses` -> `tests/rar.rs` `what_rar4_reads_nowhere_is_refused_as_unsupported_by_name`
- `rar-reader:tests/fixtures.rs` `damaged_data_is_caught_by_the_checksum` -> `tests/rar.rs` `data_changed_after_it_was_stored_is_refused_by_its_crc_or_its_decoder`
- `rar-reader:tests/fixtures.rs` `limits` -> `tests/rar.rs` `every_count_bound_is_held_at_its_edge_and_refused_one_past_it` -- with `an_entry_that_expands_past_the_ratio_is_refused_until_the_bound_is_raised` and `a_decoder_s_memory_is_held_at_its_edge_and_an_empty_entry_reads_as_nothing`
- `rar-reader:tests/fixtures.rs` `hostile_fixtures_fail_cleanly` -> `tests/rar.rs` `every_damaged_archive_is_refused_where_libarchive_refuses_it`
- `rar-reader:tests/fixtures.rs` `truncations_and_mutations_do_not_panic` -> `tests/rar.rs` -- the property `an_archive_cut_or_changed_anywhere_is_refused_or_its_data_still_checks`
- `rar-reader:tests/fixtures.rs` `write_fuzz_seeds` -- not ported: an ignored function that writes rar-reader's fuzz seeds from its archives, no test; the crate's fuzz targets keep theirs in `fuzz/corpus/` (`decode_rar4`, `decode_ppmd` and the others), cut from the same archives
- `rar-reader:tests/tool_compare.rs` `compare_with_tool` -> `tests/rar/oracles.rs` `bsdtar_lists_and_extracts_every_archive_it_reads_as_the_reader_does` -- with `seven_zip_lists_every_archive_as_the_reader_does_and_extracts_its_stored_members_alike`, over libarchive's archives rather than a local list, the tools pinned (decision 0077)
- `rar-reader` documentation examples: 5 -- none ported as a doc test: `src/lib.rs`'s two open a file by `Archive::open_path`, which is not kept, and refuse bytes that are no RAR, which `tests/rar.rs`'s property `any_bytes_are_read_within_the_bounds_or_refused` holds; `src/limits.rs`'s sets `max_memory` and `max_total_size`, the crate's `Limits::memory` and `Limits::expanded_bytes` now, a struct's fields; `src/volume.rs`'s three names are `src/rar/volume.rs`'s unit tests; `src/sanitize.rs`'s tests what is not kept
- `libarchive:libarchive/test/test_read_format_rar.c` `test_read_format_rar_set_format` -- not ported: tests `archive_read_set_format`, libarchive's choice of a format by name; this reader is called for RAR by name (`rar::read`) and chooses none
- `libarchive:libarchive/test/test_read_format_rar.c` `test_read_format_rar_basic` -> `tests/rar.rs` `rar4_stored_files_links_and_directories_read_as_libarchive_lists_them`
- `libarchive:libarchive/test/test_read_format_rar.c` `test_read_format_rar_subblock` -> `tests/rar.rs` `rar4_archives_of_windows_with_a_sub_block_or_no_end_read_whole`
- `libarchive:libarchive/test/test_read_format_rar.c` `test_read_format_rar_noeof` -> `tests/rar.rs` `rar4_archives_of_windows_with_a_sub_block_or_no_end_read_whole`
- `libarchive:libarchive/test/test_read_format_rar.c` `test_read_format_rar_unicode_UTF8` -> `tests/rar.rs` `rar4_names_in_its_unicode_encoding_read_as_their_text`
- `libarchive:libarchive/test/test_read_format_rar.c` `test_read_format_rar_unicode_CP932` -- not ported: tests the names converted to the locale's code page CP932 (`hdrcharset`); this reader hands a name on as text and as its bytes (`Entry::name`, `Entry::raw_name`) and converts to no locale
- `libarchive:libarchive/test/test_read_format_rar.c` `test_read_format_rar_compress_normal` -> `tests/rar.rs` `rar4_lzss_and_ppmd_entries_decode_to_libarchive_s_page`
- `libarchive:libarchive/test/test_read_format_rar.c` `test_read_format_rar_multi_lzss_blocks` -> `tests/rar.rs` `the_large_ppmd_and_lzss_streams_decode_whole_into_a_sink_that_counts`
- `libarchive:libarchive/test/test_read_format_rar.c` `test_read_format_rar3_lowdist_reset` -> `tests/rar.rs` `rar3_s_low_distance_reset_decodes_every_byte_libarchive_expects`
- `libarchive:libarchive/test/test_read_format_rar.c` `test_read_format_rar_compress_best` -> `tests/rar.rs` `rar4_lzss_and_ppmd_entries_decode_to_libarchive_s_page`
- `libarchive:libarchive/test/test_read_format_rar.c` `test_read_format_rar_ppmd_lzss_conversion` -> `tests/rar.rs` `the_large_ppmd_and_lzss_streams_decode_whole_into_a_sink_that_counts`
- `libarchive:libarchive/test/test_read_format_rar.c` `test_read_format_rar_binary` -- not ported: its archive, `test_read_format_rar_binary_data.rar.uu`, a mebibyte of random bytes and a stored ZIP, is not among the archives rar-reader carried, from which `tests/fixtures/rar/` was taken; the same methods are read in the other archives
- `libarchive:libarchive/test/test_read_format_rar.c` `test_read_format_rar_windows` -> `tests/rar.rs` `rar4_archives_of_windows_with_a_sub_block_or_no_end_read_whole`
- `libarchive:libarchive/test/test_read_format_rar.c` `test_read_format_rar_multivolume` -> `tests/rar.rs` `rar4_volume_sets_join_each_entry_s_parts_whatever_their_names`
- `libarchive:libarchive/test/test_read_format_rar.c` `test_read_format_rar_multivolume_w` -- not ported: tests `archive_read_open_filenames_w`, Windows's wide file names; the caller hands the volumes in (`rar::read_volumes`) and this reader names no file
- `libarchive:libarchive/test/test_read_format_rar.c` `test_read_format_rar_multivolume_skip` -> `tests/rar.rs` `rar4_volume_sets_join_each_entry_s_parts_whatever_their_names` -- the headers read whole, an entry passed over by not extracting it
- `libarchive:libarchive/test/test_read_format_rar.c` `test_read_format_rar_sfx` -> `tests/rar.rs` `an_archive_after_an_executable_stub_is_found_and_one_beyond_the_search_is_not` -- on stubs the test makes; libarchive's `test_read_format_rar_sfx.exe.uu` is not carried
- `libarchive:libarchive/test/test_read_format_rar.c` `test_read_format_rar_multivolume_stored_file` -> `tests/rar.rs` `rar4_volume_sets_join_each_entry_s_parts_whatever_their_names`
- `libarchive:libarchive/test/test_read_format_rar.c` `test_read_format_rar_multivolume_stored_file_skip` -> `tests/rar.rs` `rar4_volume_sets_join_each_entry_s_parts_whatever_their_names` -- an entry passed over by not extracting it
- `libarchive:libarchive/test/test_read_format_rar.c` `test_read_format_rar_multivolume_seek_data` -- not ported: tests `archive_seek_data`, a seek inside an entry's data, which this reader does not offer: an entry is extracted whole into a writer (`Archive::extract`)
- `libarchive:libarchive/test/test_read_format_rar.c` `test_read_format_rar_multivolume_seek_multiple_files` -- not ported: tests `archive_seek_data`, a seek inside an entry's data, which this reader does not offer: an entry is extracted whole into a writer (`Archive::extract`)
- `libarchive:libarchive/test/test_read_format_rar.c` `test_read_format_rar_multivolume_uncompressed_files` -> `tests/rar.rs` `ten_stored_volumes_read_as_libarchive_lists_them` -- its seeks inside the data are not ported, as `test_read_format_rar_multivolume_seek_data`'s
- `libarchive:libarchive/test/test_read_format_rar.c` `test_read_format_rar_endarc_huge` -> `tests/rar.rs` `every_damaged_archive_is_refused_where_libarchive_refuses_it`
- `libarchive:libarchive/test/test_read_format_rar.c` `test_read_format_rar_ppmd_use_after_free` -> `tests/rar.rs` `every_damaged_archive_is_refused_where_libarchive_refuses_it`
- `libarchive:libarchive/test/test_read_format_rar.c` `test_read_format_rar_ppmd_use_after_free2` -> `tests/rar.rs` `every_damaged_archive_is_refused_where_libarchive_refuses_it`
- `libarchive:libarchive/test/test_read_format_rar.c` `test_read_format_rar_seek_data_cursor0` -> `tests/rar.rs` `every_damaged_archive_is_refused_where_libarchive_refuses_it` -- a volume that begins with the part of an entry, refused as no first volume
- `libarchive:libarchive/test/test_read_format_rar.c` `test_read_format_rar_newsub_huge` -> `tests/rar.rs` `every_damaged_archive_is_refused_where_libarchive_refuses_it`
- `libarchive:libarchive/test/test_read_format_rar.c` `test_read_format_rar_newsub_rr_over_1m` -- not ported: its archive, `test_read_format_rar_newsub_rr_over_1m.rar.uu`, is not among the archives rar-reader carried; a service block is passed over by its size and held to its CRC (`src/rar/rar4/header.rs`'s `blocks_passed_over_are_held_to_their_size_and_their_crc`)
- `libarchive:libarchive/test/test_read_format_rar.c` `test_read_format_rar_newsub_huge64` -> `src/rar/rar4/header.rs` `data_cut_by_the_volume_s_end_lists_a_file_by_what_is_held_and_refuses_a_service_block` -- a service block whose data the volume does not hold, on the test's own bytes
- `libarchive:libarchive/test/test_read_format_rar.c` `test_read_format_rar_symlink_huge` -> `tests/rar.rs` `every_damaged_archive_is_refused_where_libarchive_refuses_it`
- `libarchive:libarchive/test/test_read_format_rar.c` `test_read_format_rar_symlink_huge64` -> `src/rar/rar4/header.rs` `a_link_target_that_cannot_be_read_is_left_empty` -- a link's target past the volume refused, on the test's own bytes
- `libarchive:libarchive/test/test_read_format_rar.c` `test_read_format_rar_unbound_staticdata` -> `tests/rar.rs` `every_damaged_archive_is_refused_where_libarchive_refuses_it`
- `libarchive:libarchive/test/test_read_format_rar5.c` `test_read_format_rar5_set_format` -- not ported: tests `archive_read_set_format`, libarchive's choice of a format by name; this reader is called for RAR by name (`rar::read`) and chooses none
- `libarchive:libarchive/test/test_read_format_rar5.c` `test_read_format_rar5_stored` -> `tests/rar.rs` `rar5_stored_and_compressed_entries_read_as_libarchive_makes_them_again`
- `libarchive:libarchive/test/test_read_format_rar5.c` `test_read_format_rar5_zip_in_rar` -> `tests/rar.rs` `rar5_owners_attributes_and_unknown_records_leave_the_entries_readable`
- `libarchive:libarchive/test/test_read_format_rar5.c` `test_read_format_rar5_compressed` -> `tests/rar.rs` `rar5_stored_and_compressed_entries_read_as_libarchive_makes_them_again`
- `libarchive:libarchive/test/test_read_format_rar5.c` `test_read_format_rar5_multiple_files` -> `tests/rar.rs` `rar5_stored_and_compressed_entries_read_as_libarchive_makes_them_again`
- `libarchive:libarchive/test/test_read_format_rar5.c` `test_read_format_rar5_multiple_files_solid` -> `tests/rar.rs` `rar5_stored_and_compressed_entries_read_as_libarchive_makes_them_again`
- `libarchive:libarchive/test/test_read_format_rar5.c` `test_read_format_rar5_multiarchive_first_volume_only` -> `tests/rar.rs` `a_set_s_volumes_missing_out_of_order_or_failing_are_refused_by_name` -- the first volume alone: the entry it begins is refused, never handed on short
- `libarchive:libarchive/test/test_read_format_rar5.c` `test_read_format_rar5_multiarchive_skip_all` -> `tests/rar.rs` `rar5_volume_sets_are_asked_for_in_order_and_read_whole`
- `libarchive:libarchive/test/test_read_format_rar5.c` `test_read_format_rar5_multiarchive_skip_all_but_first` -> `tests/rar.rs` `rar5_volume_sets_are_asked_for_in_order_and_read_whole`
- `libarchive:libarchive/test/test_read_format_rar5.c` `test_read_format_rar5_multiarchive_skip_all_but_second` -> `tests/rar.rs` `rar5_volume_sets_are_asked_for_in_order_and_read_whole`
- `libarchive:libarchive/test/test_read_format_rar5.c` `test_read_format_rar5_blake2` -> `tests/rar.rs` `a_blake2sp_digest_is_handed_on_and_the_data_read_as_its_other_copy` -- the digest handed on, not checked (Q-658)
- `libarchive:libarchive/test/test_read_format_rar5.c` `test_read_format_rar5_arm_filter` -> `tests/rar.rs` `rar5_s_arm_filter_and_a_windows_archive_decode_as_libarchive_reads_them`
- `libarchive:libarchive/test/test_read_format_rar5.c` `test_read_format_rar5_stored_skip_all` -> `tests/rar.rs` `rar5_stored_and_compressed_entries_read_as_libarchive_makes_them_again` -- an entry passed over by not extracting it
- `libarchive:libarchive/test/test_read_format_rar5.c` `test_read_format_rar5_stored_skip_in_part` -> `tests/rar.rs` `rar5_stored_and_compressed_entries_read_as_libarchive_makes_them_again` -- an entry passed over by not extracting it
- `libarchive:libarchive/test/test_read_format_rar5.c` `test_read_format_rar5_stored_skip_all_but_first` -> `tests/rar.rs` `rar5_stored_and_compressed_entries_read_as_libarchive_makes_them_again` -- an entry passed over by not extracting it
- `libarchive:libarchive/test/test_read_format_rar5.c` `test_read_format_rar5_stored_skip_all_in_part` -> `tests/rar.rs` `rar5_stored_and_compressed_entries_read_as_libarchive_makes_them_again` -- an entry passed over by not extracting it
- `libarchive:libarchive/test/test_read_format_rar5.c` `test_read_format_rar5_multiarchive_solid_extr_all` -> `tests/rar.rs` `rar5_volume_sets_are_asked_for_in_order_and_read_whole`
- `libarchive:libarchive/test/test_read_format_rar5.c` `test_read_format_rar5_multiarchive_solid_skip_all` -> `tests/rar.rs` `rar5_volume_sets_are_asked_for_in_order_and_read_whole` -- an entry passed over by not extracting it
- `libarchive:libarchive/test/test_read_format_rar5.c` `test_read_format_rar5_multiarchive_solid_skip_all_but_first` -> `tests/rar.rs` `rar5_volume_sets_are_asked_for_in_order_and_read_whole` -- an entry passed over by not extracting it
- `libarchive:libarchive/test/test_read_format_rar5.c` `test_read_format_rar5_multiarchive_solid_skip_all_but_scnd` -> `tests/rar.rs` `rar5_volume_sets_are_asked_for_in_order_and_read_whole` -- an entry passed over by not extracting it
- `libarchive:libarchive/test/test_read_format_rar5.c` `test_read_format_rar5_multiarchive_solid_skip_all_but_third` -> `tests/rar.rs` `rar5_volume_sets_are_asked_for_in_order_and_read_whole` -- an entry passed over by not extracting it
- `libarchive:libarchive/test/test_read_format_rar5.c` `test_read_format_rar5_multiarchive_solid_skip_all_but_last` -> `tests/rar.rs` `rar5_volume_sets_are_asked_for_in_order_and_read_whole` -- an entry passed over by not extracting it
- `libarchive:libarchive/test/test_read_format_rar5.c` `test_read_format_rar5_solid_skip_all` -> `tests/rar.rs` `a_rar5_solid_stream_reads_in_any_order`
- `libarchive:libarchive/test/test_read_format_rar5.c` `test_read_format_rar5_solid_skip_all_but_first` -> `tests/rar.rs` `a_rar5_solid_stream_reads_in_any_order`
- `libarchive:libarchive/test/test_read_format_rar5.c` `test_read_format_rar5_solid_skip_all_but_second` -> `tests/rar.rs` `a_rar5_solid_stream_reads_in_any_order`
- `libarchive:libarchive/test/test_read_format_rar5.c` `test_read_format_rar5_solid_skip_all_but_last` -> `tests/rar.rs` `a_rar5_solid_stream_reads_in_any_order`
- `libarchive:libarchive/test/test_read_format_rar5.c` `test_read_format_rar5_extract_win32` -> `tests/rar.rs` `rar5_s_arm_filter_and_a_windows_archive_decode_as_libarchive_reads_them`
- `libarchive:libarchive/test/test_read_format_rar5.c` `test_read_format_rar5_unicode` -> `tests/rar.rs` `rar5_links_versions_and_names_read_as_libarchive_lists_them`
- `libarchive:libarchive/test/test_read_format_rar5.c` `test_read_format_rar5_block_by_block` -- not ported: tests `archive_read_data` into a buffer of 173 bytes over a read buffer of 130; this reader writes an entry into a writer in pieces of its own, and the entry's CRC-32 holds the data whole (`data_changed_after_it_was_stored_is_refused_by_its_crc_or_its_decoder`)
- `libarchive:libarchive/test/test_read_format_rar5.c` `test_read_format_rar5_owner` -> `tests/rar.rs` `rar5_owners_attributes_and_unknown_records_leave_the_entries_readable` -- the entries and their data; the owner record is not read, as `Entry` has no owner
- `libarchive:libarchive/test/test_read_format_rar5.c` `test_read_format_rar5_owner_name_toolong` -> `tests/rar.rs` `every_damaged_archive_is_refused_where_libarchive_refuses_it` -- read or refused: no owner record is read
- `libarchive:libarchive/test/test_read_format_rar5.c` `test_read_format_rar5_group_name_toolong` -> `tests/rar.rs` `every_damaged_archive_is_refused_where_libarchive_refuses_it` -- read or refused: no owner record is read
- `libarchive:libarchive/test/test_read_format_rar5.c` `test_read_format_rar5_extra_data_size_toolong` -- not ported: its archive, `test_read_format_rar5_extra_data_size_toolong.rar.Z.uu`, is compressed by compress(1) and not among the archives rar-reader carried; an extra area is read inside its header, which is bounded at 2 MiB (`src/rar/rar5/header.rs`'s `a_block_header_beyond_the_format_s_or_the_limits_bounds_is_refused`)
- `libarchive:libarchive/test/test_read_format_rar5.c` `test_read_format_rar5_symlink` -> `tests/rar.rs` `rar5_links_versions_and_names_read_as_libarchive_lists_them`
- `libarchive:libarchive/test/test_read_format_rar5.c` `test_read_format_rar5_hardlink` -> `tests/rar.rs` `rar5_links_versions_and_names_read_as_libarchive_lists_them`
- `libarchive:libarchive/test/test_read_format_rar5.c` `test_read_format_rar5_extra_field_version` -> `tests/rar.rs` `rar5_links_versions_and_names_read_as_libarchive_lists_them`
- `libarchive:libarchive/test/test_read_format_rar5.c` `test_read_format_rar5_readtables_overflow` -> `tests/rar.rs` `every_damaged_archive_is_refused_where_libarchive_refuses_it`
- `libarchive:libarchive/test/test_read_format_rar5.c` `test_read_format_rar5_leftshift1` -> `tests/rar.rs` `every_damaged_archive_is_refused_where_libarchive_refuses_it`
- `libarchive:libarchive/test/test_read_format_rar5.c` `test_read_format_rar5_leftshift2` -> `tests/rar.rs` `every_damaged_archive_is_refused_where_libarchive_refuses_it`
- `libarchive:libarchive/test/test_read_format_rar5.c` `test_read_format_rar5_truncated_huff` -> `tests/rar.rs` `every_damaged_archive_is_refused_where_libarchive_refuses_it`
- `libarchive:libarchive/test/test_read_format_rar5.c` `test_read_format_rar5_invalid_dict_reference` -> `tests/rar.rs` `every_damaged_archive_is_refused_where_libarchive_refuses_it`
- `libarchive:libarchive/test/test_read_format_rar5.c` `test_read_format_rar5_distance_overflow` -> `tests/rar.rs` `every_damaged_archive_is_refused_where_libarchive_refuses_it`
- `libarchive:libarchive/test/test_read_format_rar5.c` `test_read_format_rar5_nonempty_dir_stream` -> `tests/rar.rs` `every_damaged_archive_is_refused_where_libarchive_refuses_it`
- `libarchive:libarchive/test/test_read_format_rar5.c` `test_read_format_rar5_nonempty_dir_data` -> `tests/rar.rs` `every_damaged_archive_is_refused_where_libarchive_refuses_it` -- `test_read_format_rar5_dirdata.rar`
- `libarchive:libarchive/test/test_read_format_rar5.c` `test_read_format_rar5_fileattr` -> `tests/rar.rs` `rar5_owners_attributes_and_unknown_records_leave_the_entries_readable`
- `libarchive:libarchive/test/test_read_format_rar5.c` `test_read_format_rar5_different_window_size` -> `tests/rar.rs` `every_damaged_archive_is_refused_where_libarchive_refuses_it`
- `libarchive:libarchive/test/test_read_format_rar5.c` `test_read_format_rar5_window_buf_and_size_desync` -> `tests/rar.rs` `every_damaged_archive_is_refused_where_libarchive_refuses_it`
- `libarchive:libarchive/test/test_read_format_rar5.c` `test_read_format_rar5_arm_filter_on_window_boundary` -> `tests/rar.rs` `every_damaged_archive_is_refused_where_libarchive_refuses_it`
- `libarchive:libarchive/test/test_read_format_rar5.c` `test_read_format_rar5_different_solid_window_size` -> `tests/rar.rs` `every_damaged_archive_is_refused_where_libarchive_refuses_it`
- `libarchive:libarchive/test/test_read_format_rar5.c` `test_read_format_rar5_different_winsize_on_merge` -> `tests/rar.rs` `every_damaged_archive_is_refused_where_libarchive_refuses_it`
- `libarchive:libarchive/test/test_read_format_rar5.c` `test_read_format_rar5_block_size_is_too_small` -> `tests/rar.rs` `every_damaged_archive_is_refused_where_libarchive_refuses_it`
- `libarchive:libarchive/test/test_read_format_rar5.c` `test_read_format_rar5_sfx` -> `tests/rar.rs` `an_archive_after_an_executable_stub_is_found_and_one_beyond_the_search_is_not` -- on stubs the test makes; libarchive's `test_read_format_rar5_sfx.exe.uu` is not carried
- `libarchive:libarchive/test/test_read_format_rar5.c` `test_read_format_rar5_decode_number_out_of_bounds_read` -> `tests/rar.rs` `every_damaged_archive_is_refused_where_libarchive_refuses_it`
- `libarchive:libarchive/test/test_read_format_rar5.c` `test_read_format_rar5_bad_window_size_in_multiarchive_file` -> `tests/rar.rs` `every_damaged_archive_is_refused_where_libarchive_refuses_it` -- `test_read_format_rar5_bad_window_sz_in_mltarc_file.rar`
- `libarchive:libarchive/test/test_read_format_rar5.c` `test_read_format_rar5_read_data_block_uninitialized_offset` -- not ported: tests the offset `archive_read_data_block` answers; this reader answers no offsets, it writes an entry's bytes in order into a writer
- `libarchive:libarchive/test/test_read_format_rar5.c` `test_read_format_rar5_data_ready_pointer_leak` -> `tests/rar.rs` `every_damaged_archive_is_refused_where_libarchive_refuses_it`
- `libarchive:libarchive/test/test_read_format_rar5.c` `test_read_format_rar5_only_crypt_exfld` -> `tests/rar.rs` `every_damaged_archive_is_refused_where_libarchive_refuses_it`
- `libarchive:libarchive/test/test_read_format_rar5.c` `test_read_format_rar5_only_unsupported_exfld` -> `tests/rar.rs` `rar5_owners_attributes_and_unknown_records_leave_the_entries_readable`
- `libarchive:libarchive/test/test_read_format_rar5.c` `test_read_format_rar5_invalidhash_and_validhtime_exfld` -> `tests/rar.rs` `every_damaged_archive_is_refused_where_libarchive_refuses_it`
- `libarchive:libarchive/test/test_read_format_rar5.c` `test_read_format_rar5_main_block_extra_bytes` -> `tests/rar.rs` `rar5_stored_and_compressed_entries_read_as_libarchive_makes_them_again`
- `libarchive:libarchive/test/test_read_format_rar5.c` `test_read_format_rar5_skip_block_extra_bytes` -> `tests/rar.rs` `rar5_stored_and_compressed_entries_read_as_libarchive_makes_them_again`
- `libarchive:libarchive/test/test_read_format_rar5.c` `test_read_format_rar5_bytes_remaining_underflow` -> `tests/rar.rs` `every_damaged_archive_is_refused_where_libarchive_refuses_it`
- `libarchive:libarchive/test/test_read_format_rar5.c` `test_read_format_rar5_unpacked_size_exceeds_declared` -> `tests/rar.rs` `every_damaged_archive_is_refused_where_libarchive_refuses_it`
- `libarchive:libarchive/test/test_read_format_rar5.c` `test_read_format_rar5_seek_data_unsupported` -- not ported: tests `archive_seek_data`, a seek inside an entry's data, which this reader does not offer: an entry is extracted whole into a writer (`Archive::extract`)
- `libarchive:libarchive/test/test_read_format_rar5.c` `test_read_format_rar5_redir_varint_2byte` -> `tests/rar.rs` `rar5_links_versions_and_names_read_as_libarchive_lists_them`
- `libarchive:libarchive/test/test_read_format_rar5_bad_filter.c` `test_read_format_rar5_bad_filter` -> `src/rar/rar5/mod.rs` `a_filter_the_format_does_not_allow_is_refused` -- on the test's own bytes
- `libarchive:libarchive/test/test_read_format_rar5_bad_tables.c` -> `tests/rar.rs` -- every test: `a_filter_past_its_window_and_a_table_that_is_no_prefix_code_are_refused_as_such`
- `libarchive:libarchive/test/test_read_format_rar5_block_hdr_fail_loop.c` `test_read_format_rar5_block_hdr_fail_loop` -> `src/rar/rar5/mod.rs` `a_block_header_that_is_cut_or_damaged_is_refused` -- on the test's own bytes
- `libarchive:libarchive/test/test_read_format_rar5_extra_field_underflow.c` -> `tests/rar.rs` -- every test: `every_damaged_archive_is_refused_where_libarchive_refuses_it`
- `libarchive:libarchive/test/test_read_format_rar5_extra_record_toosmall.c` -> `tests/rar.rs`, `src/rar/rar5/header.rs` -- every test: `a_record_shorter_than_what_it_holds_refuses_the_archive` and `a_record_shorter_than_its_fields_is_refused_as_libarchive_3_8_12_refuses_it`: the archive refused where libarchive skips the entry
- `libarchive:libarchive/test/test_read_format_rar5_failed_table.c` `test_read_format_rar5_failed_table_solid_skip` -> `tests/rar.rs` `a_table_that_cannot_be_made_ends_its_entry_at_once_without_data`
- `libarchive:libarchive/test/test_read_format_rar5_failed_table.c` `test_read_format_rar5_failed_table_solid_read` -> `tests/rar.rs` `a_table_that_cannot_be_made_ends_its_entry_at_once_without_data`
- `libarchive:libarchive/test/test_read_format_rar5_failed_table.c` `test_read_format_rar5_failed_table_nonsolid` -> `tests/rar.rs` `a_table_that_cannot_be_made_ends_its_entry_at_once_without_data`
- `libarchive:libarchive/test/test_read_format_rar5_header_size_wraparound.c` `test_read_format_rar5_header_size_wraparound` -> `src/rar/rar5/header.rs` `a_block_header_beyond_the_format_s_or_the_limits_bounds_is_refused` -- on the test's own bytes
- `libarchive:libarchive/test/test_read_format_rar5_loop_bug.c` -> `tests/rar.rs` -- every test: `a_filter_past_its_window_and_a_table_that_is_no_prefix_code_are_refused_as_such`
- `libarchive:libarchive/test/test_read_format_rar5_redir_overflow.c` -> `tests/rar.rs` -- every test: `every_damaged_archive_is_refused_where_libarchive_refuses_it`
- `libarchive:libarchive/test/test_read_format_rar5_solid_window_grow.c` -> `tests/rar.rs` -- every test: `a_solid_stream_whose_dictionary_grows_keeps_its_history_and_shows_nothing_else`
- `libarchive:libarchive/test/test_read_format_rar5_solid_window_history.c` `test_read_format_rar5_solid_window_history` -> `tests/rar.rs` `a_solid_stream_whose_dictionary_grows_keeps_its_history_and_shows_nothing_else`
- `libarchive:libarchive/test/test_read_format_rar5_solid_window_history.c` `test_read_format_rar5_solid_window_shrink` -> `tests/rar.rs` `a_solid_stream_whose_dictionary_shrinks_keeps_its_history`
- `libarchive:libarchive/test/test_read_format_rar5_truncated_htime.c` `test_read_format_rar5_truncated_htime` -> `tests/rar.rs` `a_record_shorter_than_what_it_holds_refuses_the_archive` -- the archive refused where libarchive ends its listing
- `libarchive:libarchive/test/test_read_format_rar5_varint_near_eof.c` `test_read_format_rar5_varint_near_eof` -> `src/rar/rar5/header.rs` `no_field_is_read_past_its_structure` -- on the test's own bytes
- `libarchive:libarchive/test/test_read_format_rar_encryption.c` -> `tests/rar.rs` -- every test: `an_archive_whose_headers_are_encrypted_is_refused_by_name` and `an_encrypted_entry_is_listed_and_its_data_refused_by_name`
- `libarchive:libarchive/test/test_read_format_rar_encryption_data.c` -> `tests/rar.rs` -- every test: `an_encrypted_entry_is_listed_and_its_data_refused_by_name`
- `libarchive:libarchive/test/test_read_format_rar_encryption_header.c` -> `tests/rar.rs` -- every test: `an_archive_whose_headers_are_encrypted_is_refused_by_name`
- `libarchive:libarchive/test/test_read_format_rar_encryption_partially.c` -> `tests/rar.rs` -- every test: `an_encrypted_entry_is_listed_and_its_data_refused_by_name`
- `libarchive:libarchive/test/test_read_format_rar_filter.c` -> `tests/rar.rs` -- every test: `rar4_s_standard_filters_decode_a_program_whole`
- `libarchive:libarchive/test/test_read_format_rar_filter_incomplete_block.c` -> `tests/rar.rs` -- every test: `every_damaged_archive_is_refused_where_libarchive_refuses_it`
- `libarchive:libarchive/test/test_read_format_rar_invalid1.c` -> `tests/rar.rs` -- every test: `every_damaged_archive_is_refused_where_libarchive_refuses_it`
- `libarchive:libarchive/test/test_read_format_rar_overflow.c` -> `tests/rar.rs` -- every test: `a_filter_past_its_window_and_a_table_that_is_no_prefix_code_are_refused_as_such`, its unpack version set to 29 so that the decoder meets the filter
- `libarchive:libarchive/test/test_rar_multivolume_multiple_files.part1.rar.uu` -> `tests/fixtures/rar/test_rar_multivolume_multiple_files.part1.rar` -- decoded from uuencoding (tag v3.8.11), byte for byte
- `libarchive:libarchive/test/test_rar_multivolume_multiple_files.part2.rar.uu` -> `tests/fixtures/rar/test_rar_multivolume_multiple_files.part2.rar` -- decoded from uuencoding (tag v3.8.11), byte for byte
- `libarchive:libarchive/test/test_rar_multivolume_multiple_files.part3.rar.uu` -> `tests/fixtures/rar/test_rar_multivolume_multiple_files.part3.rar` -- decoded from uuencoding (tag v3.8.11), byte for byte
- `libarchive:libarchive/test/test_rar_multivolume_multiple_files.part4.rar.uu` -> `tests/fixtures/rar/test_rar_multivolume_multiple_files.part4.rar` -- decoded from uuencoding (tag v3.8.11), byte for byte
- `libarchive:libarchive/test/test_rar_multivolume_multiple_files.part5.rar.uu` -> `tests/fixtures/rar/test_rar_multivolume_multiple_files.part5.rar` -- decoded from uuencoding (tag v3.8.11), byte for byte
- `libarchive:libarchive/test/test_rar_multivolume_multiple_files.part6.rar.uu` -> `tests/fixtures/rar/test_rar_multivolume_multiple_files.part6.rar` -- decoded from uuencoding (tag v3.8.11), byte for byte
- `libarchive:libarchive/test/test_rar_multivolume_single_file.part1.rar.uu` -> `tests/fixtures/rar/test_rar_multivolume_single_file.part1.rar` -- decoded from uuencoding (tag v3.8.11), byte for byte
- `libarchive:libarchive/test/test_rar_multivolume_single_file.part2.rar.uu` -> `tests/fixtures/rar/test_rar_multivolume_single_file.part2.rar` -- decoded from uuencoding (tag v3.8.11), byte for byte
- `libarchive:libarchive/test/test_rar_multivolume_single_file.part3.rar.uu` -> `tests/fixtures/rar/test_rar_multivolume_single_file.part3.rar` -- decoded from uuencoding (tag v3.8.11), byte for byte
- `libarchive:libarchive/test/test_rar_multivolume_uncompressed_files.part01.rar.uu` -> `tests/fixtures/rar/test_rar_multivolume_uncompressed_files.part01.rar` -- decoded from uuencoding (tag v3.8.11), byte for byte
- `libarchive:libarchive/test/test_rar_multivolume_uncompressed_files.part02.rar.uu` -> `tests/fixtures/rar/test_rar_multivolume_uncompressed_files.part02.rar` -- decoded from uuencoding (tag v3.8.11), byte for byte
- `libarchive:libarchive/test/test_rar_multivolume_uncompressed_files.part03.rar.uu` -> `tests/fixtures/rar/test_rar_multivolume_uncompressed_files.part03.rar` -- decoded from uuencoding (tag v3.8.11), byte for byte
- `libarchive:libarchive/test/test_rar_multivolume_uncompressed_files.part04.rar.uu` -> `tests/fixtures/rar/test_rar_multivolume_uncompressed_files.part04.rar` -- decoded from uuencoding (tag v3.8.11), byte for byte
- `libarchive:libarchive/test/test_rar_multivolume_uncompressed_files.part05.rar.uu` -> `tests/fixtures/rar/test_rar_multivolume_uncompressed_files.part05.rar` -- decoded from uuencoding (tag v3.8.11), byte for byte
- `libarchive:libarchive/test/test_rar_multivolume_uncompressed_files.part06.rar.uu` -> `tests/fixtures/rar/test_rar_multivolume_uncompressed_files.part06.rar` -- decoded from uuencoding (tag v3.8.11), byte for byte
- `libarchive:libarchive/test/test_rar_multivolume_uncompressed_files.part07.rar.uu` -> `tests/fixtures/rar/test_rar_multivolume_uncompressed_files.part07.rar` -- decoded from uuencoding (tag v3.8.11), byte for byte
- `libarchive:libarchive/test/test_rar_multivolume_uncompressed_files.part08.rar.uu` -> `tests/fixtures/rar/test_rar_multivolume_uncompressed_files.part08.rar` -- decoded from uuencoding (tag v3.8.11), byte for byte
- `libarchive:libarchive/test/test_rar_multivolume_uncompressed_files.part09.rar.uu` -> `tests/fixtures/rar/test_rar_multivolume_uncompressed_files.part09.rar` -- decoded from uuencoding (tag v3.8.11), byte for byte
- `libarchive:libarchive/test/test_rar_multivolume_uncompressed_files.part10.rar.uu` -> `tests/fixtures/rar/test_rar_multivolume_uncompressed_files.part10.rar` -- decoded from uuencoding (tag v3.8.11), byte for byte
- `libarchive:libarchive/test/test_read_format_rar3_lowdist_reset.rar.uu` -> `tests/fixtures/rar/test_read_format_rar3_lowdist_reset.rar` -- decoded from uuencoding (tag v3.8.11), byte for byte
- `libarchive:libarchive/test/test_read_format_rar4_encrypted_filenames.rar.uu` -> `tests/fixtures/rar/test_read_format_rar4_encrypted_filenames.rar` -- decoded from uuencoding (tag v3.8.11), byte for byte
- `libarchive:libarchive/test/test_read_format_rar4_encrypted.rar.uu` -> `tests/fixtures/rar/test_read_format_rar4_encrypted.rar` -- decoded from uuencoding (tag v3.8.11), byte for byte
- `libarchive:libarchive/test/test_read_format_rar4_solid_encrypted_filenames.rar.uu` -> `tests/fixtures/rar/test_read_format_rar4_solid_encrypted_filenames.rar` -- decoded from uuencoding (tag v3.8.11), byte for byte
- `libarchive:libarchive/test/test_read_format_rar4_solid_encrypted.rar.uu` -> `tests/fixtures/rar/test_read_format_rar4_solid_encrypted.rar` -- decoded from uuencoding (tag v3.8.11), byte for byte
- `libarchive:libarchive/test/test_read_format_rar5_arm_filter_on_window_boundary.rar.uu` -> `tests/fixtures/rar/test_read_format_rar5_arm_filter_on_window_boundary.rar` -- decoded from uuencoding (tag v3.8.11), byte for byte
- `libarchive:libarchive/test/test_read_format_rar5_arm.rar.uu` -> `tests/fixtures/rar/test_read_format_rar5_arm.rar` -- decoded from uuencoding (tag v3.8.11), byte for byte
- `libarchive:libarchive/test/test_read_format_rar5_bad_tables.rar.uu` -> `tests/fixtures/rar/test_read_format_rar5_bad_tables.rar` -- decoded from uuencoding (tag v3.8.11), byte for byte
- `libarchive:libarchive/test/test_read_format_rar5_bad_window_sz_in_mltarc_file.rar.uu` -> `tests/fixtures/rar/test_read_format_rar5_bad_window_sz_in_mltarc_file.rar` -- decoded from uuencoding (tag v3.8.11), byte for byte
- `libarchive:libarchive/test/test_read_format_rar5_blake2.rar.uu` -> `tests/fixtures/rar/test_read_format_rar5_blake2.rar` -- decoded from uuencoding (tag v3.8.11), byte for byte
- `libarchive:libarchive/test/test_read_format_rar5_block_size_is_too_small.rar.uu` -> `tests/fixtures/rar/test_read_format_rar5_block_size_is_too_small.rar` -- decoded from uuencoding (tag v3.8.11), byte for byte
- `libarchive:libarchive/test/test_read_format_rar5_bytes_remaining_underflow.rar.uu` -> `tests/fixtures/rar/test_read_format_rar5_bytes_remaining_underflow.rar` -- decoded from uuencoding (tag v3.8.11), byte for byte
- `libarchive:libarchive/test/test_read_format_rar5_compressed.rar.uu` -> `tests/fixtures/rar/test_read_format_rar5_compressed.rar` -- decoded from uuencoding (tag v3.8.11), byte for byte
- `libarchive:libarchive/test/test_read_format_rar5_data_ready_pointer_leak.rar.uu` -> `tests/fixtures/rar/test_read_format_rar5_data_ready_pointer_leak.rar` -- decoded from uuencoding (tag v3.8.11), byte for byte
- `libarchive:libarchive/test/test_read_format_rar5_decode_number_out_of_bounds_read.rar.uu` -> `tests/fixtures/rar/test_read_format_rar5_decode_number_out_of_bounds_read.rar` -- decoded from uuencoding (tag v3.8.11), byte for byte
- `libarchive:libarchive/test/test_read_format_rar5_different_solid_window_size.rar.uu` -> `tests/fixtures/rar/test_read_format_rar5_different_solid_window_size.rar` -- decoded from uuencoding (tag v3.8.11), byte for byte
- `libarchive:libarchive/test/test_read_format_rar5_different_window_size.rar.uu` -> `tests/fixtures/rar/test_read_format_rar5_different_window_size.rar` -- decoded from uuencoding (tag v3.8.11), byte for byte
- `libarchive:libarchive/test/test_read_format_rar5_different_winsize_on_merge.rar.uu` -> `tests/fixtures/rar/test_read_format_rar5_different_winsize_on_merge.rar` -- decoded from uuencoding (tag v3.8.11), byte for byte
- `libarchive:libarchive/test/test_read_format_rar5_dirdata.rar.uu` -> `tests/fixtures/rar/test_read_format_rar5_dirdata.rar` -- decoded from uuencoding (tag v3.8.11), byte for byte
- `libarchive:libarchive/test/test_read_format_rar5_distance_overflow.rar.uu` -> `tests/fixtures/rar/test_read_format_rar5_distance_overflow.rar` -- decoded from uuencoding (tag v3.8.11), byte for byte
- `libarchive:libarchive/test/test_read_format_rar5_encrypted_filenames.rar.uu` -> `tests/fixtures/rar/test_read_format_rar5_encrypted_filenames.rar` -- decoded from uuencoding (tag v3.8.11), byte for byte
- `libarchive:libarchive/test/test_read_format_rar5_encrypted.rar.uu` -> `tests/fixtures/rar/test_read_format_rar5_encrypted.rar` -- decoded from uuencoding (tag v3.8.11), byte for byte
- `libarchive:libarchive/test/test_read_format_rar5_extra_field_underflow.rar.uu` -> `tests/fixtures/rar/test_read_format_rar5_extra_field_underflow.rar` -- decoded from uuencoding (tag v3.8.11), byte for byte
- `libarchive:libarchive/test/test_read_format_rar5_extra_field_version.rar.uu` -> `tests/fixtures/rar/test_read_format_rar5_extra_field_version.rar` -- decoded from uuencoding (tag v3.8.11), byte for byte
- `libarchive:libarchive/test/test_read_format_rar5_extra_record_toosmall_htime.rar.uu` -> `tests/fixtures/rar/test_read_format_rar5_extra_record_toosmall_htime.rar` -- decoded from uuencoding (tag v3.8.12, which added it), byte for byte
- `libarchive:libarchive/test/test_read_format_rar5_extra_record_toosmall.rar.uu` -> `tests/fixtures/rar/test_read_format_rar5_extra_record_toosmall.rar` -- decoded from uuencoding (tag v3.8.12, which added it), byte for byte
- `libarchive:libarchive/test/test_read_format_rar5_failed_table_nonsolid.rar.uu` -> `tests/fixtures/rar/test_read_format_rar5_failed_table_nonsolid.rar` -- decoded from uuencoding (tag v3.8.12, which added it), byte for byte
- `libarchive:libarchive/test/test_read_format_rar5_failed_table_solid.rar.uu` -> `tests/fixtures/rar/test_read_format_rar5_failed_table_solid.rar` -- decoded from uuencoding (tag v3.8.12, which added it), byte for byte
- `libarchive:libarchive/test/test_read_format_rar5_fileattr.rar.uu` -> `tests/fixtures/rar/test_read_format_rar5_fileattr.rar` -- decoded from uuencoding (tag v3.8.11), byte for byte
- `libarchive:libarchive/test/test_read_format_rar5_group_name_toolong.rar.uu` -> `tests/fixtures/rar/test_read_format_rar5_group_name_toolong.rar` -- decoded from uuencoding (tag v3.8.11), byte for byte
- `libarchive:libarchive/test/test_read_format_rar5_hardlink.rar.uu` -> `tests/fixtures/rar/test_read_format_rar5_hardlink.rar` -- decoded from uuencoding (tag v3.8.11), byte for byte
- `libarchive:libarchive/test/test_read_format_rar5_invalid_dict_reference.rar.uu` -> `tests/fixtures/rar/test_read_format_rar5_invalid_dict_reference.rar` -- decoded from uuencoding (tag v3.8.11), byte for byte
- `libarchive:libarchive/test/test_read_format_rar5_invalid_hash_valid_htime_exfld.rar.uu` -> `tests/fixtures/rar/test_read_format_rar5_invalid_hash_valid_htime_exfld.rar` -- decoded from uuencoding (tag v3.8.11), byte for byte
- `libarchive:libarchive/test/test_read_format_rar5_leftshift1.rar.uu` -> `tests/fixtures/rar/test_read_format_rar5_leftshift1.rar` -- decoded from uuencoding (tag v3.8.11), byte for byte
- `libarchive:libarchive/test/test_read_format_rar5_leftshift2.rar.uu` -> `tests/fixtures/rar/test_read_format_rar5_leftshift2.rar` -- decoded from uuencoding (tag v3.8.11), byte for byte
- `libarchive:libarchive/test/test_read_format_rar5_loop_bug.rar.uu` -> `tests/fixtures/rar/test_read_format_rar5_loop_bug.rar` -- decoded from uuencoding (tag v3.8.11), byte for byte
- `libarchive:libarchive/test/test_read_format_rar5_main_block_extra_bytes.rar.uu` -> `tests/fixtures/rar/test_read_format_rar5_main_block_extra_bytes.rar` -- decoded from uuencoding (tag v3.8.11), byte for byte
- `libarchive:libarchive/test/test_read_format_rar5_multiarchive.part01.rar.uu` -> `tests/fixtures/rar/test_read_format_rar5_multiarchive.part01.rar` -- decoded from uuencoding (tag v3.8.11), byte for byte
- `libarchive:libarchive/test/test_read_format_rar5_multiarchive.part02.rar.uu` -> `tests/fixtures/rar/test_read_format_rar5_multiarchive.part02.rar` -- decoded from uuencoding (tag v3.8.11), byte for byte
- `libarchive:libarchive/test/test_read_format_rar5_multiarchive.part03.rar.uu` -> `tests/fixtures/rar/test_read_format_rar5_multiarchive.part03.rar` -- decoded from uuencoding (tag v3.8.11), byte for byte
- `libarchive:libarchive/test/test_read_format_rar5_multiarchive.part04.rar.uu` -> `tests/fixtures/rar/test_read_format_rar5_multiarchive.part04.rar` -- decoded from uuencoding (tag v3.8.11), byte for byte
- `libarchive:libarchive/test/test_read_format_rar5_multiarchive.part05.rar.uu` -> `tests/fixtures/rar/test_read_format_rar5_multiarchive.part05.rar` -- decoded from uuencoding (tag v3.8.11), byte for byte
- `libarchive:libarchive/test/test_read_format_rar5_multiarchive.part06.rar.uu` -> `tests/fixtures/rar/test_read_format_rar5_multiarchive.part06.rar` -- decoded from uuencoding (tag v3.8.11), byte for byte
- `libarchive:libarchive/test/test_read_format_rar5_multiarchive.part07.rar.uu` -> `tests/fixtures/rar/test_read_format_rar5_multiarchive.part07.rar` -- decoded from uuencoding (tag v3.8.11), byte for byte
- `libarchive:libarchive/test/test_read_format_rar5_multiarchive.part08.rar.uu` -> `tests/fixtures/rar/test_read_format_rar5_multiarchive.part08.rar` -- decoded from uuencoding (tag v3.8.11), byte for byte
- `libarchive:libarchive/test/test_read_format_rar5_multiarchive_solid.part01.rar.uu` -> `tests/fixtures/rar/test_read_format_rar5_multiarchive_solid.part01.rar` -- decoded from uuencoding (tag v3.8.11), byte for byte
- `libarchive:libarchive/test/test_read_format_rar5_multiarchive_solid.part02.rar.uu` -> `tests/fixtures/rar/test_read_format_rar5_multiarchive_solid.part02.rar` -- decoded from uuencoding (tag v3.8.11), byte for byte
- `libarchive:libarchive/test/test_read_format_rar5_multiarchive_solid.part03.rar.uu` -> `tests/fixtures/rar/test_read_format_rar5_multiarchive_solid.part03.rar` -- decoded from uuencoding (tag v3.8.11), byte for byte
- `libarchive:libarchive/test/test_read_format_rar5_multiarchive_solid.part04.rar.uu` -> `tests/fixtures/rar/test_read_format_rar5_multiarchive_solid.part04.rar` -- decoded from uuencoding (tag v3.8.11), byte for byte
- `libarchive:libarchive/test/test_read_format_rar5_multiple_files.rar.uu` -> `tests/fixtures/rar/test_read_format_rar5_multiple_files.rar` -- decoded from uuencoding (tag v3.8.11), byte for byte
- `libarchive:libarchive/test/test_read_format_rar5_multiple_files_solid.rar.uu` -> `tests/fixtures/rar/test_read_format_rar5_multiple_files_solid.rar` -- decoded from uuencoding (tag v3.8.11), byte for byte
- `libarchive:libarchive/test/test_read_format_rar5_nonempty_dir_stream.rar.uu` -> `tests/fixtures/rar/test_read_format_rar5_nonempty_dir_stream.rar` -- decoded from uuencoding (tag v3.8.11), byte for byte
- `libarchive:libarchive/test/test_read_format_rar5_only_crypt_exfld.rar.uu` -> `tests/fixtures/rar/test_read_format_rar5_only_crypt_exfld.rar` -- decoded from uuencoding (tag v3.8.11), byte for byte
- `libarchive:libarchive/test/test_read_format_rar5_owner_name_toolong.rar.uu` -> `tests/fixtures/rar/test_read_format_rar5_owner_name_toolong.rar` -- decoded from uuencoding (tag v3.8.11), byte for byte
- `libarchive:libarchive/test/test_read_format_rar5_owner.rar.uu` -> `tests/fixtures/rar/test_read_format_rar5_owner.rar` -- decoded from uuencoding (tag v3.8.11), byte for byte
- `libarchive:libarchive/test/test_read_format_rar5_readtables_overflow.rar.uu` -> `tests/fixtures/rar/test_read_format_rar5_readtables_overflow.rar` -- decoded from uuencoding (tag v3.8.11), byte for byte
- `libarchive:libarchive/test/test_read_format_rar5_redir_overflow.rar.uu` -> `tests/fixtures/rar/test_read_format_rar5_redir_overflow.rar` -- decoded from uuencoding (tag v3.8.11), byte for byte
- `libarchive:libarchive/test/test_read_format_rar5_redir_varint_2byte.rar.uu` -> `tests/fixtures/rar/test_read_format_rar5_redir_varint_2byte.rar` -- decoded from uuencoding (tag v3.8.11), byte for byte
- `libarchive:libarchive/test/test_read_format_rar5_skip_block_extra_bytes.rar.uu` -> `tests/fixtures/rar/test_read_format_rar5_skip_block_extra_bytes.rar` -- decoded from uuencoding (tag v3.8.11), byte for byte
- `libarchive:libarchive/test/test_read_format_rar5_solid_encrypted_filenames.rar.uu` -> `tests/fixtures/rar/test_read_format_rar5_solid_encrypted_filenames.rar` -- decoded from uuencoding (tag v3.8.11), byte for byte
- `libarchive:libarchive/test/test_read_format_rar5_solid_encrypted.rar.uu` -> `tests/fixtures/rar/test_read_format_rar5_solid_encrypted.rar` -- decoded from uuencoding (tag v3.8.11), byte for byte
- `libarchive:libarchive/test/test_read_format_rar5_solid.rar.uu` -> `tests/fixtures/rar/test_read_format_rar5_solid.rar` -- decoded from uuencoding (tag v3.8.11), byte for byte
- `libarchive:libarchive/test/test_read_format_rar5_solid_window_grow.rar.uu` -> `tests/fixtures/rar/test_read_format_rar5_solid_window_grow.rar` -- decoded from uuencoding (tag v3.8.12, which added it), byte for byte
- `libarchive:libarchive/test/test_read_format_rar5_solid_window_history.rar.uu` -> `tests/fixtures/rar/test_read_format_rar5_solid_window_history.rar` -- decoded from uuencoding (tag v3.8.12, which added it), byte for byte
- `libarchive:libarchive/test/test_read_format_rar5_solid_window_shrink.rar.uu` -> `tests/fixtures/rar/test_read_format_rar5_solid_window_shrink.rar` -- decoded from uuencoding (tag v3.8.12, which added it), byte for byte
- `libarchive:libarchive/test/test_read_format_rar5_stored_manyfiles.rar.uu` -> `tests/fixtures/rar/test_read_format_rar5_stored_manyfiles.rar` -- decoded from uuencoding (tag v3.8.11), byte for byte
- `libarchive:libarchive/test/test_read_format_rar5_stored.rar.uu` -> `tests/fixtures/rar/test_read_format_rar5_stored.rar` -- decoded from uuencoding (tag v3.8.11), byte for byte
- `libarchive:libarchive/test/test_read_format_rar5_symlink.rar.uu` -> `tests/fixtures/rar/test_read_format_rar5_symlink.rar` -- decoded from uuencoding (tag v3.8.11), byte for byte
- `libarchive:libarchive/test/test_read_format_rar5_truncated_huff.rar.uu` -> `tests/fixtures/rar/test_read_format_rar5_truncated_huff.rar` -- decoded from uuencoding (tag v3.8.11), byte for byte
- `libarchive:libarchive/test/test_read_format_rar5_unicode.rar.uu` -> `tests/fixtures/rar/test_read_format_rar5_unicode.rar` -- decoded from uuencoding (tag v3.8.11), byte for byte
- `libarchive:libarchive/test/test_read_format_rar5_unpacked_size_exceeds_declared.rar.uu` -> `tests/fixtures/rar/test_read_format_rar5_unpacked_size_exceeds_declared.rar` -- decoded from uuencoding (tag v3.8.11), byte for byte
- `libarchive:libarchive/test/test_read_format_rar5_unsupported_exfld.rar.uu` -> `tests/fixtures/rar/test_read_format_rar5_unsupported_exfld.rar` -- decoded from uuencoding (tag v3.8.11), byte for byte
- `libarchive:libarchive/test/test_read_format_rar5_win32.rar.uu` -> `tests/fixtures/rar/test_read_format_rar5_win32.rar` -- decoded from uuencoding (tag v3.8.11), byte for byte
- `libarchive:libarchive/test/test_read_format_rar5_window_buf_and_size_desync.rar.uu` -> `tests/fixtures/rar/test_read_format_rar5_window_buf_and_size_desync.rar` -- decoded from uuencoding (tag v3.8.11), byte for byte
- `libarchive:libarchive/test/test_read_format_rar5_zip_in_rar.rar.uu` -> `tests/fixtures/rar/test_read_format_rar5_zip_in_rar.rar` -- decoded from uuencoding (tag v3.8.11), byte for byte
- `libarchive:libarchive/test/test_read_format_rar_compress_best.rar.uu` -> `tests/fixtures/rar/test_read_format_rar_compress_best.rar` -- decoded from uuencoding (tag v3.8.11), byte for byte
- `libarchive:libarchive/test/test_read_format_rar_compress_normal.rar.uu` -> `tests/fixtures/rar/test_read_format_rar_compress_normal.rar` -- decoded from uuencoding (tag v3.8.11), byte for byte
- `libarchive:libarchive/test/test_read_format_rar_encryption_data.rar.uu` -> `tests/fixtures/rar/test_read_format_rar_encryption_data.rar` -- decoded from uuencoding (tag v3.8.11), byte for byte
- `libarchive:libarchive/test/test_read_format_rar_encryption_header.rar.uu` -> `tests/fixtures/rar/test_read_format_rar_encryption_header.rar` -- decoded from uuencoding (tag v3.8.11), byte for byte
- `libarchive:libarchive/test/test_read_format_rar_encryption_partially.rar.uu` -> `tests/fixtures/rar/test_read_format_rar_encryption_partially.rar` -- decoded from uuencoding (tag v3.8.11), byte for byte
- `libarchive:libarchive/test/test_read_format_rar_endarc_huge.rar.uu` -> `tests/fixtures/rar/test_read_format_rar_endarc_huge.rar` -- decoded from uuencoding (tag v3.8.11), byte for byte
- `libarchive:libarchive/test/test_read_format_rar_filter_incomplete_block.rar.uu` -> `tests/fixtures/rar/test_read_format_rar_filter_incomplete_block.rar` -- decoded from uuencoding (tag v3.8.11), byte for byte
- `libarchive:libarchive/test/test_read_format_rar_filter.rar.uu` -> `tests/fixtures/rar/test_read_format_rar_filter.rar` -- decoded from uuencoding (tag v3.8.11), byte for byte
- `libarchive:libarchive/test/test_read_format_rar_invalid1.rar.uu` -> `tests/fixtures/rar/test_read_format_rar_invalid1.rar` -- decoded from uuencoding (tag v3.8.11), byte for byte
- `libarchive:libarchive/test/test_read_format_rar_multi_lzss_blocks.rar.uu` -> `tests/fixtures/rar/test_read_format_rar_multi_lzss_blocks.rar` -- decoded from uuencoding (tag v3.8.11), byte for byte
- `libarchive:libarchive/test/test_read_format_rar_multivolume.part0001.rar.uu` -> `tests/fixtures/rar/test_read_format_rar_multivolume.part0001.rar` -- decoded from uuencoding (tag v3.8.11), byte for byte
- `libarchive:libarchive/test/test_read_format_rar_multivolume.part0002.rar.uu` -> `tests/fixtures/rar/test_read_format_rar_multivolume.part0002.rar` -- decoded from uuencoding (tag v3.8.11), byte for byte
- `libarchive:libarchive/test/test_read_format_rar_multivolume.part0003.rar.uu` -> `tests/fixtures/rar/test_read_format_rar_multivolume.part0003.rar` -- decoded from uuencoding (tag v3.8.11), byte for byte
- `libarchive:libarchive/test/test_read_format_rar_multivolume.part0004.rar.uu` -> `tests/fixtures/rar/test_read_format_rar_multivolume.part0004.rar` -- decoded from uuencoding (tag v3.8.11), byte for byte
- `libarchive:libarchive/test/test_read_format_rar_newsub_huge.rar.uu` -> `tests/fixtures/rar/test_read_format_rar_newsub_huge.rar` -- decoded from uuencoding (tag v3.8.11), byte for byte
- `libarchive:libarchive/test/test_read_format_rar_noeof.rar.uu` -> `tests/fixtures/rar/test_read_format_rar_noeof.rar` -- decoded from uuencoding (tag v3.8.11), byte for byte
- `libarchive:libarchive/test/test_read_format_rar_overflow.rar.uu` -> `tests/fixtures/rar/test_read_format_rar_overflow.rar` -- decoded from uuencoding (tag v3.8.11), byte for byte
- `libarchive:libarchive/test/test_read_format_rar_ppmd_lzss_conversion.rar.uu` -> `tests/fixtures/rar/test_read_format_rar_ppmd_lzss_conversion.rar` -- decoded from uuencoding (tag v3.8.11), byte for byte
- `libarchive:libarchive/test/test_read_format_rar_ppmd_use_after_free2.rar.uu` -> `tests/fixtures/rar/test_read_format_rar_ppmd_use_after_free2.rar` -- decoded from uuencoding (tag v3.8.11), byte for byte
- `libarchive:libarchive/test/test_read_format_rar_ppmd_use_after_free.rar.uu` -> `tests/fixtures/rar/test_read_format_rar_ppmd_use_after_free.rar` -- decoded from uuencoding (tag v3.8.11), byte for byte
- `libarchive:libarchive/test/test_read_format_rar.rar.uu` -> `tests/fixtures/rar/test_read_format_rar.rar` -- decoded from uuencoding (tag v3.8.11), byte for byte
- `libarchive:libarchive/test/test_read_format_rar_seek_data_cursor0.rar.uu` -> `tests/fixtures/rar/test_read_format_rar_seek_data_cursor0.rar` -- decoded from uuencoding (tag v3.8.11), byte for byte
- `libarchive:libarchive/test/test_read_format_rar_subblock.rar.uu` -> `tests/fixtures/rar/test_read_format_rar_subblock.rar` -- decoded from uuencoding (tag v3.8.11), byte for byte
- `libarchive:libarchive/test/test_read_format_rar_symlink_huge.rar.uu` -> `tests/fixtures/rar/test_read_format_rar_symlink_huge.rar` -- decoded from uuencoding (tag v3.8.11), byte for byte
- `libarchive:libarchive/test/test_read_format_rar_unbound_staticdata.rar.uu` -> `tests/fixtures/rar/test_read_format_rar_unbound_staticdata.rar` -- decoded from uuencoding (tag v3.8.11), byte for byte
- `libarchive:libarchive/test/test_read_format_rar_unicode.rar.uu` -> `tests/fixtures/rar/test_read_format_rar_unicode.rar` -- decoded from uuencoding (tag v3.8.11), byte for byte
- `libarchive:libarchive/test/test_read_format_rar_windows.rar.uu` -> `tests/fixtures/rar/test_read_format_rar_windows.rar` -- decoded from uuencoding (tag v3.8.11), byte for byte
- `libarchive:libarchive/test/test_read_format_rar_binary_data.rar.uu` -- not ported: read by `test_read_format_rar_binary`, not ported (above)
- `libarchive:libarchive/test/test_read_format_rar_newsub_rr_over_1m.rar.uu` -- not ported: read by `test_read_format_rar_newsub_rr_over_1m`, not ported (above)
- `libarchive:libarchive/test/test_read_format_rar5_extra_data_size_toolong.rar.Z.uu` -- not ported: read by `test_read_format_rar5_extra_data_size_toolong`, not ported (above)
- `libarchive:libarchive/test/test_read_format_rar_sfx.exe.uu` -- not ported: a WinRAR self-extractor, an executable; `tests/rar.rs` makes its own stubs, so no program is carried as a fixture
- `libarchive:libarchive/test/test_read_format_rar5_sfx.exe.uu` -- not ported: a WinRAR self-extractor, an executable; `tests/rar.rs` makes its own stubs, so no program is carried as a fixture
- `libarchive:libarchive/test/test_read_splitted_rar_aa.uu` -- not ported: a RAR archive cut into raw pieces that libarchive's `test_archive_read_multiple_data_objects.c` hands in as one stream (`archive_read_open_filenames`), an interface of libarchive's, not RAR's volumes; this reader reads RAR's own volumes (`rar::read_volumes`)
- `libarchive:libarchive/test/test_read_splitted_rar_ab.uu` -- not ported: a RAR archive cut into raw pieces that libarchive's `test_archive_read_multiple_data_objects.c` hands in as one stream (`archive_read_open_filenames`), an interface of libarchive's, not RAR's volumes; this reader reads RAR's own volumes (`rar::read_volumes`)
- `libarchive:libarchive/test/test_read_splitted_rar_ac.uu` -- not ported: a RAR archive cut into raw pieces that libarchive's `test_archive_read_multiple_data_objects.c` hands in as one stream (`archive_read_open_filenames`), an interface of libarchive's, not RAR's volumes; this reader reads RAR's own volumes (`rar::read_volumes`)
- `libarchive:libarchive/test/test_read_splitted_rar_ad.uu` -- not ported: a RAR archive cut into raw pieces that libarchive's `test_archive_read_multiple_data_objects.c` hands in as one stream (`archive_read_open_filenames`), an interface of libarchive's, not RAR's volumes; this reader reads RAR's own volumes (`rar::read_volumes`)
- `libarchive:libarchive/test/test_read_large_splitted_rar_aa.uu` -- not ported: a RAR archive cut into raw pieces that libarchive's `test_archive_read_multiple_data_objects.c` hands in as one stream (`archive_read_open_filenames`), an interface of libarchive's, not RAR's volumes; this reader reads RAR's own volumes (`rar::read_volumes`)
- `libarchive:libarchive/test/test_read_large_splitted_rar_ab.uu` -- not ported: a RAR archive cut into raw pieces that libarchive's `test_archive_read_multiple_data_objects.c` hands in as one stream (`archive_read_open_filenames`), an interface of libarchive's, not RAR's volumes; this reader reads RAR's own volumes (`rar::read_volumes`)
- `libarchive:libarchive/test/test_read_large_splitted_rar_ac.uu` -- not ported: a RAR archive cut into raw pieces that libarchive's `test_archive_read_multiple_data_objects.c` hands in as one stream (`archive_read_open_filenames`), an interface of libarchive's, not RAR's volumes; this reader reads RAR's own volumes (`rar::read_volumes`)
- `libarchive:libarchive/test/test_read_large_splitted_rar_ad.uu` -- not ported: a RAR archive cut into raw pieces that libarchive's `test_archive_read_multiple_data_objects.c` hands in as one stream (`archive_read_open_filenames`), an interface of libarchive's, not RAR's volumes; this reader reads RAR's own volumes (`rar::read_volumes`)
- `libarchive:libarchive/test/test_read_large_splitted_rar_ae.uu` -- not ported: a RAR archive cut into raw pieces that libarchive's `test_archive_read_multiple_data_objects.c` hands in as one stream (`archive_read_open_filenames`), an interface of libarchive's, not RAR's volumes; this reader reads RAR's own volumes (`rar::read_volumes`)
- `libarchive:libarchive/test/test_splitted_rar_seek_support_aa.uu` -- not ported: a RAR archive cut into raw pieces that libarchive's `test_archive_read_multiple_data_objects.c` hands in as one stream (`archive_read_open_filenames`), an interface of libarchive's, not RAR's volumes; this reader reads RAR's own volumes (`rar::read_volumes`)
- `libarchive:libarchive/test/test_splitted_rar_seek_support_ab.uu` -- not ported: a RAR archive cut into raw pieces that libarchive's `test_archive_read_multiple_data_objects.c` hands in as one stream (`archive_read_open_filenames`), an interface of libarchive's, not RAR's volumes; this reader reads RAR's own volumes (`rar::read_volumes`)
- `libarchive:libarchive/test/test_splitted_rar_seek_support_ac.uu` -- not ported: a RAR archive cut into raw pieces that libarchive's `test_archive_read_multiple_data_objects.c` hands in as one stream (`archive_read_open_filenames`), an interface of libarchive's, not RAR's volumes; this reader reads RAR's own volumes (`rar::read_volumes`)
- `libarchive` documentation examples: 0 -- the followed C files and their tests carry none; libarchive's `examples/` programs use its whole interface, which this crate does not offer

## Names

Renamed by atomos's naming rules: an upstream item, left, and the item of
the file that follows it, right.

- `rar-reader:src/lib.rs` `Error::Io` -> `src/rar/mod.rs` `Error::Read`
- `rar-reader:src/lib.rs` `Error::Output` -> `src/rar/mod.rs` `Error::Write`
- `rar-reader:src/lib.rs` `Error::NotRar` -> `src/rar/mod.rs` `Error::Signature`
- `rar-reader:src/lib.rs` `Error::Corrupt` -> `src/rar/mod.rs` `Error::Malformed` -- and `Error::Field` where a field's value is what is wrong
- `rar-reader:src/lib.rs` `Error::Truncated` -> `src/rar/mod.rs` `Error::Short`
- `rar-reader:src/lib.rs` `Error::ChecksumMismatch` -> `src/rar/mod.rs` `Error::Checksum`
- `rar-reader:src/lib.rs` `Error::NotFirstVolume` -> `src/rar/mod.rs` `Error::NotFirst`
- `rar-reader:src/lib.rs` `Error::NoSuchEntry` -> `src/rar/mod.rs` `Error::NoEntry`
- `rar-reader:src/lib.rs` `Error::NotAFile` -> `src/rar/mod.rs` `Error::NotFile`
- `rar-reader:src/lib.rs` `Unsupported::EncryptedData` -> `src/rar/mod.rs` `Error::Encrypted` -- a refusal of the module's own, naming the entry
- `rar-reader:src/lib.rs` `Unsupported::EncryptedHeaders` -> `src/rar/mod.rs` `Error::EncryptedHeaders`
- `rar-reader:src/lib.rs` `Unsupported::VmProgram` -> `src/rar/mod.rs` `Unsupported::VirtualMachine`
- `rar-reader:src/lib.rs` `Unsupported::HashType` -> `src/rar/mod.rs` `Unsupported::Hash`
- `rar-reader:src/lib.rs` `Unsupported::HostOs` -> `src/rar/mod.rs` `Unsupported::System`
- `rar-reader:src/lib.rs` `Unsupported::Rar5HostOs` -> `src/rar/mod.rs` `Unsupported::Rar5System`
- `rar-reader:src/lib.rs` `LimitKind::Memory` -> `src/rar/mod.rs` `Error::Memory` -- each bound a refusal of its own, saying what was found and the bound
- `rar-reader:src/lib.rs` `LimitKind::EntrySize` -> `src/rar/mod.rs` `Error::Large`
- `rar-reader:src/lib.rs` `LimitKind::TotalSize` -> `src/rar/mod.rs` `Error::Expanded`
- `rar-reader:src/lib.rs` `LimitKind::Ratio` -> `src/rar/mod.rs` `Error::Ratio`
- `rar-reader:src/lib.rs` `LimitKind::Entries` -> `src/rar/mod.rs` `Error::Entries`
- `rar-reader:src/lib.rs` `LimitKind::Volumes` -> `src/rar/mod.rs` `Error::Volumes`
- `rar-reader:src/lib.rs` `fuzz_internals` -> `src/rar/mod.rs` `harness`
- `rar-reader:src/lib.rs` `sfx` -> `src/rar/mod.rs` `signature`
- `rar-reader:src/limits.rs` `Limits::max_memory` -> `src/limits.rs` `Limits::memory`
- `rar-reader:src/limits.rs` `Limits::max_volumes` -> `src/limits.rs` `Limits::volumes`
- `rar-reader:src/limits.rs` `Limits::max_entries` -> `src/limits.rs` `Limits::entries` -- the crate's bound, which tar and ZIP are held to too
- `rar-reader:src/limits.rs` `Limits::max_entry_size` -> `src/limits.rs` `Limits::entry_bytes` -- the crate's bound
- `rar-reader:src/limits.rs` `Limits::max_total_size` -> `src/limits.rs` `Limits::expanded_bytes` -- the crate's bound
- `rar-reader:src/limits.rs` `Limits::max_ratio` -> `src/limits.rs` `Limits::ratio` -- the crate's bound, without a floor
- `rar-reader:src/archive.rs` `Archive::with_volumes` -> `src/rar/archive.rs` `read` -- reached as `rar::read` and `rar::read_volumes`
- `rar-reader:src/archive.rs` `Archive::volume_count` -> `src/rar/archive.rs` `Archive::volumes`
- `rar-reader:src/archive.rs` `merge` -> `src/rar/archive.rs` `joined`
- `rar-reader:src/entry.rs` `EntryKind` -> `src/rar/entry.rs` `Kind`
- `rar-reader:src/entry.rs` `EntryKind::Symlink` -> `src/rar/entry.rs` `Kind::SymbolicLink`
- `rar-reader:src/entry.rs` `EntryKind::Hardlink` -> `src/rar/entry.rs` `Kind::HardLink`
- `rar-reader:src/entry.rs` `EntryKind::FileCopy` -> `src/rar/entry.rs` `Kind::Copy`
- `rar-reader:src/entry.rs` `HostOs` -> `src/rar/entry.rs` `System`
- `rar-reader:src/entry.rs` `HostOs::MsDos` -> `src/rar/entry.rs` `System::Dos`
- `rar-reader:src/entry.rs` `Method::Store` -> `src/rar/entry.rs` `Method::Stored`
- `rar-reader:src/entry.rs` `Method::Unknown` -> `src/rar/entry.rs` `Method::Other`
- `rar-reader:src/entry.rs` `Entry::packed_size` -> `src/rar/entry.rs` `Entry::compressed`
- `rar-reader:src/entry.rs` `Entry::host_os` -> `src/rar/entry.rs` `Entry::system`
- `rar-reader:src/entry.rs` `Entry::dictionary_size` -> `src/rar/entry.rs` `Entry::dictionary`
- `rar-reader:src/entry.rs` `Entry::file_version` -> `src/rar/entry.rs` `Entry::version`
- `rar-reader:src/entry.rs` `Checksum::Crc32` -> `src/rar/entry.rs` `Entry::crc32` -- a field of its own
- `rar-reader:src/entry.rs` `Checksum::Blake2sp` -> `src/rar/entry.rs` `UncheckedBlake2sp` -- handed on unchecked
- `rar-reader:src/entry.rs` `DataInfo` -> `src/rar/entry.rs` `Stored`
- `rar-reader:src/sfx.rs` `read_full` -> `src/rar/signature.rs` `filled`
- `rar-reader:src/sfx.rs` `signature_at` -> `src/rar/signature.rs` `format_of`
- `rar-reader:src/sfx.rs` `first_header_ok` -> `src/rar/signature.rs` `first_header_holds`
- `rar-reader:src/time.rs` `DateTime` -> `src/rar/time.rs` `Time`
- `rar-reader:src/volume.rs` `volume_path` -> `src/rar/volume.rs` `volume_name` -- a file name's bytes, not a path
- `rar-reader:src/rar4/header.rs` `blank_entry` -> `src/rar/rar4/header.rs` `blank`
- `rar-reader:src/rar4/header.rs` `decode_name` -> `src/rar/rar4/header.rs` `decoded_name`
- `rar-reader:src/rar4/header.rs` `read_file_header` -> `src/rar/rar4/header.rs` `file_header`
- `rar-reader:src/rar4/header.rs` `read_exttime` -> `src/rar/rar4/header.rs` `extended_times`
- `rar-reader:src/rar4/header.rs` `decode_packed_unicode` -> `src/rar/rar4/header.rs` `packed_unicode`
- `rar-reader:src/rar4/header.rs` `MAIN_HEAD` -> `src/rar/rar4/header.rs` `MAIN`
- `rar-reader:src/rar4/huffman.rs` `HuffmanCode::make_table_recurse` -> `src/rar/rar4/huffman.rs` `HuffmanCode::fill`
- `rar-reader:src/rar4/huffman.rs` `HuffmanCode::add_value` -> `src/rar/rar4/huffman.rs` `HuffmanCode::add`
- `rar-reader:src/rar4/filters.rs` `MemBitReader::next_rarvm_number` -> `src/rar/rar4/filters.rs` `MemBitReader::number`
- `rar-reader:src/rar4/filters.rs` `Filters::front` -> `src/rar/rar4/filters.rs` `Filters::due`
- `rar-reader:src/rar4/mod.rs` `DICTIONARY_MAX_SIZE` -> `src/rar/rar4/mod.rs` `WINDOW_MOST`
- `rar-reader:src/rar4/mod.rs` `PpmdIn` -> `src/rar/rar4/mod.rs` `PpmdInput`
- `rar-reader:src/rar5/header.rs` `Cur` -> `src/rar/rar5/header.rs` `Fields`
- `rar-reader:src/rar5/header.rs` `Cur::vint` -> `src/rar/rar5/header.rs` `Fields::number`
- `rar-reader:src/rar5/mod.rs` `FilterType` -> `src/rar/rar5/mod.rs` `FilterKind`
- `rar-reader:src/rar5/mod.rs` `FilterInfo` -> `src/rar/rar5/mod.rs` `Filter`
- `rar-reader:src/rar5/mod.rs` `MAX_FILTERS` -> `src/rar/rar5/mod.rs` `FILTERS_MOST`
- `rar-reader:src/rar5/mod.rs` `MAX_WINDOW` -> `src/rar/rar5/mod.rs` `LARGEST_WINDOW`
- `rar-reader:src/ppmd7.rs` `PPMD_INT_BITS` -> `src/ppmd.rs` `INT_BITS`
- `rar-reader:src/ppmd7.rs` `PPMD_PERIOD_BITS` -> `src/ppmd.rs` `PERIOD_BITS`
- `rar-reader:src/ppmd7.rs` `PPMD_BIN_SCALE` -> `src/ppmd.rs` `BIN_SCALE`
- `rar-reader:src/ppmd7.rs` `PPMD_NUM_INDEXES` -> `src/ppmd.rs` `INDEXES`
- `rar-reader:src/ppmd7.rs` `K_TOP_VALUE` -> `src/ppmd.rs` `TOP`
- `rar-reader:src/ppmd7.rs` `MAX_FREQ` -> `src/ppmd.rs` `MAX_FREQUENCY`
- `rar-reader:src/ppmd7.rs` `K_INIT_BIN_ESC` -> `src/ppmd.rs` `INITIAL_BINARY_ESCAPES`
- `rar-reader:src/ppmd7.rs` `PPMD7_K_EXP_ESCAPE` -> `src/ppmd.rs` `ESCAPE_OF_PROBABILITY`
- `rar-reader:src/ppmd7.rs` `get_mean` -> `src/ppmd.rs` `mean`
- `rar-reader:src/ppmd7.rs` `RangeDecoder::normalize` -> `src/ppmd.rs` `RarRangeDecoder::normalise`
- `rar-reader:src/ppmd7.rs` `RangeDecoder::get_threshold` -> `src/ppmd.rs` `RarRangeDecoder::threshold`
- `rar-reader:src/fuzz_internals.rs` `rar4_decode` -> `src/rar/harness.rs` `decode_rar4`
- `rar-reader:src/fuzz_internals.rs` `rar5_decode` -> `src/rar/harness.rs` `decode_rar5`
- `rar-reader:src/fuzz_internals.rs` `ppmd` -> `src/rar/harness.rs` `decode_ppmd`
- `rar-reader:src/fuzz_internals.rs` `rar4_parse_filter` -> `src/rar/harness.rs` `rar4_filter_code`
- `rar-reader:src/fuzz_internals.rs` `rar4_huffman` -> `src/rar/harness.rs` `rar4_prefix_code`
- `libarchive:libarchive/archive_read_support_format_rar.c` `rar_br` -> `src/rar/bits.rs` `BitReader`
- `libarchive:libarchive/archive_read_support_format_rar.c` `rar_br_fillup` -> `src/rar/bits.rs` `BitReader::fill_cache`
- `libarchive:libarchive/archive_read_support_format_rar.c` `huffman_code` -> `src/rar/rar4/huffman.rs` `HuffmanCode`
- `libarchive:libarchive/archive_read_support_format_rar.c` `create_code` -> `src/rar/rar4/huffman.rs` `HuffmanCode::create`
- `libarchive:libarchive/archive_read_support_format_rar.c` `add_value` -> `src/rar/rar4/huffman.rs` `HuffmanCode::add`
- `libarchive:libarchive/archive_read_support_format_rar.c` `make_table_recurse` -> `src/rar/rar4/huffman.rs` `HuffmanCode::fill`
- `libarchive:libarchive/archive_read_support_format_rar.c` `read_next_symbol` -> `src/rar/rar4/huffman.rs` `HuffmanCode::read_symbol`
- `libarchive:libarchive/archive_read_support_format_rar.c` `memory_bit_reader` -> `src/rar/rar4/filters.rs` `MemBitReader`
- `libarchive:libarchive/archive_read_support_format_rar.c` `membr_next_rarvm_number` -> `src/rar/rar4/filters.rs` `MemBitReader::number`
- `libarchive:libarchive/archive_read_support_format_rar.c` `rar_filters` -> `src/rar/rar4/filters.rs` `Filters`
- `libarchive:libarchive/archive_read_support_format_rar.c` `execute_filter` -> `src/rar/rar4/filters.rs` `Filters::execute`
- `libarchive:libarchive/archive_read_support_format_rar.c` `execute_filter_delta` -> `src/rar/rar4/filters.rs` `execute_delta_raw`
- `libarchive:libarchive/archive_read_support_format_rar.c` `execute_filter_e8` -> `src/rar/rar4/filters.rs` `execute_e8_raw`
- `libarchive:libarchive/archive_read_support_format_rar.c` `execute_filter_rgb` -> `src/rar/rar4/filters.rs` `execute_rgb_raw`
- `libarchive:libarchive/archive_read_support_format_rar.c` `execute_filter_audio` -> `src/rar/rar4/filters.rs` `execute_audio_raw`
- `libarchive:libarchive/archive_read_support_format_rar.c` `audio_state` -> `src/rar/rar4/filters.rs` `Audio`
- `libarchive:libarchive/archive_read_support_format_rar.c` `lzss` -> `src/rar/rar4/mod.rs` `Lzss`
- `libarchive:libarchive/archive_read_support_format_rar.c` `lzss_emit_literal` -> `src/rar/rar4/mod.rs` `Lzss::emit_literal`
- `libarchive:libarchive/archive_read_support_format_rar.c` `lzss_emit_match` -> `src/rar/rar4/mod.rs` `Lzss::emit_match`
- `libarchive:libarchive/archive_read_support_format_rar.c` `copy_from_lzss_window` -> `src/rar/rar4/mod.rs` `Lzss::copy_out`
- `libarchive:libarchive/archive_read_support_format_rar.c` `copy_from_lzss_window_to_unp` -> `src/rar/rar4/mod.rs` `Decoder::emit_window`
- `libarchive:libarchive/archive_read_support_format_rar.c` `read_data_compressed` -> `src/rar/rar4/mod.rs` `Decoder::run`
- `libarchive:libarchive/archive_read_support_format_rar.c` `ppmd_read` -> `src/rar/rar4/mod.rs` `PpmdInput` -- the byte source the PPMd model reads, a type here
- `libarchive:libarchive/archive_read_support_format_rar.c` `read_header` -> `src/rar/rar4/header.rs` `file_header`
- `libarchive:libarchive/archive_read_support_format_rar.c` `read_exttime` -> `src/rar/rar4/header.rs` `extended_times`
- `libarchive:libarchive/archive_read_support_format_rar.c` `read_symlink_stored` -> `src/rar/rar4/header.rs` `link_target`
- `libarchive:libarchive/archive_read_support_format_rar.c` `skip_sfx` -> `src/rar/signature.rs` `locate`
- `libarchive:libarchive/archive_read_support_format_rar5.c` `try_skip_sfx` -> `src/rar/signature.rs` `locate`
- `libarchive:libarchive/archive_read_support_format_rar5.c` `decode_table` -> `src/rar/rar5/mod.rs` `DecodeTable`
- `libarchive:libarchive/archive_read_support_format_rar5.c` `create_decode_tables` -> `src/rar/rar5/mod.rs` `DecodeTable::create`
- `libarchive:libarchive/archive_read_support_format_rar5.c` `filter_info` -> `src/rar/rar5/mod.rs` `Filter`
- `libarchive:libarchive/archive_read_support_format_rar5.c` `decode_code_length` -> `src/rar/rar5/mod.rs` `Decoder::code_length`
- `libarchive:libarchive/archive_read_support_format_rar5.c` `parse_filter_data` -> `src/rar/rar5/mod.rs` `Decoder::filter_number`
- `libarchive:libarchive/archive_read_support_format_rar5.c` `read_var` -> `src/rar/rar5/header.rs` `Fields::number`
- `libarchive:libarchive/archive_read_support_format_rar5.c` `process_head_main` -> `src/rar/rar5/header.rs` `main_header`
- `libarchive:libarchive/archive_read_support_format_rar5.c` `process_head_file` -> `src/rar/rar5/header.rs` `file_header`
- `libarchive:libarchive/archive_read_support_format_rar5.c` `process_head_file_extra` -> `src/rar/rar5/header.rs` `records`
- `libarchive:libarchive/archive_read_support_format_rar5.c` `parse_file_extra_hash` -> `src/rar/rar5/header.rs` `hash`
- `libarchive:libarchive/archive_read_support_format_rar5.c` `parse_file_extra_htime` -> `src/rar/rar5/header.rs` `times`
- `libarchive:libarchive/archive_read_support_format_rar5.c` `parse_file_extra_redir` -> `src/rar/rar5/header.rs` `redirected`
- `libarchive:libarchive/archive_ppmd7.c` `Ppmd7_Alloc` -> `src/ppmd.rs` `Ppmd7::new`
- `libarchive:libarchive/archive_ppmd7.c` `Ppmd7_Init` -> `src/ppmd.rs` `Ppmd7::init`
- `libarchive:libarchive/archive_ppmd7.c` `Ppmd7_DecodeSymbol` -> `src/ppmd.rs` `Ppmd7::decode_symbol`
- `libarchive:libarchive/archive_ppmd7.c` `PpmdRAR_RangeDec_Init` -> `src/ppmd.rs` `RarRangeDecoder::init`
- `libarchive:libarchive/archive_ppmd7.c` `RestartModel` -> `src/ppmd.rs` `Ppmd7::restart_model`
- `libarchive:libarchive/archive_ppmd7.c` `CreateSuccessors` -> `src/ppmd.rs` `Ppmd7::create_successors`
- `libarchive:libarchive/archive_ppmd7.c` `UpdateModel` -> `src/ppmd.rs` `Ppmd7::update_model`
- `libarchive:libarchive/archive_ppmd7.c` `Rescale` -> `src/ppmd.rs` `Ppmd7::rescale`
- `libarchive:libarchive/archive_ppmd7.c` `GlueFreeBlocks` -> `src/ppmd.rs` `Ppmd7::glue_free_blocks`
- `libarchive:libarchive/archive_ppmd7.c` `AllocUnits` -> `src/ppmd.rs` `Ppmd7::alloc_units`
- `libarchive:libarchive/archive_ppmd7.c` `AllocUnitsRare` -> `src/ppmd.rs` `Ppmd7::alloc_units_rare`
- `libarchive:libarchive/archive_ppmd7.c` `InsertNode` -> `src/ppmd.rs` `Ppmd7::insert_node`
- `libarchive:libarchive/archive_ppmd7.c` `kTopValue` -> `src/ppmd.rs` `TOP`
- `libarchive:libarchive/archive_ppmd7.c` `MAX_FREQ` -> `src/ppmd.rs` `MAX_FREQUENCY`
- `libarchive:libarchive/archive_ppmd7.c` `kInitBinEsc` -> `src/ppmd.rs` `INITIAL_BINARY_ESCAPES`
- `libarchive:libarchive/archive_ppmd7.c` `PPMD7_kExpEscape` -> `src/ppmd.rs` `ESCAPE_OF_PROBABILITY`
- `libarchive:libarchive/archive_ppmd7_private.h` `CPpmd7` -> `src/ppmd.rs` `Ppmd7`
- `libarchive:libarchive/archive_ppmd7_private.h` `CPpmd7z_RangeDec` -> `src/ppmd.rs` `RarRangeDecoder`
- `libarchive:libarchive/archive_ppmd_private.h` `PPMD_INT_BITS` -> `src/ppmd.rs` `INT_BITS`
- `libarchive:libarchive/archive_ppmd_private.h` `PPMD_PERIOD_BITS` -> `src/ppmd.rs` `PERIOD_BITS`
- `libarchive:libarchive/archive_ppmd_private.h` `PPMD_BIN_SCALE` -> `src/ppmd.rs` `BIN_SCALE`
- `libarchive:libarchive/archive_ppmd_private.h` `PPMD_NUM_INDEXES` -> `src/ppmd.rs` `INDEXES`
- `libarchive:libarchive/archive_ppmd_private.h` `CPpmd_See` -> `src/ppmd.rs` `See`

## Not taken

What of each upstream's units the crate did not take, a unit each, and why
(the units are `ci/adopted/rar-reader.units` and
`ci/adopted/libarchive.units`).

- `rar-reader:src/blake2sp.rs` -- a BLAKE2sp written from RFC 7693, cryptography of a construction OpenSSL lacks, which atomos does not write (CONTRIBUTING §4), and this crate reaches no cryptography (§5): a RAR 5 entry's BLAKE2sp digest is handed on as `UncheckedBlake2sp` as the owner decided (D-20261224-1353-2, answering Q-658: BLAKE2sp is not supported; such archives open, and atomos says their content could not be checked; decision 0339 item 5)
- `rar-reader:src/crc32.rs` -- atomos's one CRC-32 is `atomos-checksum`'s (decision 0234), which every RAR header and entry is held to
- `rar-reader:src/sanitize.rs` -- a name becomes a path only in the crate that writes it (decision 0339 item 3); this crate hands a name on as text and as its bytes
- `libarchive:libarchive/archive_blake2.h` -- libarchive's BLAKE2 reference code, which rar-reader's BLAKE2sp follows and this crate does not take, for the reason `rar-reader:src/blake2sp.rs` gives
- `libarchive:libarchive/archive_blake2_impl.h` -- libarchive's BLAKE2 reference code, not taken, for the reason `rar-reader:src/blake2sp.rs` gives
- `libarchive:libarchive/archive_blake2s_ref.c` -- libarchive's BLAKE2s, not taken, for the reason `rar-reader:src/blake2sp.rs` gives
- `libarchive:libarchive/archive_blake2sp_ref.c` -- libarchive's BLAKE2sp tree, not taken, for the reason `rar-reader:src/blake2sp.rs` gives
- `libarchive:libarchive/archive_crc32.c` -- libarchive's CRC-32, which its RAR readers call; atomos's one CRC-32 is `atomos-checksum`'s (decision 0234)
- `libarchive:libarchive/archive_ppmd8.c` -- PPMd variant I, which ZIP's method 98 uses and RAR does not; this crate's ZIP reader decodes stored and deflated entries alone (`src/zip/data.rs`), and 7z's PPMd, which roadmap M12.29 reads, is variant H, this crate's `ppmd`
- `libarchive:libarchive/archive_ppmd8_private.h` -- the declarations of PPMd variant I, not taken, for the reason `libarchive:libarchive/archive_ppmd8.c` gives

## Files

- `rar-reader:src/lib.rs` -> `src/rar/mod.rs` -- `Error` one variant per refusal, each saying what was found and what the format allows, `LimitKind`'s bounds and an encrypted entry's refusal folded into it, and the module's two ways in, the functions `read` and `read_volumes`, in place of `Archive`'s constructors: atomos says an error whole (§6, §5d rule 39), and RAR is read as this crate's ZIP reader is, by a function of its module
- `rar-reader:src/limits.rs` -> `src/limits.rs` -- rar-reader's `max_memory` and `max_volumes` merged into the crate's one `Limits` as `memory` and `volumes`, its entry, total and ratio bounds the crate's own, its ratio floor and `sfx_search` dropped: one set of bounds for every reader of the crate (roadmap M4.80), the self-extractor search a constant (decision 0339)
- `rar-reader:src/archive.rs` -> `src/rar/archive.rs` -- no file opened (`open_path`, `extract_to_vec`, `test` dropped), every bound held at `read` rather than at extraction, the sink held to the CRC-32 alone, and a RAR 5 solid stream that could not be decoded refusing its later entries at once: the source is the caller's, the bounds are refused before anything is decoded (decision 0339 item 4), the BLAKE2sp check is not made here, and a broken stream is decoded once
- `rar-reader:src/entry.rs` -> `src/rar/entry.rs` -- `Entry` a record of public fields with the decoder's data (`Stored`) kept apart, `Checksum` split into `crc32` and an `UncheckedBlake2sp`, `NameEncoding` and `sanitized_path` dropped: a name is handed on as text and bytes and becomes a path only in the crate that writes it, and no caller takes the digest for a check made
- `rar-reader:src/packed.rs` -> `src/rar/packed.rs` -- the same reading of each stretch in turn; a stretch in no volume an `io::Error::other` rather than `InvalidData`, and an empty buffer read through the same path rather than answered first: the reader made every stretch from a volume it holds, so the case is a fault of the crate's, not of the data
- `rar-reader:src/bits.rs` -> `src/rar/bits.rs` -- the same reader, with `take_byte`, a count of the bytes fetched, and its failure handed over once through `failure` rather than a public field: a byte is answered without a cast at each caller, a solid stream's progress is the bytes read of its source, and a field is no interface of the crate's
- `rar-reader:src/sfx.rs` -> `src/rar/signature.rs` -- the search's bound the constant `SEARCHED` rather than `Limits::sfx_search`, the window read whole with room past it and each candidate's header, of at most 4,096 bytes, checked in the bytes read; `at` added: the bound is no caller's setting (decision 0339), and a candidate's check reads nothing more of the source
- `rar-reader:src/time.rs` -> `src/rar/time.rs` -- `DateTime` as `Time`, an instant of jiff's for RAR 5 and a civil date and time of jiff's for RAR 4, rar-reader's count of days, its `Display`, `unix_seconds` and `#[non_exhaustive]` dropped and every narrowing a checked conversion: nothing of atomos prints a RAR time or asks its seconds from it, and the workspace's lints refuse an unchecked cast
- `rar-reader:src/volume.rs` -> `src/rar/volume.rs` -- `volume_path` as `volume_name`, a file name's bytes in and out rather than a `Path`: no path is made here (decision 0339 item 3)
- `rar-reader:src/rar4/mod.rs` -> `src/rar/rar4/mod.rs` -- the decoder private behind `decode`, its window, model and filters counted against `Limits::memory` before they are allocated, the window kept across PPMd blocks that ask for a larger model, no byte decoded past the entry's size, and the unreachable defensive branches removed: every bound is the caller's, RAR keeps the window so where libarchive loses the bytes not handed on (decision 0339 item 6), and every line kept is reached by a test; not-forwarded: waits for the owner
- `rar-reader:src/rar4/header.rs` -> `src/rar/rar4/header.rs` -- each header read whole and held to its CRC, `Limits::name_bytes` and `Limits::metadata_bytes` before a field is used, a link's target bounded by `name_bytes` rather than a mebibyte, a name in no recorded encoding read as code page 437 for every system, an entry its volume cuts off listed by the bytes held and a service block cut so refused: a bound is the caller's (decision 0339), two names stay two names, and a cut block must not end the listing unseen
- `rar-reader:src/rar4/huffman.rs` -> `src/rar/rar4/huffman.rs` -- the tree a `Node` enum and the table of `Lookup`s rather than integers with libarchive's sentinels -1 and -2, a code that is no prefix code refused as `Error::Malformed`; the table still made when the code is first read: a node's type says what it is, and the refusal says what was wrong
- `rar-reader:src/rar4/filters.rs` -> `src/rar/rar4/filters.rs` -- the filters waiting bounded by 8,192 and the programs by 1,024, the machine's memory counted against `Limits::memory`, and the audio filter's state a type of its own (`Audio`): every allocation is bounded before it is made, where libarchive bounds none here
- `rar-reader:src/rar5/mod.rs` -> `src/rar/rar5/mod.rs` -- a solid stream's window grown with its history and never shrunk, a table checked before it is built (libarchive `v3.8.12`, `## Changes taken`), the window held to `Limits::memory` with what the decoder holds beside it, only the written part of a reused window zeroed, and a decoder that stands still stopped (`Stall`): rar-reader refused a solid dictionary that changed, a bound is the caller's, and a decoder makes progress or ends; not-forwarded: waits for the owner
- `rar-reader:src/rar5/header.rs` -> `src/rar/rar5/header.rs` -- each header read whole, every field and record read inside its own size through `Fields`, checksums keyed by the password not handed on, and a name's and a link target's bytes held to `Limits::name_bytes`: no field may reach past its structure, the bound is the caller's (decision 0339 item 6), and a keyed checksum is no checksum of the data
- `rar-reader:src/ppmd7.rs` -> `src/ppmd.rs` -- a module of the crate rather than of `rar`, the model's memory read and written through checked accessors that mark the model broken rather than panic, its loops bounded, and its allocator's and model's steps split into named functions with unit tests of their own: 7z's PPMd is the same model, hostile data must end in an error, and every line kept is reached by a test; not-forwarded: waits for the owner
- `rar-reader:src/fuzz_internals.rs` -> `src/rar/harness.rs` -- the ways in renamed `decode_*`, each answering what it decoded, `packed_streams` dropped, behind the feature `harness`, which no build root of the main workspace turns on (`fuzzing-only`, C-CRYPTO-3): a `read_*` fuzz target feeds a `read` (§5d rule 17), a target holds the decoder to what it was asked, and the fuzz targets reach the decoders past the headers' CRCs without a program reaching them
- `libarchive:libarchive/archive_read_support_format_rar.c` -> `src/rar/bits.rs` -- its bit stream reader (`rar_br_*`) in Rust, by way of rar-reader: a 64-bit cache refilled from a chunk read ahead rather than from libarchive's read-ahead buffer, as the crate reads from a `Read`
- `libarchive:libarchive/archive_read_support_format_rar.c` -> `src/rar/rar4/mod.rs` -- `read_data_compressed`, `parse_codes`, `expand`, the LZSS window's functions, `read_filter` and the PPMd glue (`ppmd_read`) in Rust, by way of rar-reader: memory counted before it is allocated, the window kept across PPMd blocks, no byte past the entry's size, as `rar-reader:src/rar4/mod.rs`'s line says why
- `libarchive:libarchive/archive_read_support_format_rar.c` -> `src/rar/rar4/header.rs` -- `archive_read_format_rar_read_header`, `read_header`, `read_exttime` and `read_symlink_stored` in Rust, by way of rar-reader: each header read whole into a bounded buffer and held to its CRC before a field is used, a cut service block refused: no field is believed before its header is checked
- `libarchive:libarchive/archive_read_support_format_rar.c` -> `src/rar/rar4/huffman.rs` -- `create_code`, `add_value`, `new_node`, `make_table`, `make_table_recurse` and `read_next_symbol` in Rust, by way of rar-reader: typed nodes in place of the sentinels -1 and -2, the lazy table kept, so that a code never read is never held to being complete
- `libarchive:libarchive/archive_read_support_format_rar.c` -> `src/rar/rar4/filters.rs` -- `parse_filter`, `create_filter`, `run_filters`, `compile_program`, `membr_*`, `execute_filter` and `execute_filter_delta`, `_e8`, `_rgb` and `_audio` in Rust, by way of rar-reader: no program run, the five standard filters known by libarchive's fingerprints, the filters and programs bounded, which libarchive leaves unbounded; not-forwarded: waits for the owner
- `libarchive:libarchive/archive_read_support_format_rar.c` -> `src/rar/signature.rs` -- `skip_sfx`'s search, after an `MZ` or ELF header at every sixteenth byte, in Rust by way of rar-reader: the first signature whose header holds to its CRC taken, within the constant `SEARCHED`, as libarchive's own bound is its read-ahead
- `libarchive:libarchive/archive_read_support_format_rar5.c` -> `src/rar/signature.rs` -- `try_skip_sfx`'s search for RAR 5, in Rust by way of rar-reader: the same search as RAR 4's, the candidate's header held to its CRC-32
- `libarchive:libarchive/archive_read_support_format_rar5.c` -> `src/rar/rar5/mod.rs` -- the decompression functions (`init_unpack`, `create_decode_tables`, `decode_number`, `parse_tables`, `parse_block_header`, `parse_filter_data`, `parse_filter`, `decode_code_length`, `copy_string`, `do_uncompress_block`, `process_block`, `apply_filters`, `run_filter`, the delta, E8/E9 and ARM filters, `push_data` and `do_uncompress_file`) in Rust, by way of rar-reader, at `v3.8.12`: the window held to `Limits::memory` with what the decoder holds beside it, and a decoder that stands still stopped: a bound is the caller's (decision 0339 item 6), and a decoder makes progress or ends
- `libarchive:libarchive/archive_read_support_format_rar5.c` -> `src/rar/rar5/header.rs` -- `process_base_block`, `process_head_main`, `process_head_file` and the file extra records' parsers in Rust, by way of rar-reader and checked against RARLAB's RAR 5.0 format note: each header and each extra record read inside its own size where libarchive reads fields from the stream, a dictionary over 64 MiB not refused but held to `Limits::memory`, and the archive refused where libarchive skips an entry whose record is too short: no field may reach past its structure, and a bound is the caller's (decision 0339 item 6)
- `libarchive:libarchive/archive_ppmd7.c` -> `src/ppmd.rs` -- Igor Pavlov's PPMd variant H and the range decoder RAR uses (`PpmdRAR_RangeDec`), in Rust by way of rar-reader: the model in one byte array addressed by 32-bit offsets, as the C code built for 64-bit targets, every access checked and a broken model refused: hostile data must end in an error, never outside the model's memory
- `libarchive:libarchive/archive_ppmd7_private.h` -> `src/ppmd.rs` -- the model's and the range decoder's types (`CPpmd7`, `CPpmd7z_RangeDec`) and `PPMD7_MAX_ORDER`, in Rust by way of rar-reader: one struct over a byte array in place of C's pointers, so that every access is checked
- `libarchive:libarchive/archive_ppmd_private.h` -> `src/ppmd.rs` -- PPMd's shared constants and `CPpmd_See`, in Rust by way of rar-reader: the constants named by what they are, the SEE context a struct of its own
- own -> `src/ar.rs` -- GNU `ar`, the container of a Debian package and a static library
- own -> `src/code_page.rs` -- IBM code page 437, which ZIP's and RAR's names share
- own -> `src/lib.rs`
- own -> `src/sevenz/bcj2.rs` -- ported from the LZMA SDK 9.20's public-domain `C/Bcj2.c` (`## Licence`)
- own -> `src/sevenz/folder.rs`
- own -> `src/sevenz/harness.rs`
- own -> `src/sevenz/header.rs`
- own -> `src/sevenz/mod.rs`
- own -> `src/sevenz/ppmd.rs`
- own -> `src/sevenz/tests.rs`
- own -> `src/tar/header.rs`
- own -> `src/tar/mod.rs`
- own -> `src/tar/pax.rs`
- own -> `src/tar/sparse.rs`
- own -> `src/zip/data.rs`
- own -> `src/zip/mod.rs`
- own -> `src/zip/names.rs`
