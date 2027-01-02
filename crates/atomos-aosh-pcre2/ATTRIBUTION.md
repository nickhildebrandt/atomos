# Attribution

| Upstream | Source | Version | Follows | Licence |
| --- | --- | --- | --- | --- |
| rust-pcre2 | git+https://github.com/fish-shell/rust-pcre2 | 0.2.9-utf32 | 85b7afba1a9d9bd445779800e5bcafeb732e4421 | Unlicense OR MIT |

This crate is adopted code: fish's fork of Andrew Gallant's `pcre2`
binding, `rust-pcre2` at tag `0.2.9-utf32` (commit
`85b7afba1a9d9bd445779800e5bcafeb732e4421`), which adds matching on
UTF-32 text, the code unit the Shell holds its text in. No release of the
binding on crates.io matches UTF-32 text (`pcre2` 0.2.11 and `pcre2-sys`
0.2.10 have no such API), so the fork is taken in rather than depended on
(CONTRIBUTING §5d rule 47: no Git dependency, no fork). Its `pcre2-sys`
part is the module `sys`. PCRE2 itself is linked dynamically, the base
line's `libpcre2-32` (CONTRIBUTING §3, decision 0300); the bundled C
sources of PCRE2 and the 8-bit API are not taken.

## Licence

This crate is conveyed under the GNU General Public License, version 2
only (`GPL-2.0-only`), as part of the atomos Shell (D-20261223-0426), whose
`atomos-aosh` crate keeps fish's `COPYING` and licence text. It links
nothing of atomos, whose own licence, Apache-2.0, cannot be joined with it
(D-20261223-0532), and nothing of atomos links it. Every file atomos
changed carries a notice that it was changed and the date; the list below
marks each changed file.

### Its own licence

The binding is dual-licensed under the Unlicense and the MIT licence
("You may use this code under the terms of either license", its `COPYING`);
its `LICENSE-MIT`, `UNLICENSE` and `COPYING` are kept word for word beside
this file ("Copyright (c) 2017 Andrew Gallant"). atomos takes it under the
MIT licence and conveys it as part of the atomos Shell under GPL-2.0-only,
which MIT permits, the notice travelling with it.

## What atomos changed

It is fish's fork of rust-pcre2 under atomos's name: the 32-bit library
alone, which the Shell's regular expressions use; its `bytes` module and its
8- and 16-bit declarations are not taken; `pcre2-sys`'s binding is a module
of the crate; and what else changed, each file's line in `## Files` says.

## Changes taken

None.

## Upstream tests

- `rust-pcre2:pcre2-sys/src/tests.rs` -> `src/sys/tests.rs` -- its unit tests, kept beside the code they test; a renamed one in `## Names`
- `rust-pcre2:src/pool.rs` -> `src/pool.rs` -- its unit tests, kept beside the code they test, each renamed in `## Names` but a test's inner `assert_oitbits` (now `shared_and_unwind_safe`, a function inside the test, which `## Names` does not list)
- `rust-pcre2:src/utf32.rs` -> `src/utf32.rs` -- its unit tests, kept beside the code they test, each renamed in `## Names` with the helpers `b` and `cap_iter_tuples`; four tests of atomos's added beside them
- `rust-pcre2` documentation examples: 7 -- kept in the files that carry them, matched on UTF-32 text rather than through the `bytes` module, which is not taken, and each asserting what it shows

## Names

- `rust-pcre2:src/error.rs` `ErrorKind::JIT` -> `src/error.rs` `ErrorKind::Jit`
- `rust-pcre2:src/pool.rs` `Pool::owner_val` -> `src/pool.rs` `Pool::owner_value`
- `rust-pcre2:src/pool.rs` `PoolGuard::put_imp` -> `src/pool.rs` `PoolGuard::put_back`
- `rust-pcre2:src/pool.rs` `oibits` -> `src/pool.rs` `a_pool_of_send_values_is_shared_between_threads_and_unwind_safe`
- `rust-pcre2:src/pool.rs` `thread_owner_distinct` -> `src/pool.rs` `the_owner_asking_twice_is_given_two_distinct_values`
- `rust-pcre2:src/pool.rs` `thread_owner_optimization` -> `src/pool.rs` `the_owning_thread_keeps_its_value_apart_from_other_threads`
- `rust-pcre2:src/pool.rs` `thread_owner_send_drop` -> `src/pool.rs` `a_guard_dropped_on_another_thread_leaves_the_pool_with_its_owner`
- `rust-pcre2:src/pool.rs` `thread_owner_sync` -> `src/pool.rs` `two_guards_held_by_the_owner_are_changed_from_two_threads_apart`
- `rust-pcre2:src/regex_impl.rs` `CaptureMatches::re` -> `src/regex_impl.rs` `CaptureMatches::regex`
- `rust-pcre2:src/regex_impl.rs` `Captures::idx` -> `src/regex_impl.rs` `Captures::indices`
- `rust-pcre2:src/regex_impl.rs` `Captures::locs` -> `src/regex_impl.rs` `Captures::locations`
- `rust-pcre2:src/regex_impl.rs` `Config::match_config` -> `src/regex_impl.rs` `Config::matching`
- `rust-pcre2:src/regex_impl.rs` `JITChoice` -> `src/regex_impl.rs` `JitChoice`
- `rust-pcre2:src/regex_impl.rs` `Matches::re` -> `src/regex_impl.rs` `Matches::regex`
- `rust-pcre2:src/regex_impl.rs` `Regex::capture_names_idx` -> `src/regex_impl.rs` `Regex::capture_indices`
- `rust-pcre2:src/regex_impl.rs` `Regex::get_capture_names_idxs` -> `src/regex_impl.rs` `Regex::capture_indices`
- `rust-pcre2:src/regex_impl.rs` `Regex::replace_impl` -> `src/regex_impl.rs` `Regex::substitute_matches`
- `rust-pcre2:src/regex_impl.rs` `RegexBuilder::_phantom` -> `src/regex_impl.rs` `RegexBuilder::width`
- `rust-pcre2:src/utf32.rs` `b` -> `src/utf32.rs` `chars`
- `rust-pcre2:src/utf32.rs` `cap_iter_tuples` -> `src/utf32.rs` `captures_iter_tuples`
- `rust-pcre2:src/utf32.rs` `capture_names` -> `src/utf32.rs` `capture_names_are_listed_by_group_and_indexed_by_name`
- `rust-pcre2:src/utf32.rs` `captures_get` -> `src/utf32.rs` `a_group_that_did_not_take_part_in_the_match_is_none`
- `rust-pcre2:src/utf32.rs` `captures_iter_empty` -> `src/utf32.rs` `empty_captures_are_found_once_at_each_line_start`
- `rust-pcre2:src/utf32.rs` `caseless` -> `src/utf32.rs` `caseless_matching_folds_ascii_and_unicode_case`
- `rust-pcre2:src/utf32.rs` `crlf` -> `src/utf32.rs` `crlf_mode_ends_a_line_before_a_carriage_return`
- `rust-pcre2:src/utf32.rs` `dotall` -> `src/utf32.rs` `dotall_mode_lets_the_dot_match_a_newline`
- `rust-pcre2:src/utf32.rs` `extended` -> `src/utf32.rs` `extended_mode_ignores_whitespace_in_the_pattern`
- `rust-pcre2:src/utf32.rs` `find_iter_empty` -> `src/utf32.rs` `empty_matches_are_found_once_at_each_line_start`
- `rust-pcre2:src/utf32.rs` `find_utf_emoji_as_chars` -> `src/utf32.rs` `characters_beyond_the_basic_plane_are_matched_whole`
- `rust-pcre2:src/utf32.rs` `fmt_debug_works` -> `src/utf32.rs` `a_match_shows_its_bounds_in_its_debug_form`
- `rust-pcre2:src/utf32.rs` `jit4lyfe` -> `src/utf32.rs` `a_required_jit_compiles_where_the_library_has_one_and_is_refused_elsewhere`
- `rust-pcre2:src/utf32.rs` `jit_if_available` -> `src/utf32.rs` `an_optional_jit_matches_whether_or_not_the_library_has_one`
- `rust-pcre2:src/utf32.rs` `jit_test_lazy_alloc_subject` -> `src/utf32.rs` `the_jit_matches_an_empty_subject_without_reading_it`
- `rust-pcre2:src/utf32.rs` `max_jit_stack_size_does_something` -> `src/utf32.rs` `a_jit_stack_too_small_is_refused_and_a_larger_one_matches`
- `rust-pcre2:src/utf32.rs` `multi_line` -> `src/utf32.rs` `multi_line_mode_anchors_at_every_line`
- `rust-pcre2:src/utf32.rs` `replace_empty_string` -> `src/utf32.rs` `an_empty_pattern_inserts_the_replacement_at_the_start`
- `rust-pcre2:src/utf32.rs` `replace_empty_with_empty` -> `src/utf32.rs` `an_empty_pattern_and_replacement_leave_an_empty_subject_empty`
- `rust-pcre2:src/utf32.rs` `replace_first_occurrence` -> `src/utf32.rs` `replace_changes_the_first_match_alone`
- `rust-pcre2:src/utf32.rs` `replace_long_string_all_disappearing` -> `src/utf32.rs` `an_empty_replacement_of_every_match_leaves_nothing`
- `rust-pcre2:src/utf32.rs` `replace_long_string_all_elongating` -> `src/utf32.rs` `a_longer_replacement_of_every_match_doubles_a_long_subject`
- `rust-pcre2:src/utf32.rs` `replace_long_string_all` -> `src/utf32.rs` `replace_all_in_a_long_subject_outgrows_the_first_buffer`
- `rust-pcre2:src/utf32.rs` `replace_long_string` -> `src/utf32.rs` `a_replacement_in_a_long_subject_changes_its_first_match_alone`
- `rust-pcre2:src/utf32.rs` `replace_multiple_occurrences` -> `src/utf32.rs` `replace_all_changes_every_match`
- `rust-pcre2:src/utf32.rs` `replace_no_match` -> `src/utf32.rs` `a_replacement_without_a_match_returns_the_subject_itself`
- `rust-pcre2:src/utf32.rs` `replace_with_replacement` -> `src/utf32.rs` `a_replacement_puts_its_text_where_the_match_was`
- `rust-pcre2:src/utf32.rs` `replace` -> `src/utf32.rs` `replacing_a_match_gives_a_new_string`
- `rust-pcre2:src/utf32.rs` `ucp` -> `src/utf32.rs` `unicode_properties_make_a_greek_letter_a_word_character`
- `rust-pcre2:src/utf32.rs` `utf_with_invalid_data` -> `src/utf32.rs` `a_character_beyond_ascii_matches_the_dot_with_or_without_utf`
- `rust-pcre2:src/utf32.rs` `utf` -> `src/utf32.rs` `utf_mode_matches_one_code_unit_per_character`

## Not taken

What of its upstream the crates of the atomos Shell did not take, a unit
each, and why (CONTRIBUTING §5d rule 47; the units are
`ci/adopted/rust-pcre2.units`).

- `rust-pcre2:Cargo.toml` -- fish's manifest; the crates' manifests are atomos's
- `rust-pcre2:README.md` -- the binding's introduction
- `rust-pcre2:pcre2-sys/.gitignore` -- Git's ignore list
- `rust-pcre2:pcre2-sys/COPYING` -- the same text as the kept COPYING
- `rust-pcre2:pcre2-sys/Cargo.toml` -- the -sys crate's manifest; the binding is a module of this crate
- `rust-pcre2:pcre2-sys/LICENSE-MIT` -- the same text as the kept LICENSE-MIT
- `rust-pcre2:pcre2-sys/README.md` -- the -sys crate's introduction
- `rust-pcre2:pcre2-sys/UNLICENSE` -- the same text as the kept UNLICENSE
- `rust-pcre2:pcre2-sys/generate-bindings` -- a shell script that ran bindgen; the bindings are kept as generated
- `rust-pcre2:pcre2-sys/update-pcre2` -- a shell script that copied PCRE2's C sources in
- `rust-pcre2:pcre2-sys/upstream/` -- PCRE2's C sources; PCRE2 is linked dynamically, the base line's (CONTRIBUTING §3)
- `rust-pcre2:rustfmt.toml` -- the binding's formatting settings; atomos's rustfmt applies

## Files

- `rust-pcre2:COPYING` -> `COPYING` -- unchanged, digest `e8e010edc29075f5e1be3e4d4b9113c65e2d189e37ad52b68b49be8d361d1228`
- `rust-pcre2:LICENSE-MIT` -> `LICENSE-MIT` -- unchanged, digest `8207de9b092b8117e075180993b64206b80b4790de501bbfd9bf954f9f2e5aca`
- `rust-pcre2:UNLICENSE` -> `UNLICENSE` -- unchanged, digest `d0bf49b69d60e1c32b3c1f9c054c2074b2d5311c7dd4fa62a24de6fe9bafcd53`
- `rust-pcre2:pcre2-sys/build.rs` -> `build.rs` -- the static build from bundled sources, its options and the 8-bit library cut, the base line's libpcre2-32 found by pkg-config alone: PCRE2 is linked dynamically and never built from bundled sources (CONTRIBUTING §3, decision 0300), and the Shell matches its text in 32-bit code units
- `rust-pcre2:pcre2-sys/src/bindings.rs` -> `src/sys/bindings.rs` -- unchanged but for format
- `rust-pcre2:pcre2-sys/src/lib.rs` -> `src/sys/mod.rs` -- unchanged but for names
- `rust-pcre2:pcre2-sys/src/tests.rs` -> `src/sys/tests.rs` -- the test moved from the 8-bit to the 32-bit library, its pattern and subject as UTF-32 code units: the 32-bit library is the one linked
- `rust-pcre2:src/error.rs` -> `src/error.rs` -- the error message read through the 32-bit library and decoded with a replacement character in place of `expect`, a code the library does not know said by its number in place of a panic, the deprecated `description` and the `#[non_exhaustive]` mark cut, the kind returned by value and compared (`Copy`, `PartialEq`, `Eq`), and its names atomos's: the 32-bit library is the one linked, there is no `expect` or panic outside tests, and every match on the kind is the workspace's own (CONTRIBUTING §5d rule 26)
- `rust-pcre2:src/ffi.rs` -> `src/ffi.rs` -- the 8-bit code unit's `CodeUnitWidth8` and `name_table_entry_8` cut: the Shell matches UTF-32 text alone, so only the 32-bit library is linked
- `rust-pcre2:src/lib.rs` -> `src/lib.rs` -- the `bytes` module and the `utf32` feature's gate cut and the `pcre2-sys` binding taken in as the `sys` module: the Shell matches UTF-32 text alone, so only the 32-bit code unit is built and linked
- `rust-pcre2:src/pool.rs` -> `src/pool.rs` -- its guard visible to the crate alone, its debug form saying it leaves the constructor out, an `assert!` for its `panic!`, and its names and its tests' names atomos's: the workspace's lints and rules of names
- `rust-pcre2:src/regex_impl.rs` -> `src/regex_impl.rs` -- the debug log of a failed JIT compilation cut, a refused newline option and the groups' count returned or read from the names rather than by `expect`, the deprecated no-op `disable_utf_check` cut, its examples matched on UTF-32 text, its names atomos's, and a substitution's output that names no character, which an extended replacement's `\x{...}` writes in non-UTF mode, refused as PCRE2's UTF-32 error rather than by a panic: the crate drops the `log` dependency and without the JIT the interpreter matches the same, there is no `expect` outside tests and no panic on PCRE2's output, and the `bytes` module the examples used is not taken; not-forwarded: waits for the owner
- `rust-pcre2:src/utf32.rs` -> `src/utf32.rs` -- its tests' names atomos's, their texts' characters beyond ASCII written as escapes, and tests of a substitution that names no character, of the groups' count, locations and debug forms and of a lone carriage return added: the rules of test names and of ASCII in code, and the mends of `src/regex_impl.rs`
