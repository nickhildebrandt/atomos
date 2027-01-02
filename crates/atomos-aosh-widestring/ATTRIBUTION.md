# Attribution

| Upstream | Source | Version | Follows | Licence |
| --- | --- | --- | --- | --- |
| fish-shell | git+https://github.com/fish-shell/fish-shell | 4.10.0 | 4.10.0 | GPL-2.0-only AND LGPL-2.0-or-later AND MIT AND PSF-2.0 |

This crate is adopted code: fish's `crates/widestring`, part of fish 4.10.0 (released 2026-12-21; the release tarball
`https://github.com/fish-shell/fish-shell/releases/download/4.10.0/fish-4.10.0.tar.xz`,
SHA-256 `bb9e3147840f6160f0e45c495981ae78409e699df1f99df81f93f0b408482e98`),
"Copyright (C) 2005-2009 Axel Liljencrantz, Copyright (C) 2009- fish-shell
contributors", a
sub-crate of the atomos Shell (`atomos-aosh`), whose `ATTRIBUTION.md` says
what of fish was taken and cut, and why.

## Licence

fish is free software. Its `COPYING`, kept word for word in the
`atomos-aosh` crate, says: "Most of fish is licensed under the GNU General
Public License version 2, and you can redistribute it and/or modify it
under the terms of the GNU GPL as published by the Free Software
Foundation. fish also includes software licensed under the Python Software
Foundation License version 2, the MIT license, and the GNU Library General
Public License version 2." Its full licensing information,
`doc_src/license.rst`, is kept word for word beside it, with the text of the
GNU General Public License, version 2.

This crate is conveyed under the GNU General Public License, version 2
only (`GPL-2.0-only`), as fish is (decision D-20261223-0426: the atomos
Shell keeps fish's licence). It links of atomos's crates only its shared
parts, each offered under MIT beside Apache-2.0 (D-20261223-0532 as
D-20261230-0011-4 amends it), and nothing of atomos links it. Every file
atomos changed carries, as section 2(a) of that licence asks, a notice
that it was changed and the date; the list below marks each changed file.

## What atomos changed

It is fish 4.10.0's `widestring` crate under atomos's name, its items named by
atomos's rules (C-NAMES-1), each renamed item in `## Names`; its errors
typed (§6); and what else changed, each file's line in `## Files` says.

## Changes taken

- `fish-shell` issue 1894 -> `src/lib.rs` -- a literal byte encoded in one UTF-32 character for echo's raw bytes

## Upstream tests

- `fish-shell:crates/widestring/src/lib.rs` -> `src/lib.rs` -- its unit tests, kept beside the code they test; a renamed one in `## Names`
- `fish-shell:crates/widestring/src/word_char.rs` -> `src/word_char.rs` -- its unit tests, kept beside the code they test; a renamed one in `## Names`
- `fish-shell` documentation examples: 1 -- kept in the files that carry them

## Names

- `fish-shell:crates/widestring/src/lib.rs` `find_none_case_mismatch` -> `src/lib.rs` `a_needle_is_found_at_the_first_index_where_its_chars_stand`
- `fish-shell:crates/widestring/src/lib.rs` `find_none_larger` -> `src/lib.rs` `a_needle_is_found_at_the_first_index_where_its_chars_stand`
- `fish-shell:crates/widestring/src/lib.rs` `find_none` -> `src/lib.rs` `a_needle_is_found_at_the_first_index_where_its_chars_stand`
- `fish-shell:crates/widestring/src/lib.rs` `find_one` -> `src/lib.rs` `a_needle_is_found_at_the_first_index_where_its_chars_stand`
- `fish-shell:crates/widestring/src/lib.rs` `find_prefix` -> `src/lib.rs` `a_needle_is_found_at_the_first_index_where_its_chars_stand`
- `fish-shell:crates/widestring/src/lib.rs` `find_suffix` -> `src/lib.rs` `a_needle_is_found_at_the_first_index_where_its_chars_stand`
- `fish-shell:crates/widestring/src/lib.rs` `test_find_char` -> `src/lib.rs` `a_char_is_found_at_its_first_index`
- `fish-shell:crates/widestring/src/lib.rs` `test_prefix` -> `src/lib.rs` `a_text_starts_with_each_of_its_prefixes_of_any_kind`
- `fish-shell:crates/widestring/src/lib.rs` `test_split` -> `src/lib.rs` `a_text_splits_on_a_char_into_every_piece_between`
- `fish-shell:crates/widestring/src/lib.rs` `test_suffix` -> `src/lib.rs` `a_text_ends_with_each_of_its_suffixes_of_any_kind`
- `fish-shell:crates/widestring/src/lib.rs` `test_to_wstring` -> `src/lib.rs` `an_integer_is_written_as_its_decimal_digits_and_sign`
- `fish-shell:crates/widestring/src/lib.rs` `test_trim_matches` -> `src/lib.rs` `a_char_is_trimmed_from_both_ends_alone`
- `fish-shell:crates/widestring/src/word_char.rs` `test_blank` -> `src/word_char.rs` `spaces_tabs_nul_and_the_ideographic_space_are_blank`
- `fish-shell:crates/widestring/src/word_char.rs` `test_cjk` -> `src/word_char.rs` `cjk_ideographs_are_a_class_of_their_own`
- `fish-shell:crates/widestring/src/word_char.rs` `test_emoji` -> `src/word_char.rs` `emoji_are_a_class_of_their_own`
- `fish-shell:crates/widestring/src/word_char.rs` `test_hangul` -> `src/word_char.rs` `hangul_syllables_are_a_class_of_their_own`
- `fish-shell:crates/widestring/src/word_char.rs` `test_japanese` -> `src/word_char.rs` `hiragana_and_katakana_are_classes_of_their_own`
- `fish-shell:crates/widestring/src/word_char.rs` `test_punctuation` -> `src/word_char.rs` `punctuation_and_the_underscore_are_punctuation`
- `fish-shell:crates/widestring/src/word_char.rs` `test_special` -> `src/word_char.rs` `superscripts_subscripts_and_braille_are_classes_of_their_own`
- `fish-shell:crates/widestring/src/word_char.rs` `test_word` -> `src/word_char.rs` `letters_and_digits_are_word_characters`

## Not taken

None.

## Files

- `fish-shell:crates/widestring/src/lib.rs` -> `src/lib.rs` -- property tests of the decoder's two directions and of bytes written back added; its items documented and named by atomos's rules, a byte's character taken from a table made at compile time and a decoded byte read without a panic, an integer of 128 bits written whole (fish cut it to its low 64 bits), the backward decoder keeping a character it read ahead (fish dropped it), kept bytes that spell a character outside the private-use range left bytes instead of asserting the range (fish's backward reading panicked on them), a C string cut at an inner NUL made by the checked constructor instead of the unchecked one, text read from bytes by the standard library's chunks of valid UTF-8 instead of an unchecked conversion (no `unsafe`), the unused `charptr2wcstring` cut, a decoded text's columns measured by atomos-terminal-text's one width table instead of the `unicode-width` crate (decision 0441, the coordinator's ruling of 2026-12-29 18:41), each character's columns summed, so that a control character takes none, a flag of two regional indicators four and a sequence joined by ZERO WIDTH JOINERs its characters' sum, where `unicode-width` counted a control one and such a sequence two, the `prelude` module cut so that each item has its one public path at the root (§5d rule 11), the unused `ToCString`, `cstr2wcstring` and `ANY_SENTINEL` cut, and its tests named as the sentences they prove: atomos's rules (§5d rules 11, 13, 14; §6), three defects mended, and code no member calls cut (rule 47); not-forwarded: waits for the owner
- `fish-shell:crates/widestring/src/word_char.rs` -> `src/word_char.rs` -- a test of the class table's intervals, sorted and apart, added; its items documented, its non-ASCII characters written as escapes and its tests named as the sentences they prove: atomos's rules
