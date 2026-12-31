# Attribution

| Upstream | Source | Version | Follows | Licence |
| --- | --- | --- | --- | --- |
| fish-shell | git+https://github.com/fish-shell/fish-shell | 4.10.0 | 4.10.0 | GPL-2.0-only AND LGPL-2.0-or-later AND MIT AND PSF-2.0 |

This crate is adopted code: fish's `crates/color`, part of fish 4.10.0 (released 2026-12-21; the release tarball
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
Shell keeps fish's licence). It links of atomos's crates, through
atomos-aosh-widestring, only its shared parts, each offered under MIT
beside Apache-2.0 (D-20261223-0532 as D-20261230-0011-4 amends it), and
nothing of atomos links it. Every file atomos changed carries, as section
2(a) of that licence asks, a notice that it was changed and the date; the
list below marks each changed file.

## What atomos changed

It is fish 4.10.0's `color` crate under atomos's name, `atomos-aosh-colour`, its items named by
atomos's rules (C-NAMES-1), each renamed item in `## Names`; its panics
made answers (§6); and what else changed, each file's line in `## Files` says.

## Changes taken

None.

## Upstream tests

- `fish-shell:crates/color/src/lib.rs` -> `src/lib.rs` -- its unit tests, kept beside the code they test; a renamed one in `## Names`
- `fish-shell` documentation examples: 0 -- upstream has none in these files

## Names

- `fish-shell:crates/color/src/lib.rs` `Color24` -> `src/lib.rs` `Colour24`
- `fish-shell:crates/color/src/lib.rs` `Color::Named::idx` -> `src/lib.rs` `Colour::Named::index`
- `fish-shell:crates/color/src/lib.rs` `Color::is_grayscale` -> `src/lib.rs` `Colour::is_greyscale`
- `fish-shell:crates/color/src/lib.rs` `Color::to_color24` -> `src/lib.rs` `Colour::rgb`
- `fish-shell:crates/color/src/lib.rs` `Color::to_name_index` -> `src/lib.rs` `Colour::name_index`
- `fish-shell:crates/color/src/lib.rs` `Color::to_term256_index` -> `src/lib.rs` `Colour::palette256_index`
- `fish-shell:crates/color/src/lib.rs` `Color` -> `src/lib.rs` `Colour`
- `fish-shell:crates/color/src/lib.rs` `NAMED_COLORS` -> `src/lib.rs` `NAMED_COLOURS`
- `fish-shell:crates/color/src/lib.rs` `NamedColor::idx` -> `src/lib.rs` `NamedColour::index`
- `fish-shell:crates/color/src/lib.rs` `NamedColor` -> `src/lib.rs` `NamedColour`
- `fish-shell:crates/color/src/lib.rs` `convert_color` -> `src/lib.rs` `nearest_entry`
- `fish-shell:crates/color/src/lib.rs` `invalid_hash_combinations` -> `src/lib.rs` `a_word_of_another_length_or_with_no_hexadecimal_digit_is_no_rgb_colour`
- `fish-shell:crates/color/src/lib.rs` `invalid_hex_character` -> `src/lib.rs` `a_word_of_another_length_or_with_no_hexadecimal_digit_is_no_rgb_colour`
- `fish-shell:crates/color/src/lib.rs` `invalid_hex_length` -> `src/lib.rs` `a_word_of_another_length_or_with_no_hexadecimal_digit_is_no_rgb_colour`
- `fish-shell:crates/color/src/lib.rs` `parse_long_hex_with_hash` -> `src/lib.rs` `a_hexadecimal_word_of_three_or_six_digits_is_an_rgb_colour`
- `fish-shell:crates/color/src/lib.rs` `parse_long_hex_without_hash` -> `src/lib.rs` `a_hexadecimal_word_of_three_or_six_digits_is_an_rgb_colour`
- `fish-shell:crates/color/src/lib.rs` `parse_rgb` -> `src/lib.rs` `a_hexadecimal_word_of_three_or_six_digits_is_an_rgb_colour`
- `fish-shell:crates/color/src/lib.rs` `parse_short_hex_with_hash` -> `src/lib.rs` `a_hexadecimal_word_of_three_or_six_digits_is_an_rgb_colour`
- `fish-shell:crates/color/src/lib.rs` `parse_short_hex_without_hash` -> `src/lib.rs` `a_hexadecimal_word_of_three_or_six_digits_is_an_rgb_colour`
- `fish-shell:crates/color/src/lib.rs` `parse` -> `src/lib.rs` `rgb_words_and_named_colours_are_read_in_any_case`
- `fish-shell:crates/color/src/lib.rs` `term16_color_for_rgb` -> `src/lib.rs` `TERM16_COLOURS`
- `fish-shell:crates/color/src/lib.rs` `term256_color_for_rgb` -> `src/lib.rs` `TERM256_COLOURS`
- `fish-shell:crates/color/src/lib.rs` `test_term16_color_for_rgb` -> `src/lib.rs` `every_grey_has_a_nearest_entry_of_either_palette`

## Not taken

None.

## Files

- `fish-shell:crates/color/src/lib.rs` -> `src/lib.rs` -- `#![forbid(unsafe_code)]` at its root, as a crate with no `unsafe` carries it (C-UNSAFE-1); its items renamed and documented, with a documentation example; a colour's sixteen-colour index, 256-colour index and 24 bits answered as `Option` for the colours that have them instead of a panic for the others; the nearest palette entry found by a loop with no `expect` or `unwrap`, its two palettes constants checked at compile time; its tests merged by the sentence each proves, beside new tests of the palettes' nearest entries, of each kind's answers, of the greys and of every named colour: names follow atomos's naming rules (C-NAMES-1, British spelling), there is no `unwrap` or `expect` and no panic outside tests (§6), and tests are named by what they show
