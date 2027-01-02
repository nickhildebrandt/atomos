# Attribution

| Upstream | Source | Version | Follows | Licence |
| --- | --- | --- | --- | --- |
| fish-shell | git+https://github.com/fish-shell/fish-shell | 4.10.0 | 4.10.0 | GPL-2.0-only AND LGPL-2.0-or-later AND MIT AND PSF-2.0 |

This crate is adopted code: fish's `crates/printf`, part of fish 4.10.0 (released 2026-12-21; the release tarball
`https://github.com/fish-shell/fish-shell/releases/download/4.10.0/fish-4.10.0.tar.xz`,
SHA-256 `bb9e3147840f6160f0e45c495981ae78409e699df1f99df81f93f0b408482e98`),
"Copyright (C) 2005-2009 Axel Liljencrantz, Copyright (C) 2009- fish-shell
contributors", a
sub-crate of the atomos Shell (`atomos-aosh`), whose `ATTRIBUTION.md` says
what of fish was taken and cut, and why.

## Licence

fish is free software. Its `COPYING` says: "Most of fish is licensed
under the GNU General Public License version 2, and you can redistribute it
and/or modify it under the terms of the GNU GPL as published by the Free
Software Foundation. fish also includes software licensed under the Python
Software Foundation License version 2, the MIT license, and the GNU Library
General Public License version 2." The text of the GNU General Public
License, version 2, is kept word for word in the repository's
`LICENSES/GPL-2.0-only.txt`.

This crate is conveyed under the GNU General Public License, version 2
only (`GPL-2.0-only`), as fish is (decision D-20261223-0426: the atomos
Shell keeps fish's licence). It links of atomos's crates only its shared
parts, each offered under MIT beside Apache-2.0 (D-20261223-0532 as
D-20261230-0011-4 amends it), and nothing of atomos links it. Every file
atomos changed carries, as section 2(a) of that licence asks, a notice
that it was changed and the date; the list below marks each changed file.

### Its own licence

Its own licence, kept in `LICENSE` beside this file, is the MIT licence of
the musl code it derives from; it is conveyed here as part of the atomos
Shell under GPL-2.0-only, which MIT permits, the notice travelling with it.

## What atomos changed

It is fish 4.10.0's `printf` crate under atomos's name, its items named by
atomos's rules (C-NAMES-1), each renamed item in `## Names`; its errors
typed (§6); and what else changed, each file's line in `## Files` says.

## Changes taken

None.

## Upstream tests

- `fish-shell:crates/printf/src/arg.rs` -> `src/arg.rs` -- its unit tests, kept beside the code they test; a renamed one in `## Names`
- `fish-shell:crates/printf/src/fmt_fp/tests.rs` -> `src/fmt_fp/tests.rs` -- its unit tests, kept beside the code they test; a renamed one in `## Names`
- `fish-shell:crates/printf/src/locale.rs` -> `src/locale.rs` -- its unit tests, kept beside the code they test; a renamed one in `## Names`
- `fish-shell:crates/printf/src/tests.rs` -> `src/tests.rs` -- its unit tests, kept beside the code they test; a renamed one in `## Names`
- `fish-shell` documentation examples: 3 -- kept in the files that carry them

## Names

- `fish-shell:crates/printf/src/arg.rs` `impl_to_arg_u` -> `src/arg.rs` `integer_to_arg`
- `fish-shell:crates/printf/src/arg.rs` `impl_to_arg` -> `src/arg.rs` `integer_to_arg`
- `fish-shell:crates/printf/src/arg.rs` `test_negative_to_arg` -> `src/arg.rs` `negative_integers_stay_negative_and_an_unsigned_beyond_i64_overflows`
- `fish-shell:crates/printf/src/arg.rs` `test_to_arg` -> `src/arg.rs` `each_value_becomes_the_argument_of_its_kind`
- `fish-shell:crates/printf/src/fmt_fp/mod.rs` `FormatParams::buf` -> `src/fmt_fp/mod.rs` `FormatParams::buffer`
- `fish-shell:crates/printf/src/fmt_fp/tests.rs` `test_digits_new` -> `src/fmt_fp/tests.rs` `a_decimal_holds_the_exact_digits_of_a_double_in_base_a_billion`
- `fish-shell:crates/printf/src/fmt_fp/tests.rs` `test_div_floor` -> `src/fmt_fp/tests.rs` `divmod_floor_rounds_the_quotient_towards_negative_infinity`
- `fish-shell:crates/printf/src/fmt_fp/tests.rs` `test_exponent` -> `src/fmt_fp/tests.rs` `the_decimal_exponent_counts_the_digits_before_the_point`
- `fish-shell:crates/printf/src/fmt_fp/tests.rs` `test_frexp` -> `src/fmt_fp/tests.rs` `frexp_splits_a_double_into_a_fraction_and_a_power_of_two`
- `fish-shell:crates/printf/src/fmt_fp/tests.rs` `test_log10u` -> `src/fmt_fp/tests.rs` `log10u_is_the_floor_of_the_decimal_logarithm`
- `fish-shell:crates/printf/src/fmt_fp/tests.rs` `test_shift_left` -> `src/fmt_fp/tests.rs` `a_shift_left_doubles_the_decimal_and_carries_into_new_digits`
- `fish-shell:crates/printf/src/fmt_fp/tests.rs` `test_shift_right_with_precision` -> `src/fmt_fp/tests.rs` `a_shift_right_keeps_no_more_digits_than_its_limit`
- `fish-shell:crates/printf/src/fmt_fp/tests.rs` `test_shift_right` -> `src/fmt_fp/tests.rs` `a_shift_right_halves_the_decimal_and_trims_leading_zeros`
- `fish-shell:crates/printf/src/locale.rs` `test_apply_grouping` -> `src/locale.rs` `digits_are_grouped_by_each_group_size_of_the_locale`
- `fish-shell:crates/printf/src/locale.rs` `test_thousands_grouping_length_panics_if_no_sep` -> `src/locale.rs` `a_locale_without_a_separator_leaves_the_digits_ungrouped`
- `fish-shell:crates/printf/src/locale.rs` `test_thousands_grouping_length` -> `src/locale.rs` `the_separator_count_foretells_the_grouped_length`
- `fish-shell:crates/printf/src/printf_impl.rs` `ConversionSpec::A` -> `src/printf_impl.rs` `ConversionSpec::FloatHexadecimalUpper`
- `fish-shell:crates/printf/src/printf_impl.rs` `ConversionSpec::E` -> `src/printf_impl.rs` `ConversionSpec::ExponentUpper`
- `fish-shell:crates/printf/src/printf_impl.rs` `ConversionSpec::F` -> `src/printf_impl.rs` `ConversionSpec::FixedUpper`
- `fish-shell:crates/printf/src/printf_impl.rs` `ConversionSpec::G` -> `src/printf_impl.rs` `ConversionSpec::GeneralUpper`
- `fish-shell:crates/printf/src/printf_impl.rs` `ConversionSpec::X` -> `src/printf_impl.rs` `ConversionSpec::HexadecimalUpper`
- `fish-shell:crates/printf/src/printf_impl.rs` `ConversionSpec::a` -> `src/printf_impl.rs` `ConversionSpec::FloatHexadecimal`
- `fish-shell:crates/printf/src/printf_impl.rs` `ConversionSpec::c` -> `src/printf_impl.rs` `ConversionSpec::Character`
- `fish-shell:crates/printf/src/printf_impl.rs` `ConversionSpec::d` -> `src/printf_impl.rs` `ConversionSpec::Signed`
- `fish-shell:crates/printf/src/printf_impl.rs` `ConversionSpec::e` -> `src/printf_impl.rs` `ConversionSpec::Exponent`
- `fish-shell:crates/printf/src/printf_impl.rs` `ConversionSpec::f` -> `src/printf_impl.rs` `ConversionSpec::Fixed`
- `fish-shell:crates/printf/src/printf_impl.rs` `ConversionSpec::g` -> `src/printf_impl.rs` `ConversionSpec::General`
- `fish-shell:crates/printf/src/printf_impl.rs` `ConversionSpec::n` -> `src/printf_impl.rs` `ConversionSpec::Count`
- `fish-shell:crates/printf/src/printf_impl.rs` `ConversionSpec::o` -> `src/printf_impl.rs` `ConversionSpec::Octal`
- `fish-shell:crates/printf/src/printf_impl.rs` `ConversionSpec::p` -> `src/printf_impl.rs` `ConversionSpec::Pointer`
- `fish-shell:crates/printf/src/printf_impl.rs` `ConversionSpec::s` -> `src/printf_impl.rs` `ConversionSpec::String`
- `fish-shell:crates/printf/src/printf_impl.rs` `ConversionSpec::u` -> `src/printf_impl.rs` `ConversionSpec::Unsigned`
- `fish-shell:crates/printf/src/printf_impl.rs` `ConversionSpec::x` -> `src/printf_impl.rs` `ConversionSpec::Hexadecimal`
- `fish-shell:crates/printf/src/tests.rs` `assert_fmt1` -> `src/tests.rs` `formats`
- `fish-shell:crates/printf/src/tests.rs` `assert_fmt` -> `src/tests.rs` `formats`
- `fish-shell:crates/printf/src/tests.rs` `negative_precision_width` -> `src/tests.rs` `a_negative_star_width_adjusts_left_and_a_negative_star_precision_is_none`
- `fish-shell:crates/printf/src/tests.rs` `smoke` -> `src/tests.rs` `a_format_writes_its_text_its_conversions_and_its_percent_signs`
- `fish-shell:crates/printf/src/tests.rs` `sprintf_check` -> `src/tests.rs` `formatted`
- `fish-shell:crates/printf/src/tests.rs` `sprintf_count` -> `src/tests.rs` `width_of`
- `fish-shell:crates/printf/src/tests.rs` `sprintf_err` -> `src/tests.rs` `refuses`
- `fish-shell:crates/printf/src/tests.rs` `test1` -> `src/tests.rs` `zero_of_precision_zero_in_exponent_style_has_no_decimal_point`
- `fish-shell:crates/printf/src/tests.rs` `test_char_counts` -> `src/tests.rs` `printf_answers_the_count_of_characters_written_not_of_bytes`
- `fish-shell:crates/printf/src/tests.rs` `test_char` -> `src/tests.rs` `a_character_is_padded_to_its_width_on_either_side`
- `fish-shell:crates/printf/src/tests.rs` `test_crate_macros` -> `src/tests.rs` `sprintf_formats_into_a_new_string_or_onto_a_target_with_or_without_arguments`
- `fish-shell:crates/printf/src/tests.rs` `test_errors` -> `src/tests.rs` `invalid_directives_missing_or_extra_arguments_and_misfits_are_refused`
- `fish-shell:crates/printf/src/tests.rs` `test_exhaustive` -> `src/tests.rs` `every_decimal_floating_conversion_writes_the_digits_the_c_standard_defines`
- `fish-shell:crates/printf/src/tests.rs` `test_float_e_exhaustive` -> `src/tests.rs` `every_decimal_floating_conversion_writes_the_digits_the_c_standard_defines`
- `fish-shell:crates/printf/src/tests.rs` `test_float_f_exhaustive` -> `src/tests.rs` `every_decimal_floating_conversion_writes_the_digits_the_c_standard_defines`
- `fish-shell:crates/printf/src/tests.rs` `test_float_g_exhaustive` -> `src/tests.rs` `every_decimal_floating_conversion_writes_the_digits_the_c_standard_defines`
- `fish-shell:crates/printf/src/tests.rs` `test_float_g` -> `src/tests.rs` `the_general_style_chooses_its_notation_and_precision_as_c_does`
- `fish-shell:crates/printf/src/tests.rs` `test_float_hex_prec` -> `src/tests.rs` `a_hexadecimal_floating_conversion_rounds_to_its_precision_as_c_defines`
- `fish-shell:crates/printf/src/tests.rs` `test_float_hex` -> `src/tests.rs` `hexadecimal_floating_numbers_are_rounded_to_their_precision`
- `fish-shell:crates/printf/src/tests.rs` `test_float` -> `src/tests.rs` `floating_numbers_are_rounded_as_the_rounding_mode_rounds`
- `fish-shell:crates/printf/src/tests.rs` `test_float` -> `src/tests.rs` `floating_numbers_take_their_flags_width_and_precision_in_each_style`
- `fish-shell:crates/printf/src/tests.rs` `test_format_string_str` -> `src/tests.rs` `a_narrow_format_is_read_by_characters_up_to_each_directive`
- `fish-shell:crates/printf/src/tests.rs` `test_format_string_wstr` -> `src/tests.rs` `a_wide_format_is_read_by_characters_up_to_each_directive`
- `fish-shell:crates/printf/src/tests.rs` `test_hex` -> `src/tests.rs` `hexadecimal_integers_take_their_flags_width_case_and_alternative_form`
- `fish-shell:crates/printf/src/tests.rs` `test_huge_precision_g` -> `src/tests.rs` `the_largest_precision_in_general_style_writes_only_the_digits_there_are`
- `fish-shell:crates/printf/src/tests.rs` `test_int` -> `src/tests.rs` `signed_and_unsigned_integers_take_their_flags_width_and_precision`
- `fish-shell:crates/printf/src/tests.rs` `test_locale` -> `src/tests.rs` `a_locale_gives_the_decimal_point_and_groups_the_digits_by_its_separator`
- `fish-shell:crates/printf/src/tests.rs` `test_n` -> `src/tests.rs` `the_count_conversion_stores_the_characters_written_so_far`
- `fish-shell:crates/printf/src/tests.rs` `test_non_ascii` -> `src/tests.rs` `strings_are_measured_by_their_columns_and_cut_one_character_at_a_time`
- `fish-shell:crates/printf/src/tests.rs` `test_octal` -> `src/tests.rs` `octal_integers_take_their_flags_width_and_alternative_form`
- `fish-shell:crates/printf/src/tests.rs` `test_plain` -> `src/tests.rs` `a_format_without_conversions_is_copied_with_each_double_percent_halved`
- `fish-shell:crates/printf/src/tests.rs` `test_precision_overflow` -> `src/tests.rs` `a_precision_beyond_the_largest_int_is_refused_as_overflow`
- `fish-shell:crates/printf/src/tests.rs` `test_prefixes` -> `src/tests.rs` `each_length_modifier_is_taken_where_c_allows_it_and_refused_elsewhere`
- `fish-shell:crates/printf/src/tests.rs` `test_printf_loc` -> `src/tests.rs` `formats_in`
- `fish-shell:crates/printf/src/tests.rs` `test_ptr` -> `src/tests.rs` `a_pointer_is_written_in_hexadecimal_and_null_as_zero`
- `fish-shell:crates/printf/src/tests.rs` `test_str` -> `src/tests.rs` `strings_are_padded_to_their_width_and_cut_at_their_precision`
- `fish-shell:crates/printf/src/tests.rs` `test_wide_char_counts` -> `src/tests.rs` `printf_of_a_wide_format_answers_the_count_of_characters_written`

## Not taken

None.

## Files

- `fish-shell:crates/printf/LICENSE` -> `LICENSE` -- unchanged, digest `80304c3285a3948030d4dce1ff82e5406f03a15121edc9bb9c41a9c823a2a713`
- `fish-shell:crates/printf/src/arg.rs` -> `src/arg.rs` -- the `widestring` feature's gates cut and `assert_matches!` replaced by `assert!(matches!(..))`: wide strings are always formatted, which the Shell needs, and the crate drops the `assert_matches` dependency; its items documented, each integer widened into its argument by `From` (the two macros of the signed and the unsigned types made one, the pointer-sized types written out), and its tests named as the sentences they prove
- `fish-shell:crates/printf/src/fmt_fp/decimal.rs` -> `src/fmt_fp/decimal.rs` -- its items documented and visible to the floating conversions alone, its names by atomos's rules, its widths `u8` that `From` widens and its shifts counted in `u32`, so that no cast is left but those whose range the code proves: names follow atomos's naming rules (C-NAMES-1, British spelling), every item says what it is (§5d rule 13), and no cast can lose a value unseen (§6)
- `fish-shell:crates/printf/src/fmt_fp/mod.rs` -> `src/fmt_fp/mod.rs` -- the decimal digits computed beyond a precision as many as musl's `fmt_fp` computes for its rounding (fish computed one digit of its base beyond it, and `%.8e` of 1.5460318766138312e-196 wrote `1.54603187e-196`; a fault fish has too, mended); `%a`'s digits after the point written by the standard library's hexadecimal from the mantissa's 52 bits instead of a table of the sixteen digits (§5d rule 28, C-HELPERS-3); the conversion handed in as a style that holds the floating conversions alone, in place of `debug_assert_matches!` and an `unreachable!` arm: the crate drops the `assert_matches` dependency, and no arm is left that no conversion reaches; its names by atomos's rules, its items documented, each conversion by `From` or `try_from` where one cannot fail, the rounding of `%a`'s mantissa a function of its own, the precision of `%g` adjusted without `unwrap`, and its test module last; not-forwarded: waits for the owner
- `fish-shell:crates/printf/src/fmt_fp/tests.rs` -> `src/fmt_fp/tests.rs` -- its imports named, its tests named as the sentences they prove and traced to the Shell's requirements, the digits of nought held empty by `is_empty` rather than compared with `&[]`, whose element type atomos-testkit, which the crate's property tests link, leaves open by a second `PartialEq` for `u32`, and a test added of the `%f` writer stopping at its precision: imports are named (§5d rule 29), tests are named by what they show, and every line of the writer is run
- `fish-shell:crates/printf/src/lib.rs` -> `src/lib.rs` -- `#![forbid(unsafe_code)]` at its root (§3); its crate paths renamed, its items documented, an example at its root, and a format `sprintf!` is handed that does not fit its arguments refused by a panic that says so rather than by `unwrap`: a crate's root shows an example its doc tests run (§5d rule 5), and there is no `unwrap` outside tests (§6)
- `fish-shell:crates/printf/src/locale.rs` -> `src/locale.rs` -- its items documented, its tests named as the sentences they prove, and a locale without a thousands separator leaving the digits ungrouped rather than panicking, which the test that held the panic now holds: every item says what it is (§5d rule 13), there is no panic outside tests (§6), and tests are named by what they show; not-forwarded: waits for the owner
- `fish-shell:crates/printf/src/printf_impl.rs` -> `src/printf_impl.rs` -- a `*` width beyond C's `int` refused as overflow, as a precision beyond it is (ISO C 7.21.6.1p5); a field's and a precision's columns counted by atomos-terminal-text's one width instead of the `unicode-width` crate (decision 0441, the coordinator's ruling of 2026-12-29 18:41), each character's columns summed, so that a control character takes none, a flag of two regional indicators four and a sequence joined by ZERO WIDTH JOINERs its characters' sum, where `unicode-width` counted a control one and such a sequence two, so that a precision keeps more of a text with control characters and its newlines no longer count against it; a precision cut one character at a time, as the terminal counts (D-20270101-2317), where fish cut whole grapheme clusters by the `unicode-segmentation` crate, which the crate drops: the cut falls before the first character whose columns would pass the precision, and a character of no column there stays with the one it follows; `assert_matches!` replaced by `assert!(matches!(..))` and the `widestring` feature's gates cut: the crate drops the `assert_matches` dependency and always formats wide strings, which the Shell needs; its names by atomos's rules (the conversions named for what they write), its items documented, its one long loop parted into the reading of a directive, the text a conversion makes and its padding, each writer handed by one mapping a conversion of its own kind alone (no `unreachable!` arm left), and its `Error` derived by `thiserror`, each kind saying its fault and the output's refusal kept as its source (§5d rule 22)
- `fish-shell:crates/printf/src/tests.rs` -> `src/tests.rs` -- the comparisons with the C library's `snprintf` (`unsafe`, ignored) replaced by tests that run: `%f`, `%e` and `%g` held over doubles proptest draws, under atomos-testkit's configuration, to the C standard's rules written from the standard library's exact decimal digits, `%a` read back exactly and a table of its rounding (no `unsafe`, no `libc`); the `widestring` feature's gates and the exemptions of i586 without SSE2 cut: wide strings are always formatted, and every other platform's code is cut; its macros written as functions, its tests named as the sentences they prove and traced to the Shell's requirements (`test_float` split in two by concern), its non-ASCII text written as escapes, tests added that run every line of the crate (each kind of string argument, an unsigned integer as a double, the refusal of an argument of another type, infinities and NaNs in either case, the signs of `%A`)
