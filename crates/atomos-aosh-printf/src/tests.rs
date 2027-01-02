// SPDX-License-Identifier: GPL-2.0-only
// Modified for atomos (the atomos Shell, aosh) on 2026-12-31 (GPLv2 2(a) notice).
//! Follows `fish-shell`: `crates/printf/src/tests.rs`; the wide-string tests
//! always run; the i586 exemptions cut; its macros written as functions,
//! its tests named as the sentences they prove, its non-ASCII text written
//! as escapes, and its comparisons with the C library replaced by the C
//! standard's rules over drawn values and a table of `%a`.
//!
//! The tests of printf as a whole: each conversion with its flags, field
//! width and precision, its refusals, the locale, and `sprintf!`.

use std::f64::consts::PI;
use std::fmt;

use proptest::prelude::*;
use widestring::{Utf32String, utf32str};

use crate::locale::{C_LOCALE, EN_US_LOCALE, Locale};
use crate::{Arg, Error, FormatString, ToArg, printf_c_locale, sprintf_locale};

// Null writer which ignores all input.
struct NullOutput;
impl fmt::Write for NullOutput {
    fn write_str(&mut self, _s: &str) -> fmt::Result {
        Ok(())
    }
}

/// What `format` makes of `args` in the C locale, the count printf answers
/// held, where what it wrote is printable ASCII, to its characters: a
/// character of the format counts one, as C counts it (ISO C 7.21.6.1p14),
/// and a field its columns, which a printable ASCII character's are one (a
/// field of other text, or of a control character, is held by its own
/// tests).
#[track_caller]
fn formatted(format: &str, args: &mut [Arg<'_>]) -> String {
    let mut target = String::new();
    let count = printf_c_locale(&mut target, format, args).expect("printf formats its arguments");
    if target
        .bytes()
        .all(|byte| byte == b' ' || byte.is_ascii_graphic())
    {
        assert_eq!(
            count,
            target.len(),
            "the count printf answers for {format:?}"
        );
    }
    target
}

/// Asserts that `format` makes `expected` of `args` in the C locale.
#[track_caller]
fn formats(format: &str, args: &mut [Arg<'_>], expected: &str) {
    assert_eq!(formatted(format, args), expected, "{format:?}");
}

/// Asserts that printf refuses `format` with `args` as `expected`.
#[track_caller]
fn refuses(format: &str, args: &mut [Arg<'_>], expected: &Error) {
    let error = printf_c_locale(&mut NullOutput, format, args)
        .expect_err("printf refuses the format or its arguments");
    assert_eq!(&error, expected, "{format:?}");
}

/// The width printf answers for `format` and `args`, its output thrown
/// away.
#[track_caller]
fn width_of(format: impl FormatString, args: &mut [Arg<'_>]) -> usize {
    printf_c_locale(&mut NullOutput, format, args).expect("printf formats its arguments")
}

/// Verifies: REQ-SHELL-224. Technique: partition (text, a string, an
/// integer, a doubled percent sign, nothing). Oracle: specification (ISO C
/// 7.21.6.1, fprintf).
#[test]
fn a_format_writes_its_text_its_conversions_and_its_percent_signs() {
    formats("Hello, %s!", &mut ["world".to_arg()], "Hello, world!");
    formats("Hello, %ls!", &mut ["world".to_arg()], "Hello, world!"); // length modifier
    formats(
        "Hello, world! %d %%%%",
        &mut [3.to_arg()],
        "Hello, world! 3 %%",
    );
    formats("", &mut [], "");
}

/// Verifies: REQ-SHELL-224. Technique: partition (text, a directive,
/// percent signs doubled and alone). Oracle: specification (ISO C
/// 7.21.6.1p3: ordinary characters copied unchanged, `%%` written as `%`).
#[test]
fn a_narrow_format_is_read_by_characters_up_to_each_directive() {
    let mut s: &str = "hello%world%%%%%";
    assert_ne!(s, "");
    for (index, c) in s.char_indices() {
        assert_eq!(s.at(index), Some(c));
    }
    assert_eq!(s.at(s.chars().count()), None);

    let mut buffer = String::new();
    assert_eq!(s.take_literal(&mut buffer), "hello");

    s.advance_by(1); // skip '%'
    assert_eq!(s.at(0), Some('w'));
    assert_eq!(s.take_literal(&mut buffer), "world%%");

    s.advance_by(1); // advancing over one more %
    assert_eq!(s, ""); // remaining content is empty
}

/// Verifies: REQ-SHELL-224. Technique: partition (text, a directive,
/// percent signs doubled and alone). Oracle: specification (ISO C
/// 7.21.6.1p3: ordinary characters copied unchanged, `%%` written as `%`).
#[test]
fn a_wide_format_is_read_by_characters_up_to_each_directive() {
    let utf32: Utf32String = Utf32String::from_str("hello%world%%%%%");
    let mut s = utf32.as_utfstr();

    for (index, c) in s.char_indices() {
        assert_eq!(s.at(index), Some(c));
    }
    assert_eq!(s.at(s.chars().count()), None);

    let mut buffer = String::new();
    assert_eq!(s.take_literal(&mut buffer), "hello");

    s.advance_by(1); // skip '%'
    assert_eq!(s.at(0), Some('w'));
    assert_eq!(s.take_literal(&mut buffer), "world%%");

    s.advance_by(1); // advancing over one more %
    assert!(s.is_empty()); // remaining content is empty
}

/// Verifies: REQ-SHELL-224. Technique: partition (ASCII digits, a sign, a
/// character of four bytes). Oracle: specification (ISO C 7.21.6.1p14: the
/// count of characters transmitted).
#[test]
fn printf_answers_the_count_of_characters_written_not_of_bytes() {
    // printf returns the number of characters, not the number of bytes.
    assert_eq!(width_of("%d", &mut [123.to_arg()]), 3);
    assert_eq!(width_of("%d", &mut [(-123).to_arg()]), 4);
    assert_eq!(width_of("\u{1F680}", &mut []), 1);
}

/// Verifies: REQ-SHELL-224. Technique: partition (ASCII digits, a sign, a
/// character outside the Basic Multilingual Plane). Oracle: specification
/// (ISO C 7.21.6.1p14: the count of characters transmitted).
#[test]
fn printf_of_a_wide_format_answers_the_count_of_characters_written() {
    // printf returns the number of characters, not the number of bytes.
    assert_eq!(width_of(utf32str!("%d"), &mut [123.to_arg()]), 3);
    assert_eq!(width_of(utf32str!("%d"), &mut [(-123).to_arg()]), 4);
    assert_eq!(width_of(utf32str!("\u{1F680}"), &mut []), 1);
}

/// Verifies: REQ-SHELL-224. Technique: boundary (the precision 0). Oracle:
/// specification (ISO C 7.21.6.1p8, `e`: no decimal point where the
/// precision is zero and `#` not given).
#[test]
fn zero_of_precision_zero_in_exponent_style_has_no_decimal_point() {
    // A convenient place to isolate a single test, e.g. cargo test -- test1
    formats("%.0e", &mut [0.to_arg()], "0e+00");
}

/// Verifies: REQ-SHELL-224. Technique: partition (after a conversion, a
/// padded one with a percent sign, text, a percent sign alone). Oracle:
/// specification (ISO C 7.21.6.1p8, `n`: the count of characters written so
/// far, nothing written).
#[test]
fn the_count_conversion_stores_the_characters_written_so_far() {
    // Test that the %n specifier correctly stores the number of characters written.
    let mut count: usize = 0;
    formats("%d%n", &mut [123.to_arg(), (&mut count).to_arg()], "123");
    assert_eq!(count, 3);

    formats(
        "%256d%%%n",
        &mut [123.to_arg(), (&mut count).to_arg()],
        &format!("{:>256}%", 123),
    );
    assert_eq!(count, 257);

    formats(
        "%d %s%n",
        &mut [123.to_arg(), "hello".to_arg(), (&mut count).to_arg()],
        "123 hello",
    );
    assert_eq!(count, 3 + 1 + 5);

    formats("%%%n", &mut [(&mut count).to_arg()], "%");
    assert_eq!(count, 1);
}

/// Verifies: REQ-SHELL-224. Technique: partition (text, nothing, percent
/// signs doubled at the start, middle and end). Oracle: specification (ISO
/// C 7.21.6.1p3 and p8, `%`).
#[test]
fn a_format_without_conversions_is_copied_with_each_double_percent_halved() {
    formats("abc", &mut [], "abc");
    formats("", &mut [], "");
    formats("%%", &mut [], "%");
    formats("%% def", &mut [], "% def");
    formats("abc %%", &mut [], "abc %");
    formats("abc %% def", &mut [], "abc % def");
    formats("abc %%%% def", &mut [], "abc %% def");
    formats("%%%%%%", &mut [], "%%%");
}

/// Verifies: REQ-SHELL-224. Technique: partition, boundary (a precision of
/// 0, below, at and above the length; either adjustment). Oracle:
/// specification (ISO C 7.21.6.1p8, `s`: the precision the most characters
/// written).
#[test]
fn strings_are_padded_to_their_width_and_cut_at_their_precision() {
    formats("hello %s", &mut ["world".to_arg()], "hello world");
    formats("hello %%%s", &mut ["world".to_arg()], "hello %world");
    formats("%10s", &mut ["world".to_arg()], "     world");
    formats("%.4s", &mut ["world".to_arg()], "worl");
    formats("%10.4s", &mut ["world".to_arg()], "      worl");
    formats("%-10.4s", &mut ["world".to_arg()], "worl      ");
    formats("%-10s", &mut ["world".to_arg()], "world     ");

    formats(
        "test %% with string: %s yay\n",
        &mut ["FOO".to_arg()],
        "test % with string: FOO yay\n",
    );
    formats("test char %c", &mut ['~'.to_arg()], "test char ~");

    formats("%.0s", &mut ["test".to_arg()], "");
    formats("%.1s", &mut ["test".to_arg()], "t");
    formats("%.3s", &mut ["test".to_arg()], "tes");
    formats("%5.3s", &mut ["test".to_arg()], "  tes");
    formats("%.4s", &mut ["test".to_arg()], "test");
    formats("%.100s", &mut ["test".to_arg()], "test");
}

/// Verifies: REQ-SHELL-224. Technique: combinatorial (the flags `-`, `+`,
/// space and `0` with widths below, at and above the length), boundary (the
/// precision 0 of zero). Oracle: specification (ISO C 7.21.6.1p6 and p8,
/// `d`, `i` and `u`).
#[test]
fn signed_and_unsigned_integers_take_their_flags_width_and_precision() {
    formats(
        "% 0*i",
        &mut [23125.to_arg(), 17.to_arg()],
        &format!(" {:023124}", 17),
    );
    formats("% 010i", &mut [23125.to_arg()], " 000023125");
    formats("% 10i", &mut [23125.to_arg()], "     23125");
    formats("% 5i", &mut [23125.to_arg()], " 23125");
    formats("% 4i", &mut [23125.to_arg()], " 23125");
    formats("%- 010i", &mut [23125.to_arg()], " 23125    ");
    formats("%- 10i", &mut [23125.to_arg()], " 23125    ");
    formats("%- 5i", &mut [23125.to_arg()], " 23125");
    formats("%- 4i", &mut [23125.to_arg()], " 23125");
    formats("%+ 010i", &mut [23125.to_arg()], "+000023125");
    formats("%+ 10i", &mut [23125.to_arg()], "    +23125");
    formats("%+ 5i", &mut [23125.to_arg()], "+23125");
    formats("%+ 4i", &mut [23125.to_arg()], "+23125");
    formats("%-010i", &mut [23125.to_arg()], "23125     ");
    formats("%-10i", &mut [23125.to_arg()], "23125     ");
    formats("%-5i", &mut [23125.to_arg()], "23125");
    formats("%-4i", &mut [23125.to_arg()], "23125");

    formats("%d", &mut [12.to_arg()], "12");
    formats("%d", &mut [(-123).to_arg()], "-123");
    formats("~%d~", &mut [148.to_arg()], "~148~");
    formats("00%dxx", &mut [(-91232).to_arg()], "00-91232xx");
    formats("%x", &mut [(-9232).to_arg()], "ffffffffffffdbf0");
    formats("%X", &mut [432.to_arg()], "1B0");
    formats("%09X", &mut [432.to_arg()], "0000001B0");
    formats("%9X", &mut [432.to_arg()], "      1B0");
    formats("%+9X", &mut [492.to_arg()], "      1EC");
    formats("% #9x", &mut [4589.to_arg()], "   0x11ed");
    formats("%2o", &mut [4.to_arg()], " 4");
    formats("% 12d", &mut [(-4).to_arg()], "          -4");
    formats("% 12d", &mut [48.to_arg()], "          48");
    // with length modifier
    formats("%ld", &mut [(-4_i64).to_arg()], "-4");
    formats("%lld", &mut [(-4_i64).to_arg()], "-4");
    formats("%lX", &mut [(-4_i64).to_arg()], "FFFFFFFFFFFFFFFC");
    formats("%ld", &mut [48_i64.to_arg()], "48");
    formats("%lld", &mut [48_i64.to_arg()], "48");
    formats("%-8hd", &mut [(-12_i16).to_arg()], "-12     ");

    formats("%u", &mut [12.to_arg()], "12");
    formats("~%u~", &mut [148.to_arg()], "~148~");
    formats("00%uxx", &mut [91232.to_arg()], "0091232xx");
    formats("%x", &mut [9232.to_arg()], "2410");
    formats("%9X", &mut [492.to_arg()], "      1EC");
    formats("% 12u", &mut [4.to_arg()], "           4");
    formats("% 12u", &mut [48.to_arg()], "          48");
    // with length modifier
    formats("%lu", &mut [4_u64.to_arg()], "4");
    formats("%llu", &mut [4_u64.to_arg()], "4");
    formats("%lX", &mut [4_u64.to_arg()], "4");
    formats("%lu", &mut [48_u64.to_arg()], "48");
    formats("%llu", &mut [48_u64.to_arg()], "48");
    formats("%-8hu", &mut [12_u16.to_arg()], "12      ");

    // Gross combinations of padding and precision.
    formats(
        "%30d",
        &mut [1_234_565_678.to_arg()],
        "                    1234565678",
    );
    formats(
        "%030d",
        &mut [1_234_565_678.to_arg()],
        "000000000000000000001234565678",
    );
    formats(
        "%30.20d",
        &mut [1_234_565_678.to_arg()],
        "          00000000001234565678",
    );
    // Here we specify both a precision and request zero-padding.
    // "If a precision is given with a numeric conversion (d, i, o, u, x, and X), the 0 flag is ignored."
    formats(
        "%030.20d",
        &mut [1_234_565_678.to_arg()],
        "          00000000001234565678",
    );
    formats(
        "%030.0d",
        &mut [1_234_565_678.to_arg()],
        "                    1234565678",
    );

    // width, precision, alignment
    formats("%04d", &mut [12.to_arg()], "0012");
    formats("%.3d", &mut [12.to_arg()], "012");
    formats("%3d", &mut [12.to_arg()], " 12");
    formats("%-3d", &mut [12.to_arg()], "12 ");
    formats("%+3d", &mut [12.to_arg()], "+12");
    formats("%+-5d", &mut [12.to_arg()], "+12  ");
    formats("%+- 5d", &mut [12.to_arg()], "+12  ");
    formats("%- 5d", &mut [12.to_arg()], " 12  ");
    formats("% d", &mut [12.to_arg()], " 12");
    formats("%0-5d", &mut [12.to_arg()], "12   ");
    formats("%-05d", &mut [12.to_arg()], "12   ");

    // ...explicit precision of 0 shall be no characters except for alt-octal.
    formats("%.0d", &mut [0.to_arg()], "");
    formats("%.0o", &mut [0.to_arg()], "");
    formats("%#.0d", &mut [0.to_arg()], "");
    formats("%#.0o", &mut [0.to_arg()], "0");
    formats("%#.0x", &mut [0.to_arg()], "");

    // ...but it still has to honor width and flags.
    formats("%2.0u", &mut [0.to_arg()], "  ");
    formats("%02.0u", &mut [0.to_arg()], "  ");
    formats("%2.0d", &mut [0.to_arg()], "  ");
    formats("%02.0d", &mut [0.to_arg()], "  ");
    formats("% .0d", &mut [0.to_arg()], " ");
    formats("%+.0d", &mut [0.to_arg()], "+");
}

/// Verifies: REQ-SHELL-224. Technique: combinatorial (the flags with
/// widths), boundary (zero and one, with the precisions 0 and 1). Oracle:
/// specification (ISO C 7.21.6.1p6, `#`: a first digit 0 for `o`).
#[test]
fn octal_integers_take_their_flags_width_and_alternative_form() {
    formats("% 010o", &mut [23125.to_arg()], "0000055125");
    formats("% 10o", &mut [23125.to_arg()], "     55125");
    formats("% 5o", &mut [23125.to_arg()], "55125");
    formats("% 4o", &mut [23125.to_arg()], "55125");
    formats("%- 010o", &mut [23125.to_arg()], "55125     ");
    formats("%- 10o", &mut [23125.to_arg()], "55125     ");
    formats("%- 5o", &mut [23125.to_arg()], "55125");
    formats("%- 4o", &mut [23125.to_arg()], "55125");
    formats("%+ 010o", &mut [23125.to_arg()], "0000055125");
    formats("%+ 10o", &mut [23125.to_arg()], "     55125");
    formats("%+ 5o", &mut [23125.to_arg()], "55125");
    formats("%+ 4o", &mut [23125.to_arg()], "55125");
    formats("%-010o", &mut [23125.to_arg()], "55125     ");
    formats("%-10o", &mut [23125.to_arg()], "55125     ");
    formats("%-5o", &mut [23125.to_arg()], "55125");
    formats("%-4o", &mut [23125.to_arg()], "55125");
    formats("%o", &mut [15.to_arg()], "17");
    formats("%#o", &mut [15.to_arg()], "017");
    formats("%#o", &mut [0.to_arg()], "0");
    formats("%#.0o", &mut [0.to_arg()], "0");
    formats("%#.1o", &mut [0.to_arg()], "0");
    formats("%#o", &mut [1.to_arg()], "01");
    formats("%#.0o", &mut [1.to_arg()], "01");
    formats("%#.1o", &mut [1.to_arg()], "01");
    formats("%#04o", &mut [1.to_arg()], "0001");
    formats("%#04.0o", &mut [1.to_arg()], "  01");
    formats("%#04.1o", &mut [1.to_arg()], "  01");
    formats("%04o", &mut [1.to_arg()], "0001");
    formats("%04.0o", &mut [1.to_arg()], "   1");
    formats("%04.1o", &mut [1.to_arg()], "   1");
}

/// Verifies: REQ-SHELL-224. Technique: combinatorial (the flags, `#` among
/// them, with widths, in either case). Oracle: specification (ISO C
/// 7.21.6.1p6, `#`: `0x` or `0X` before a nonzero value).
#[test]
fn hexadecimal_integers_take_their_flags_width_case_and_alternative_form() {
    formats("% 010x", &mut [23125.to_arg()], "0000005a55");
    formats("% 10x", &mut [23125.to_arg()], "      5a55");
    formats("% 5x", &mut [23125.to_arg()], " 5a55");
    formats("% 4x", &mut [23125.to_arg()], "5a55");
    formats("%- 010x", &mut [23125.to_arg()], "5a55      ");
    formats("%- 10x", &mut [23125.to_arg()], "5a55      ");
    formats("%- 5x", &mut [23125.to_arg()], "5a55 ");
    formats("%- 4x", &mut [23125.to_arg()], "5a55");
    formats("%+ 010x", &mut [23125.to_arg()], "0000005a55");
    formats("%+ 10x", &mut [23125.to_arg()], "      5a55");
    formats("%+ 5x", &mut [23125.to_arg()], " 5a55");
    formats("%+ 4x", &mut [23125.to_arg()], "5a55");
    formats("%-010x", &mut [23125.to_arg()], "5a55      ");
    formats("%-10x", &mut [23125.to_arg()], "5a55      ");
    formats("%-5x", &mut [23125.to_arg()], "5a55 ");
    formats("%-4x", &mut [23125.to_arg()], "5a55");

    formats("%# 010x", &mut [23125.to_arg()], "0x00005a55");
    formats("%# 10x", &mut [23125.to_arg()], "    0x5a55");
    formats("%# 5x", &mut [23125.to_arg()], "0x5a55");
    formats("%# 4x", &mut [23125.to_arg()], "0x5a55");
    formats("%#- 010x", &mut [23125.to_arg()], "0x5a55    ");
    formats("%#- 10x", &mut [23125.to_arg()], "0x5a55    ");
    formats("%#- 5x", &mut [23125.to_arg()], "0x5a55");
    formats("%#- 4x", &mut [23125.to_arg()], "0x5a55");
    formats("%#+ 010x", &mut [23125.to_arg()], "0x00005a55");
    formats("%#+ 10x", &mut [23125.to_arg()], "    0x5a55");
    formats("%#+ 5x", &mut [23125.to_arg()], "0x5a55");
    formats("%#+ 4x", &mut [23125.to_arg()], "0x5a55");
    formats("%#-010x", &mut [23125.to_arg()], "0x5a55    ");
    formats("%#-10x", &mut [23125.to_arg()], "0x5a55    ");
    formats("%#-5x", &mut [23125.to_arg()], "0x5a55");
    formats("%#-4x", &mut [23125.to_arg()], "0x5a55");

    formats("% 010X", &mut [23125.to_arg()], "0000005A55");
    formats("% 10X", &mut [23125.to_arg()], "      5A55");
    formats("% 5X", &mut [23125.to_arg()], " 5A55");
    formats("% 4X", &mut [23125.to_arg()], "5A55");
    formats("%- 010X", &mut [23125.to_arg()], "5A55      ");
    formats("%- 10X", &mut [23125.to_arg()], "5A55      ");
    formats("%- 5X", &mut [23125.to_arg()], "5A55 ");
    formats("%- 4X", &mut [23125.to_arg()], "5A55");
    formats("%+ 010X", &mut [23125.to_arg()], "0000005A55");
    formats("%+ 10X", &mut [23125.to_arg()], "      5A55");
    formats("%+ 5X", &mut [23125.to_arg()], " 5A55");
    formats("%+ 4X", &mut [23125.to_arg()], "5A55");
    formats("%-010X", &mut [23125.to_arg()], "5A55      ");
    formats("%-10X", &mut [23125.to_arg()], "5A55      ");
    formats("%-5X", &mut [23125.to_arg()], "5A55 ");
    formats("%-4X", &mut [23125.to_arg()], "5A55");

    formats("%#x", &mut [234_834.to_arg()], "0x39552");
    formats("%#X", &mut [234_834.to_arg()], "0X39552");
    formats("%#.10o", &mut [54834.to_arg()], "0000153062");

    formats("%x", &mut [63.to_arg()], "3f");
    formats("%#x", &mut [63.to_arg()], "0x3f");
    formats("%X", &mut [63.to_arg()], "3F");
}

/// Verifies: REQ-SHELL-224. Technique: partition (no width, a width, a
/// width adjusted to the left). Oracle: specification (ISO C 7.21.6.1p8,
/// `c`).
#[test]
fn a_character_is_padded_to_its_width_on_either_side() {
    formats("%c", &mut ['a'.to_arg()], "a");
    formats("%10c", &mut ['a'.to_arg()], "         a");
    formats("%-10c", &mut ['a'.to_arg()], "a         ");
}

/// Verifies: REQ-SHELL-224. Technique: partition (the null pointer,
/// another). Oracle: specification (ISO C 7.21.6.1p8, `p`: written in a
/// manner the implementation defines, here as musl writes it).
#[test]
fn a_pointer_is_written_in_hexadecimal_and_null_as_zero() {
    formats("%p", &mut [core::ptr::null::<()>().to_arg()], "0");

    let tmp = core::ptr::without_provenance::<()>(0xDEAD_BEEF);
    formats("%p", &mut [tmp.to_arg()], "0xdeadbeef");
}

/// Verifies: REQ-SHELL-224. Technique: partition (zero in each style),
/// boundary (ties, values not exact as doubles, the largest whole numbers,
/// the smallest normal doubles). Oracle: specification (ISO C 7.21.6.1p8,
/// `a`, `e`, `f` and `g`, and p13: rounded correctly, as the rounding mode
/// rounds).
#[test]
fn floating_numbers_are_rounded_as_the_rounding_mode_rounds() {
    // Basic form, handling of exponent/precision for 0
    formats("%a", &mut [0.0.to_arg()], "0x0p+0");
    formats("%e", &mut [0.0.to_arg()], "0.000000e+00");
    formats("%f", &mut [0.0.to_arg()], "0.000000");
    formats("%g", &mut [0.0.to_arg()], "0");
    formats("%#g", &mut [0.0.to_arg()], "0.00000");
    // with length modifier
    formats("%la", &mut [0.0.to_arg()], "0x0p+0");
    formats("%le", &mut [0.0.to_arg()], "0.000000e+00");
    formats("%lf", &mut [0.0.to_arg()], "0.000000");
    formats("%lg", &mut [0.0.to_arg()], "0");
    formats("%#lg", &mut [0.0.to_arg()], "0.00000");

    // rounding
    formats("%f", &mut [1.1.to_arg()], "1.100000");
    formats("%f", &mut [1.2.to_arg()], "1.200000");
    formats("%f", &mut [1.3.to_arg()], "1.300000");
    formats("%f", &mut [1.4.to_arg()], "1.400000");
    formats("%f", &mut [1.5.to_arg()], "1.500000");
    formats("%.4f", &mut [1.06125.to_arg()], "1.0613"); /* input is not representible exactly as double */
    formats("%.4f", &mut [1.03125.to_arg()], "1.0312"); /* 0x1.08p0 */
    formats("%.2f", &mut [1.375.to_arg()], "1.38");
    formats("%.1f", &mut [1.375.to_arg()], "1.4");
    formats("%.1lf", &mut [1.375.to_arg()], "1.4"); // length modifier
    formats("%.15f", &mut [1.1.to_arg()], "1.100000000000000");
    formats("%.16f", &mut [1.1.to_arg()], "1.1000000000000001");
    formats("%.17f", &mut [1.1.to_arg()], "1.10000000000000009");
    formats("%.2e", &mut [1_500_001.0.to_arg()], "1.50e+06");
    formats("%.2e", &mut [1_505_000.0.to_arg()], "1.50e+06");
    formats("%.2e", &mut [1_505_000.000_000_953_7.to_arg()], "1.51e+06");
    formats("%.2e", &mut [1_505_001.0.to_arg()], "1.51e+06");
    formats("%.2e", &mut [1_506_000.0.to_arg()], "1.51e+06");

    // pi in double precision, printed to a few extra places
    formats("%.15f", &mut [PI.to_arg()], "3.141592653589793");
    formats("%.18f", &mut [PI.to_arg()], "3.141592653589793116");

    // exact conversion of large integers
    formats(
        "%.0f",
        &mut [340_282_366_920_938_463_463_374_607_431_768_211_456.0.to_arg()],
        "340282366920938463463374607431768211456",
    );

    let tiny = f64::exp2(-1021.0);
    formats("%.1022f", &mut [tiny.to_arg()], &format!("{tiny:.1022}"));

    let tiny = f64::exp2(-1022.0);
    formats("%.1022f", &mut [tiny.to_arg()], &format!("{tiny:.1022}"));

    formats("%.12g", &mut [1_000_000_000_005.0.to_arg()], "1e+12");
    formats(
        "%.12g",
        &mut [100_000_000_002_500.0.to_arg()],
        "1.00000000002e+14",
    );

    formats(
        "%.50g",
        &mut [100_000_000_000_000.5.to_arg()],
        "100000000000000.5",
    );
    formats(
        "%.50g",
        &mut [987_654_321_098_765.0.to_arg()],
        "987654321098765",
    );
    formats(
        "%.1f",
        &mut [123_123_123_123_123.0.to_arg()],
        "123123123123123.0",
    );
    formats("%g", &mut [999_999_999.0.to_arg()], "1e+09");
    formats("%.3e", &mut [999_999_999.75.to_arg()], "1.000e+09");
}

/// Verifies: REQ-SHELL-224. Technique: partition (each style with the
/// flags `0`, `+`, space and `-`, infinities and NaN), boundary (carries
/// into a new digit, the smallest subnormal). Oracle: specification (ISO C
/// 7.21.6.1p6 and p8, `a`, `e`, `f` and `g`).
#[test]
fn floating_numbers_take_their_flags_width_and_precision_in_each_style() {
    formats("%f", &mut [1234f64.to_arg()], "1234.000000");
    formats("%.5f", &mut [1234f64.to_arg()], "1234.00000");
    formats(
        "%.*f",
        &mut [6.to_arg(), 1234.56f64.to_arg()],
        "1234.560000",
    );
    formats("%f", &mut [(-46.38).to_arg()], "-46.380000");
    formats("%012.3f", &mut [1.2.to_arg()], "00000001.200");
    formats("%012.3e", &mut [1.7.to_arg()], "0001.700e+00");
    formats("%e", &mut [1e300.to_arg()], "1.000000e+300");
    formats("%012.3g%%!", &mut [2.6.to_arg()], "0000000002.6%!");
    formats("%012.5G", &mut [(-2.69).to_arg()], "-00000002.69");
    formats("%+7.4f", &mut [42.785.to_arg()], "+42.7850");
    formats("{}% 7.4E", &mut [493.12.to_arg()], "{} 4.9312E+02");
    formats("% 7.4E", &mut [(-120.3).to_arg()], "-1.2030E+02");
    formats("%-10F", &mut [f64::INFINITY.to_arg()], "INF       ");
    formats("%+010F", &mut [f64::INFINITY.to_arg()], "      +INF");
    formats("% f", &mut [f64::NAN.to_arg()], " nan");
    formats("%+f", &mut [f64::NAN.to_arg()], "+nan");
    formats("%.1f", &mut [999.99.to_arg()], "1000.0");
    formats("%.1f", &mut [9.99.to_arg()], "10.0");
    formats("%.1e", &mut [9.99.to_arg()], "1.0e+01");
    formats("%.2f", &mut [9.99.to_arg()], "9.99");
    formats("%.2e", &mut [9.99.to_arg()], "9.99e+00");
    formats("%.3f", &mut [9.99.to_arg()], "9.990");
    formats("%.3e", &mut [9.99.to_arg()], "9.990e+00");
    formats("%.1g", &mut [9.99.to_arg()], "1e+01");
    formats("%.1G", &mut [9.99.to_arg()], "1E+01");
    formats("%.1f", &mut [2.99.to_arg()], "3.0");
    formats("%.1e", &mut [2.99.to_arg()], "3.0e+00");
    formats("%.1g", &mut [2.99.to_arg()], "3");
    formats("%.1f", &mut [2.599.to_arg()], "2.6");
    formats("%.1e", &mut [2.599.to_arg()], "2.6e+00");

    formats(
        "%30.15f",
        &mut [1_234_565_678.0.to_arg()],
        "    1234565678.000000000000000",
    );
    formats(
        "%030.15f",
        &mut [1_234_565_678.0.to_arg()],
        "00001234565678.000000000000000",
    );

    formats("%05.3a", &mut [123.456.to_arg()], "0x1.eddp+6");
    formats("%05.3A", &mut [123.456.to_arg()], "0X1.EDDP+6");

    // Regression test using smallest denormal.
    formats("%.0f", &mut [f64::from_bits(1).to_arg()], "0");
    formats("%.1f", &mut [f64::from_bits(1).to_arg()], "0.0");

    // More regression tests.
    formats("%0.6f", &mut [1e15.to_arg()], "1000000000000000.000000");
    formats("%.0e", &mut [0.to_arg()], "0e+00");
}

/// Verifies: REQ-SHELL-224. Technique: boundary (the exponents -5, -4 and
/// the precision about each value), partition (with `#` and without).
/// Oracle: specification (ISO C 7.21.6.1p8, `g`: style `e` below the
/// exponent -4 and from the precision, trailing zeros removed but under
/// `#`).
#[test]
fn the_general_style_chooses_its_notation_and_precision_as_c_does() {
    // correctness in DBL_DIG places
    formats(
        "%.15g",
        &mut [1.234_567_890_123_45.to_arg()],
        "1.23456789012345",
    );

    // correct choice of notation for %g
    formats("%g", &mut [0.0001.to_arg()], "0.0001");
    formats("%g", &mut [0.00001.to_arg()], "1e-05");
    formats("%g", &mut [123_456.to_arg()], "123456");
    formats("%g", &mut [1_234_567.to_arg()], "1.23457e+06");
    formats("%.7g", &mut [1_234_567.to_arg()], "1234567");
    formats("%.7g", &mut [12_345_678.to_arg()], "1.234568e+07");
    formats("%.8g", &mut [0.1.to_arg()], "0.1");
    formats("%.9g", &mut [0.1.to_arg()], "0.1");
    formats("%.10g", &mut [0.1.to_arg()], "0.1");
    formats("%.11g", &mut [0.1.to_arg()], "0.1");

    // %g with precisions
    formats("%.5g", &mut [12345.to_arg()], "12345");
    formats("%.4g", &mut [12345.to_arg()], "1.234e+04");
    formats("%.3g", &mut [12345.to_arg()], "1.23e+04");
    formats("%.2g", &mut [12345.to_arg()], "1.2e+04");
    formats("%.1g", &mut [12345.to_arg()], "1e+04");
    formats("%.5g", &mut [0.000_123_456.to_arg()], "0.00012346");
    formats("%.4g", &mut [0.000_123_456.to_arg()], "0.0001235");
    formats("%.3g", &mut [0.000_123_456.to_arg()], "0.000123");
    formats("%.2g", &mut [0.000_123_456.to_arg()], "0.00012");
    formats("%.1g", &mut [0.000_123_456.to_arg()], "0.0001");
    formats("%.5g", &mut [99999.to_arg()], "99999");
    formats("%.4g", &mut [99999.to_arg()], "1e+05");
    formats("%.5g", &mut [0.00001.to_arg()], "1e-05");
    formats("%.6g", &mut [0.00001.to_arg()], "1e-05");

    // %g with precision and alt form
    formats("%#.5g", &mut [12345.to_arg()], "12345.");
    formats("%#.4g", &mut [12345.to_arg()], "1.234e+04");
    formats("%#.3g", &mut [12345.to_arg()], "1.23e+04");
    formats("%#.2g", &mut [12345.to_arg()], "1.2e+04");
    formats("%#.1g", &mut [12345.to_arg()], "1.e+04");
    formats("%#.5g", &mut [0.000_123_456.to_arg()], "0.00012346");
    formats("%#.4g", &mut [0.000_123_456.to_arg()], "0.0001235");
    formats("%#.3g", &mut [0.000_123_456.to_arg()], "0.000123");
    formats("%#.2g", &mut [0.000_123_456.to_arg()], "0.00012");
    formats("%#.1g", &mut [0.000_123_456.to_arg()], "0.0001");
    formats("%#.5g", &mut [99999.to_arg()], "99999.");
    formats("%#.4g", &mut [99999.to_arg()], "1.000e+05");
    formats("%#.5g", &mut [0.00001.to_arg()], "1.0000e-05");
    formats("%#.6g", &mut [0.00001.to_arg()], "1.00000e-05");

    // 'g' specifier changes meaning of precision to number of sigfigs.
    // This applies both to explicit precision, and the default precision, which is 6.
    formats("%.1g", &mut [2.599.to_arg()], "3");
    formats("%g", &mut [3.0.to_arg()], "3");
    formats("%G", &mut [3.0.to_arg()], "3");
    formats("%g", &mut [1_234_234.532_234_234.to_arg()], "1.23423e+06");
    formats("%g", &mut [23_490_234_723.234_239.to_arg()], "2.34902e+10");
    formats("%G", &mut [23_490_234_723.234_239.to_arg()], "2.34902E+10");

    formats("%g", &mut [0.0.to_arg()], "0");
    formats("%G", &mut [0.0.to_arg()], "0");
}

/// Verifies: REQ-SHELL-224. Technique: boundary (each precision from 0 to
/// 20 of one value, zero of the precisions 0 to 3), partition (adjusted to
/// the left). Oracle: specification (ISO C 7.21.6.1p8, `a`: one hexadecimal
/// digit before the point, the precision the digits after it).
#[test]
fn hexadecimal_floating_numbers_are_rounded_to_their_precision() {
    formats("%.0a", &mut [0.0.to_arg()], "0x0p+0");
    formats("%.1a", &mut [0.0.to_arg()], "0x0.0p+0");
    formats("%.2a", &mut [0.0.to_arg()], "0x0.00p+0");
    formats("%.3a", &mut [0.0.to_arg()], "0x0.000p+0");

    // Test mixed precision and padding with left-adjust.
    formats("%-10.5a", &mut [1.23456.to_arg()], "0x1.3c0c2p+0");
    formats("%-15.3a", &mut [(-123.456).to_arg()], "-0x1.eddp+6    ");
    formats(
        "%-20.1a",
        &mut [0.000_012_34.to_arg()],
        "0x1.ap-17           ",
    );

    formats("%.0a", &mut [PI.to_arg()], "0x2p+1");
    formats("%.1a", &mut [PI.to_arg()], "0x1.9p+1");
    formats("%.2a", &mut [PI.to_arg()], "0x1.92p+1");
    formats("%.3a", &mut [PI.to_arg()], "0x1.922p+1");
    formats("%.4a", &mut [PI.to_arg()], "0x1.9220p+1");
    formats("%.5a", &mut [PI.to_arg()], "0x1.921fbp+1");
    formats("%.6a", &mut [PI.to_arg()], "0x1.921fb5p+1");
    formats("%.7a", &mut [PI.to_arg()], "0x1.921fb54p+1");
    formats("%.8a", &mut [PI.to_arg()], "0x1.921fb544p+1");
    formats("%.9a", &mut [PI.to_arg()], "0x1.921fb5444p+1");
    formats("%.10a", &mut [PI.to_arg()], "0x1.921fb54443p+1");
    formats("%.11a", &mut [PI.to_arg()], "0x1.921fb54442dp+1");
    formats("%.12a", &mut [PI.to_arg()], "0x1.921fb54442d2p+1");
    formats("%.13a", &mut [PI.to_arg()], "0x1.921fb54442d18p+1");
    formats("%.14a", &mut [PI.to_arg()], "0x1.921fb54442d180p+1");
    formats("%.15a", &mut [PI.to_arg()], "0x1.921fb54442d1800p+1");
    formats("%.16a", &mut [PI.to_arg()], "0x1.921fb54442d18000p+1");
    formats("%.17a", &mut [PI.to_arg()], "0x1.921fb54442d180000p+1");
    formats("%.18a", &mut [PI.to_arg()], "0x1.921fb54442d1800000p+1");
    formats("%.19a", &mut [PI.to_arg()], "0x1.921fb54442d18000000p+1");
    formats("%.20a", &mut [PI.to_arg()], "0x1.921fb54442d180000000p+1");
}

/// Verifies: REQ-SHELL-224, REQ-SHELL-227. Technique: decision-table (each
/// length modifier by each conversion). Oracle: specification (ISO C
/// 7.21.6.1p7: the conversions each length modifier applies to).
#[test]
fn each_length_modifier_is_taken_where_c_allows_it_and_refused_elsewhere() {
    // Test the valid prefixes.
    // Note that we generally ignore prefixes, since we know the width of the actual passed-in type.
    // We don't test prefixed 'n'.
    // Integer prefixes.
    use Error::BadFormatString;
    for spec in "diouxX".chars() {
        let expected = formatted(&format!("%{spec}"), &mut [5.to_arg()]);
        for prefix in ["", "h", "hh", "l", "ll", "z", "j", "t"] {
            let actual = formatted(&format!("%{prefix}{spec}"), &mut [5.to_arg()]);
            assert_eq!(actual, expected);
        }

        for prefix in ["L", "B", "!"] {
            refuses(
                &format!("%{prefix}{spec}"),
                &mut [5.to_arg()],
                &BadFormatString,
            );
        }
    }

    // Floating prefixes.
    for spec in "aAeEfFgG".chars() {
        let expected = formatted(&format!("%{spec}"), &mut [5.0.to_arg()]);
        for prefix in ["", "l", "L"] {
            let actual = formatted(&format!("%{prefix}{spec}"), &mut [5.0.to_arg()]);
            assert_eq!(actual, expected);
        }

        for prefix in ["h", "hh", "z", "j", "t", "!"] {
            refuses(
                &format!("%{prefix}{spec}"),
                &mut [5.0.to_arg()],
                &BadFormatString,
            );
        }
    }

    // Character prefixes.
    assert_eq!(formatted("%c", &mut ['c'.to_arg()]), "c");
    assert_eq!(formatted("%lc", &mut ['c'.to_arg()]), "c");
    assert_eq!(formatted("%s", &mut ["cs".to_arg()]), "cs");
    assert_eq!(formatted("%ls", &mut ["cs".to_arg()]), "cs");

    // A pointer takes no prefix.
    for prefix in ["h", "l", "L"] {
        refuses(&format!("%{prefix}p"), &mut [5.to_arg()], &BadFormatString);
    }
}

/// Verifies: REQ-SHELL-464. Technique: partition (each form of the macro,
/// with arguments, with none, with a trailing comma). Oracle: specification
/// (ISO C 7.21.6.1, fprintf).
#[test]
fn sprintf_formats_into_a_new_string_or_onto_a_target_with_or_without_arguments() {
    let mut target = String::new();
    crate::sprintf!(=> &mut target, "%d ok %d", 1, 2);
    assert_eq!(target, "1 ok 2");

    target = crate::sprintf!("%d ok %d", 3, 4);
    assert_eq!(target, "3 ok 4");

    let target = crate::sprintf!("noargs1");
    assert_eq!(target, "noargs1");
    let target = crate::sprintf!("noargs1",);
    assert_eq!(target, "noargs1");

    let mut target = String::new();
    crate::sprintf!(=> &mut target, "noargs2");
    assert_eq!(target, "noargs2");
    let mut target = String::new();
    crate::sprintf!(=> &mut target, "noargs2", );
    assert_eq!(target, "noargs2");
}

/// Verifies: REQ-SHELL-464. Technique: partition (a directive without its
/// argument). Oracle: specification (ISO C 7.21.6.1p2: too few arguments
/// are undefined; a `sprintf!` format is the program's own, and a misfit
/// the program's error).
#[test]
#[should_panic(expected = "the format handed to sprintf! does not fit its arguments")]
fn sprintf_panics_on_a_format_its_arguments_do_not_fit() {
    let _ = crate::sprintf!("%d");
}

/// Verifies: REQ-SHELL-464. Technique: partition (each kind of error, and the
/// output's refusal as its source). Oracle: specification (§5d rule 22: a
/// library's error is a `std::error::Error` that says its fault, and keeps
/// the error it was made from as its source).
#[test]
fn each_printf_error_says_its_fault_and_keeps_the_outputs_refusal() {
    let faults = [
        (Error::BadFormatString, "invalid format string"),
        (Error::MissingArg, "too few arguments"),
        (Error::ExtraArg, "too many arguments"),
        (
            Error::BadArgType,
            "an argument's type does not match its conversion",
        ),
        (
            Error::Overflow,
            "a width or precision too large to represent",
        ),
    ];
    for (error, said) in faults {
        let error: Box<dyn std::error::Error> = error.into();
        assert_eq!(error.to_string(), said);
        assert!(error.source().is_none(), "{said}");
    }
    let refused: Box<dyn std::error::Error> = Error::from(fmt::Error).into();
    assert_eq!(refused.to_string(), "the output refused the text");
    assert!(
        refused
            .source()
            .is_some_and(<dyn std::error::Error>::is::<fmt::Error>)
    );
}

/// Verifies: REQ-SHELL-224. Technique: partition (a negative width, a
/// negative precision and both, for strings, integers and floating
/// numbers). Oracle: specification (ISO C 7.21.6.1p5: a negative field
/// width argument is a `-` flag and a positive width, a negative precision
/// argument is as if none were given).
#[test]
#[expect(
    clippy::approx_constant,
    reason = "3.14159 is an input upstream chose, and no value of pi is meant"
)]
fn a_negative_star_width_adjusts_left_and_a_negative_star_precision_is_none() {
    formats("%*s", &mut [(-10).to_arg(), "hello".to_arg()], "hello     ");
    formats("%*s", &mut [(-5).to_arg(), "world".to_arg()], "world");
    formats("%-*s", &mut [10.to_arg(), "rust".to_arg()], "rust      ");
    formats("%.*s", &mut [(-3).to_arg(), "example".to_arg()], "example");

    formats("%*d", &mut [(-8).to_arg(), 456.to_arg()], "456     ");
    formats("%*i", &mut [(-4).to_arg(), (-789).to_arg()], "-789");
    formats("%-*o", &mut [6.to_arg(), 123.to_arg()], "173   ");
    formats("%.*x", &mut [(-2).to_arg(), 255.to_arg()], "ff");
    formats("%-*X", &mut [7.to_arg(), 255.to_arg()], "FF     ");
    formats("%.*u", &mut [(-5).to_arg(), 5000.to_arg()], "5000");

    formats("%*f", &mut [(-12).to_arg(), 78.9.to_arg()], "78.900000   ");
    formats(
        "%*g",
        &mut [(-10).to_arg(), 12345.678.to_arg()],
        "12345.7   ",
    );
    formats(
        "%-*e",
        &mut [15.to_arg(), 0.00012.to_arg()],
        "1.200000e-04   ",
    );
    formats(
        "%-*e",
        &mut [(-15).to_arg(), 0.00012.to_arg()],
        "1.200000e-04   ",
    );
    formats("%.*G", &mut [(-2).to_arg(), 123.456.to_arg()], "123.456");
    formats(
        "%-*E",
        &mut [14.to_arg(), 123_456.789.to_arg()],
        "1.234568E+05  ",
    );
    formats(
        "%-*E",
        &mut [(-14).to_arg(), 123_456.789.to_arg()],
        "1.234568E+05  ",
    );
    formats("%.*f", &mut [(-6).to_arg(), 3.14159.to_arg()], "3.141590");

    formats(
        "%*.*f",
        &mut [(-12).to_arg(), (-6).to_arg(), 78.9.to_arg()],
        "78.900000   ",
    );
    formats(
        "%*.*g",
        &mut [(-10).to_arg(), (-3).to_arg(), 12345.678.to_arg()],
        "12345.7   ",
    );
    formats(
        "%*.*e",
        &mut [(-15).to_arg(), (-8).to_arg(), 0.00012.to_arg()],
        "1.200000e-04   ",
    );
    formats(
        "%*.*E",
        &mut [(-14).to_arg(), (-4).to_arg(), 123_456.789.to_arg()],
        "1.234568E+05  ",
    );

    formats(
        "%*.*d",
        &mut [(-6).to_arg(), (-4).to_arg(), 2024.to_arg()],
        "2024  ",
    );
    formats(
        "%*.*x",
        &mut [(-8).to_arg(), (-3).to_arg(), 255.to_arg()],
        "ff      ",
    );

    formats(
        "%*.*f",
        &mut [(-10).to_arg(), (-2).to_arg(), 3.14159.to_arg()],
        "3.141590  ",
    );
    formats(
        "%*.*g",
        &mut [(-12).to_arg(), (-5).to_arg(), 123.456.to_arg()],
        "123.456     ",
    );
    formats(
        "%*.*e",
        &mut [(-14).to_arg(), (-3).to_arg(), 0.000_789.to_arg()],
        "7.890000e-04  ",
    );
    formats(
        "%*.*E",
        &mut [(-16).to_arg(), (-5).to_arg(), 98765.4321.to_arg()],
        "9.876543E+04    ",
    );
}

/// Verifies: REQ-SHELL-227. Technique: boundary (`i32::MAX` + 1 and
/// `usize::MAX`, written and taken by `*`). Oracle: invariant (a precision
/// is an `int` in C: one beyond its range is refused, never wrapped).
#[test]
fn a_precision_beyond_the_largest_int_is_refused_as_overflow() {
    // Disallow precisions larger than i32::MAX.
    refuses(
        "%.*g",
        &mut [usize::MAX.to_arg(), 1.0.to_arg()],
        &Error::Overflow,
    );
    refuses(
        "%.2147483648g",
        &mut [usize::MAX.to_arg(), 1.0.to_arg()],
        &Error::Overflow,
    );
    refuses(
        "%.*g",
        &mut [
            (usize::try_from(i32::MAX).unwrap() + 1).to_arg(),
            1.0.to_arg(),
        ],
        &Error::Overflow,
    );
    refuses(
        "%.2147483648g",
        &mut [
            (usize::try_from(i32::MAX).unwrap() + 1).to_arg(),
            1.0.to_arg(),
        ],
        &Error::Overflow,
    );
}

/// Verifies: REQ-SHELL-224, REQ-SHELL-227. Technique: boundary (the
/// precision `i32::MAX` and one beyond it). Oracle: specification (ISO C
/// 7.21.6.1p8, `g`: trailing zeros removed, so a double is written in its
/// exact digits).
#[test]
fn the_largest_precision_in_general_style_writes_only_the_digits_there_are() {
    let f = 1e-100;
    assert_eq!(width_of("%.2147483647g", &mut [f.to_arg()]), 288);
    assert_eq!(width_of("%.*g", &mut [i32::MAX.to_arg(), f.to_arg()]), 288);
    formats(
        "%.*g",
        &mut [i32::MAX.to_arg(), 2.0_f64.powi(-4).to_arg()],
        "0.0625",
    );

    refuses(
        "%.*g",
        &mut [usize::MAX.to_arg(), f.to_arg()],
        &Error::Overflow,
    );
    refuses("%.2147483648g", &mut [f.to_arg()], &Error::Overflow);
}

/// Verifies: REQ-SHELL-224. Technique: partition (a letter of one column,
/// a flag of two characters and a family of seven, a letter outside the
/// Basic Multilingual Plane, a combining sequence and a wide letter),
/// boundary (each at the precision's edge). Oracle: specification
/// (D-20270101-2317: the terminal counts one character at a time, so a
/// precision cuts before the first character whose columns would pass it;
/// a field width counts columns; the columns atomos-terminal-text's, each
/// character's summed: a regional indicator two, a ZERO WIDTH JOINER and a
/// combining mark none, a CJK ideograph two).
#[test]
fn strings_are_measured_by_their_columns_and_cut_one_character_at_a_time() {
    // LATIN SMALL LETTER O WITH DIAERESIS, one column; the flag of the
    // United Nations (REGIONAL INDICATOR SYMBOL LETTERS U and N), two
    // characters of two columns each; CUNEIFORM SIGN LUGAL OPPOSING LUGAL, a
    // letter outside the Basic Multilingual Plane, of one column; and a
    // family (MAN, MAN, GIRL, GIRL joined by ZERO WIDTH JOINERs), eight.
    formats("%3s", &mut ["\u{f6}".to_arg()], "  \u{f6}");
    formats(
        "%5s",
        &mut ["\u{1f1fa}\u{1f1f3}".to_arg()],
        " \u{1f1fa}\u{1f1f3}",
    );
    formats(
        "%3s",
        &mut ["\u{1f1fa}\u{1f1f3}".to_arg()],
        "\u{1f1fa}\u{1f1f3}",
    );
    formats(
        "%.4s",
        &mut ["\u{1f1fa}\u{1f1f3}\u{1f1fa}\u{1f1f3}".to_arg()],
        "\u{1f1fa}\u{1f1f3}",
    );
    // The cut falls between the flag's two characters, where the terminal
    // counts its columns: the first indicator's two fit, the second's do not.
    formats("%.3s", &mut ["\u{1f1fa}\u{1f1f3}".to_arg()], "\u{1f1fa}");
    formats(
        "%.5s",
        &mut ["a\u{1f1fa}\u{1f1f3}".to_arg()],
        "a\u{1f1fa}\u{1f1f3}",
    );
    formats("%.3s", &mut ["aa\u{1f1fa}\u{1f1f3}".to_arg()], "aa");
    formats("%3.3s", &mut ["aa\u{1f1fa}\u{1f1f3}".to_arg()], " aa");
    formats("%.1s", &mut ["\u{12219}a".to_arg()], "\u{12219}");
    let family = "\u{1f468}\u{200d}\u{1f468}\u{200d}\u{1f467}\u{200d}\u{1f467}";
    formats("%9.8s", &mut [family.to_arg()], &format!(" {family}"));
    // MAN's two columns and the JOINER's none fit in three; the second MAN's
    // would pass them. The field pads the two columns kept to three.
    formats("%3.3s", &mut [family.to_arg()], " \u{1f468}\u{200d}");
    // A combining sequence at the edge: LATIN SMALL LETTER E and COMBINING
    // ACUTE ACCENT, one column together; the accent, of no column, stays with
    // the letter it follows, and the next letter is cut.
    formats("%.1s", &mut ["e\u{301}x".to_arg()], "e\u{301}");
    formats("%3.1s", &mut ["e\u{301}x".to_arg()], "  e\u{301}");
    formats("%.0s", &mut ["e\u{301}".to_arg()], "");
    // A wide letter at the edge: CJK UNIFIED IDEOGRAPH-4E00, two columns, is
    // cut whole where only one is left, and kept where two are.
    formats("%.1s", &mut ["\u{4e00}".to_arg()], "");
    formats("%.2s", &mut ["a\u{4e00}".to_arg()], "a");
    formats("%3.2s", &mut ["a\u{4e00}".to_arg()], "  a");
    formats("%.3s", &mut ["a\u{4e00}b".to_arg()], "a\u{4e00}");
    // A control character takes no column: its field is padded whole.
    assert_eq!(width_of("%c", &mut [0.to_arg()]), 0);
    formats("%2c", &mut [0.to_arg()], "  \0");
    // A precision counts no column for a control character either: it keeps
    // more of a text with tabs or newlines than fish's widths kept.
    formats("%.3s", &mut ["a\tbcd".to_arg()], "a\tbc");
    formats("%.2s", &mut ["a\nbc".to_arg()], "a\nb");
}

/// Verifies: REQ-SHELL-227. Technique: partition (each refusal), boundary
/// (a width and precision beyond `usize`, code points about the
/// surrogates). Oracle: specification (ISO C 7.21.6.1p2 and p9 leave too
/// few arguments, an invalid specification and an argument of the wrong
/// type undefined, and fish refuses each, and the arguments left over,
/// which C ignores; POSIX.1-2024 `fprintf`: `'` applies to `i`, `d`, `u`,
/// `f`, `F`, `g` and `G` alone, of which fish takes the first five).
#[test]
fn invalid_directives_missing_or_extra_arguments_and_misfits_are_refused() {
    use Error::{BadArgType, BadFormatString, ExtraArg, MissingArg, Overflow};

    refuses("%", &mut [], &BadFormatString);
    refuses("%1", &mut [], &BadFormatString);
    refuses("%%%k", &mut [], &BadFormatString);
    refuses("%B", &mut [], &BadFormatString);
    refuses("%lC", &mut ['q'.to_arg()], &BadFormatString); // length modifier
    refuses("%lS", &mut ['q'.to_arg()], &BadFormatString); // length modifier
    refuses("%d", &mut [], &MissingArg);
    refuses("%d %u", &mut [1.to_arg()], &MissingArg);
    refuses("%*d", &mut [5.to_arg()], &MissingArg);
    refuses("%.*d", &mut [5.to_arg()], &MissingArg);
    refuses("%%", &mut [1.to_arg()], &ExtraArg);
    refuses(
        "%d %d",
        &mut [1.to_arg(), 2.to_arg(), 3.to_arg()],
        &ExtraArg,
    );
    refuses("%d", &mut ["abc".to_arg()], &BadArgType);
    refuses("%s", &mut [5.to_arg()], &BadArgType);
    refuses("%*d", &mut ["s".to_arg(), 5.to_arg()], &BadArgType);
    refuses("%.*d", &mut ["s".to_arg(), 5.to_arg()], &BadArgType);
    refuses("%18446744073709551616d", &mut [5.to_arg()], &Overflow);
    refuses("%.18446744073709551616d", &mut [5.to_arg()], &Overflow);
    // A `*` width is C's `int`: one beyond it, of either sign, is refused.
    refuses(
        "%*d",
        &mut [2_147_483_648_i64.to_arg(), 5.to_arg()],
        &Overflow,
    );
    refuses(
        "%*d",
        &mut [(-2_147_483_649_i64).to_arg(), 5.to_arg()],
        &Overflow,
    );

    // We allow passing an int for a float, but not a float for an int.
    formats("%f", &mut [3.to_arg()], "3.000000");
    refuses("%d", &mut [3.0.to_arg()], &BadArgType);

    // We allow passing an int for a char, reporting "overflow" for ints
    // which cannot be converted to char (treating surrogates as "overflow").
    formats("%c", &mut [0.to_arg()], "\0");
    formats("%c", &mut [u32::from('Z').to_arg()], "Z");
    refuses("%c", &mut [5.0.to_arg()], &BadArgType);
    refuses("%c", &mut [(-1).to_arg()], &Overflow);
    refuses("%c", &mut [u64::MAX.to_arg()], &Overflow);
    refuses("%c", &mut [0xD800.to_arg()], &Overflow);
    refuses("%c", &mut [0xD8FF.to_arg()], &Overflow);

    // Apostrophe only works for d,u,i,f,F
    refuses("%'c", &mut [0.to_arg()], &BadFormatString);
    refuses("%'o", &mut [0.to_arg()], &BadFormatString);
    refuses("%'x", &mut [0.to_arg()], &BadFormatString);
    refuses("%'X", &mut [0.to_arg()], &BadFormatString);
    refuses("%'n", &mut [0.to_arg()], &BadFormatString);
    refuses("%'a", &mut [0.to_arg()], &BadFormatString);
    refuses("%'A", &mut [0.to_arg()], &BadFormatString);
    refuses("%'e", &mut [0.to_arg()], &BadFormatString);
    refuses("%'E", &mut [0.to_arg()], &BadFormatString);
    refuses("%'g", &mut [0.to_arg()], &BadFormatString);
    refuses("%'G", &mut [0.to_arg()], &BadFormatString);
}

/// Asserts that `format` makes `expected` of `arg` in `locale`.
#[track_caller]
fn formats_in<'a>(expected: &str, locale: &Locale, format: &str, arg: impl ToArg<'a>) {
    let mut target = String::new();
    let len = sprintf_locale(&mut target, format, locale, &mut [arg.to_arg()])
        .expect("printf formats its argument");
    assert_eq!(len, target.len());
    assert_eq!(target, expected);
}

/// Verifies: REQ-SHELL-224. Technique: partition (each conversion that
/// groups, with padding, a sign and a precision). Oracle: specification
/// (POSIX.1-2024 `fprintf`: the radix character and `'` grouping by
/// `LC_NUMERIC`, the padding zeros never grouped).
#[test]
fn a_locale_gives_the_decimal_point_and_groups_the_digits_by_its_separator() {
    let mut locale = C_LOCALE;
    locale.decimal_point = ',';
    locale.thousands_sep = Some('!');
    locale.grouping = [3, 1, 0, 0];

    formats_in("-46,380000", &locale, "%f", -46.38);
    formats_in("00000001,200", &locale, "%012.3f", 1.2);
    formats_in("1234", &locale, "%d", 1234);
    formats_in("0x1,9p+3", &locale, "%a", 12.5);
    formats_in("12345!6!789", &locale, "%'d", 123_456_789);
    formats_in("123!4!567", &locale, "%'d", 1_234_567);
    formats_in("214748!3!647", &locale, "%'u", 2_147_483_647);
    formats_in("-123!4!567", &locale, "%'i", -1_234_567);
    formats_in("-123!4!567,890000", &locale, "%'f", -1_234_567.89);
    formats_in("123!4!567,8899999999", &locale, "%'.10f", 1_234_567.89);
    formats_in("12!3!456,789", &locale, "%'.3F", 123_456.789);
    formats_in("00000000001!234", &locale, "%'015d", 1234);
    formats_in("1!2!345", &locale, "%'7d", 12345);
    formats_in(" 1!2!345", &locale, "%'8d", 12345);
    formats_in("+1!2!345", &locale, "%'+d", 12345);

    // Thousands seps count as width, and so remove some leading zeros.
    // Padding does NOT use thousands sep.
    formats_in("0001234567", &EN_US_LOCALE, "%010d", 1_234_567);
    formats_in("01,234,567", &EN_US_LOCALE, "%'010d", 1_234_567);
    formats_in(
        "000000000000000001,222,333,444",
        &EN_US_LOCALE,
        "%'0.30d",
        1_222_333_444,
    );
}

/// A finite double drawn from every bit pattern, so that subnormal, huge and
/// tiny values come as often as their share of the patterns; a pattern that
/// is no finite number is drawn again.
fn finite_doubles() -> impl Strategy<Value = f64> {
    any::<u64>()
        .prop_map(f64::from_bits)
        .prop_filter("a finite double", |value| value.is_finite())
}

/// C's `%.*f` of `value` (ISO C 7.21.6.1p8: the decimal digits, `precision`
/// of them after the point, correctly rounded), by the standard library's
/// exact decimal formatting, which rounds a tie to even as C's default
/// rounding mode does.
fn c_fixed(value: f64, precision: usize) -> String {
    format!("{value:.precision$}")
}

/// C's `%.*e` of `value` (ISO C 7.21.6.1p8: one digit before the point,
/// `precision` after, then `e`, the exponent's sign and at least two of its
/// digits), from the standard library's exact `{:e}`, which writes the
/// exponent bare (`1.5e2` for C's `1.5e+02`).
fn c_exponent(value: f64, precision: usize) -> String {
    let written = format!("{value:.precision$e}");
    let (mantissa, exponent) = written
        .split_once('e')
        .expect("the standard library writes an exponent");
    let exponent: i32 = exponent.parse().expect("the exponent is a number");
    let sign = if exponent < 0 { '-' } else { '+' };
    format!("{mantissa}e{sign}{:02}", exponent.unsigned_abs())
}

/// `text` without the zeros that end its fraction, and without the point
/// where no digit of the fraction remains: `%g`'s cut, its `#` flag unset.
fn without_trailing_zeros(text: &str) -> &str {
    if text.contains('.') {
        text.trim_end_matches('0').trim_end_matches('.')
    } else {
        text
    }
}

/// C's `%.*g` of `value`, by the standard's own rule (ISO C 7.21.6.1p8):
/// with P the precision (1 where it is 0) and X the exponent `%e` writes at
/// precision P - 1, the style `f` at precision P - 1 - X where P > X >= -4,
/// else `e` at precision P - 1; then the zeros that end the fraction cut,
/// and the point with them where nothing follows it.
fn c_general(value: f64, precision: usize) -> String {
    let significant = precision.max(1);
    let exponent_style = c_exponent(value, significant - 1);
    let (mantissa, exponent) = exponent_style
        .split_once('e')
        .expect("an exponent style has its exponent");
    let exponent: i64 = exponent.parse().expect("the exponent is a number");
    let significant = i64::try_from(significant).expect("a precision of the tests is small");
    if significant > exponent && exponent >= -4 {
        let fraction = usize::try_from(significant - 1 - exponent)
            .expect("P > X makes P - 1 - X no less than nought");
        without_trailing_zeros(&c_fixed(value, fraction)).to_owned()
    } else {
        format!(
            "{}e{}",
            without_trailing_zeros(mantissa),
            &exponent_style[mantissa.len() + 1..]
        )
    }
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    /// Verifies: REQ-SHELL-224. Technique: property, differential (finite
    /// doubles of every bit pattern, precisions 0 to 24). Oracle: reference
    /// (the standard library's exact decimal digits, correctly rounded) under
    /// specification (ISO C 7.21.6.1p8's forms of `f`, `e` and `g` written from
    /// them: `c_fixed`, `c_exponent`, `c_general`).
    #[test]
    fn every_decimal_floating_conversion_writes_the_digits_the_c_standard_defines(
        value in finite_doubles(),
        precision in 0..=24_usize,
    ) {
        for (format, upper, expected) in [
            ("%.*f", "%.*F", c_fixed(value, precision)),
            ("%.*e", "%.*E", c_exponent(value, precision)),
            ("%.*g", "%.*G", c_general(value, precision)),
        ] {
            let written = formatted(format, &mut [precision.to_arg(), value.to_arg()]);
            prop_assert_eq!(&written, &expected, "{}", format);
            let written = formatted(upper, &mut [precision.to_arg(), value.to_arg()]);
            prop_assert_eq!(written, expected.to_uppercase(), "{}", upper);
        }
    }
}

/// Verifies: REQ-SHELL-224. Technique: boundary (ties of the last
/// digit, nought of either sign, the precision 0, the `#` flag). Oracle:
/// specification (ISO C 7.21.6.1p8: a value rounded to its precision as
/// the rounding mode, to nearest with ties to even, rounds it; `%g` keeps
/// the trailing zeros and the point under `#`).
#[test]
fn decimal_conversions_round_a_tie_to_even_and_keep_the_sign_of_nought() {
    formats("%.0f", &mut [0.5.to_arg()], "0");
    formats("%.0f", &mut [1.5.to_arg()], "2");
    formats("%.0f", &mut [2.5.to_arg()], "2");
    formats("%.1f", &mut [0.25.to_arg()], "0.2");
    formats("%.1f", &mut [0.375.to_arg()], "0.4");
    formats("%.0e", &mut [2.5.to_arg()], "2e+00");
    formats("%.2f", &mut [(-0.0).to_arg()], "-0.00");
    formats("%e", &mut [(-0.0).to_arg()], "-0.000000e+00");
    formats("%g", &mut [(-0.0).to_arg()], "-0");
    formats("%g", &mut [100_000.0.to_arg()], "100000");
    formats("%g", &mut [1_000_000.0.to_arg()], "1e+06");
    formats("%g", &mut [0.0001.to_arg()], "0.0001");
    formats("%g", &mut [0.000_01.to_arg()], "1e-05");
    formats("%#g", &mut [1.0.to_arg()], "1.00000");
    formats("%#.0f", &mut [1.0.to_arg()], "1.");
    formats("%e", &mut [1e300.to_arg()], "1.000000e+300");
    // The digits beyond the precision count in its rounding, however small
    // the value: fish computed too few of them and wrote ...187 here.
    formats(
        "%.8e",
        &mut [1.546_031_876_613_831_2e-196.to_arg()],
        "1.54603188e-196",
    );
}

/// The double the C standard's `%a` text `written` stands for: `[-]0xh.hhhp+-d`
/// read back, its digits by the standard library's digit values. `None`
/// where the text has not that form.
fn hexadecimal_value(written: &str) -> Option<f64> {
    let (negative, unsigned) = match written.strip_prefix('-') {
        Some(unsigned) => (true, unsigned),
        None => (false, written),
    };
    let (digits, exponent) = unsigned.strip_prefix("0x")?.split_once('p')?;
    let exponent: i32 = exponent.parse().ok()?;
    let (whole, fraction) = digits.split_once('.').unwrap_or((digits, ""));
    let mut mantissa = 0_u64;
    for digit in whole.chars().chain(fraction.chars()) {
        mantissa = mantissa * 16 + u64::from(digit.to_digit(16)?);
    }
    let fraction_bits = 4 * i32::try_from(fraction.len()).ok()?;
    // Scaled in two halves, each a power of two a double holds exactly, so
    // that no step rounds or leaves the range of the normal numbers early.
    let scale = exponent - fraction_bits;
    let half = scale / 2;
    #[expect(
        clippy::cast_precision_loss,
        reason = "at most 14 hexadecimal digits of 53 bits: a double holds the mantissa exactly"
    )]
    let magnitude = mantissa as f64 * 2.0_f64.powi(half) * 2.0_f64.powi(scale - half);
    Some(if negative { -magnitude } else { magnitude })
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    /// Verifies: REQ-SHELL-224. Technique: property (normal doubles of every
    /// exponent). Oracle: specification (ISO C 7.21.6.1p8: `%a` without a
    /// precision writes the value exactly, one hexadecimal digit before the
    /// point, the exponent of two in decimal).
    #[test]
    fn a_hexadecimal_floating_conversion_without_a_precision_writes_the_value_exactly(
        value in finite_doubles().prop_filter("a normal double", |value| value.is_normal()),
    ) {
        let written = formatted("%a", &mut [value.to_arg()]);
        prop_assert!(
            written.trim_start_matches('-').starts_with("0x1"),
            "{}: not one digit 1 before the point",
            written
        );
        prop_assert_eq!(
            hexadecimal_value(&written).map(f64::to_bits),
            Some(value.to_bits()),
            "{} reads back otherwise",
            written
        );
    }
}

/// Verifies: REQ-SHELL-224. Technique: boundary (the least
/// subnormal, the greatest double, a power of two, ties of the last digit
/// either way, a carry into the leading digit, the `#` flag and the
/// capitals). Oracle: specification (ISO C 7.21.6.1p8's `a` and `A`; ties
/// to even as the default rounding mode; musl's leading digit 1 for every
/// value but nought, as fish documents its printf after musl).
#[test]
fn a_hexadecimal_floating_conversion_rounds_to_its_precision_as_c_defines() {
    for (format, value, expected) in [
        ("%a", 1.0, "0x1p+0"),
        ("%a", 0.5, "0x1p-1"),
        ("%a", -2.0, "-0x1p+1"),
        ("%a", 1.5, "0x1.8p+0"),
        ("%a", f64::from_bits(1), "0x1p-1074"),
        ("%a", f64::MAX, "0x1.fffffffffffffp+1023"),
        ("%a", PI, "0x1.921fb54442d18p+1"),
        ("%a", -0.0, "-0x0p+0"),
        ("%A", 1.5, "0X1.8P+0"),
        ("%.0a", 1.5, "0x2p+0"),
        ("%.0a", 1.25, "0x1p+0"),
        ("%.1a", 1.031_25, "0x1.0p+0"),
        ("%.1a", 1.093_75, "0x1.2p+0"),
        ("%.1a", 1.968_75, "0x2.0p+0"),
        ("%.3a", 1.0, "0x1.000p+0"),
        ("%#a", 1.0, "0x1.p+0"),
        ("%#.0a", 2.0, "0x1.p+1"),
        ("%+a", 1.0, "+0x1p+0"),
        ("% a", 1.0, " 0x1p+0"),
        ("%10a", 1.0, "    0x1p+0"),
        ("%-10a", 1.0, "0x1p+0    "),
        ("%010a", 1.0, "0x00001p+0"),
    ] {
        formats(format, &mut [value.to_arg()], expected);
    }
}

/// Verifies: REQ-SHELL-224. Technique: partition (a negative value, the
/// flags `+` and space, and neither). Oracle: specification (ISO C
/// 7.21.6.1p6 and p8, `A`: a minus sign before a negative value, a `+` or
/// a space before a positive one as the flags ask, then `0X`, the digits
/// and `P` in upper case; 0.75 is 0x1.8p-1).
#[test]
fn the_capital_hexadecimal_floating_conversion_takes_the_sign_and_its_flags() {
    formats("%A", &mut [(-2.0).to_arg()], "-0X1P+1");
    formats("%+A", &mut [2.0.to_arg()], "+0X1P+1");
    formats("% A", &mut [2.0.to_arg()], " 0X1P+1");
    formats("%A", &mut [0.75.to_arg()], "0X1.8P-1");
    formats("%+A", &mut [(-0.75).to_arg()], "-0X1.8P-1");
}

/// Verifies: REQ-SHELL-224. Technique: partition (an infinity of either
/// sign and a NaN, under each floating conversion in either case). Oracle:
/// specification (ISO C 7.21.6.1p8: an infinity written in the style
/// `[-]inf` and a NaN in the style `[-]nan`, by `e`, `g` and `a` as by
/// `f`, and as `INF` and `NAN` by `F`, `E`, `G` and `A`; the styles musl
/// chooses, as fish documents its printf after musl).
#[test]
fn infinities_and_nans_are_written_in_the_case_of_their_conversion() {
    for (lower, upper) in [("%f", "%F"), ("%e", "%E"), ("%g", "%G"), ("%a", "%A")] {
        formats(lower, &mut [f64::INFINITY.to_arg()], "inf");
        formats(lower, &mut [f64::NEG_INFINITY.to_arg()], "-inf");
        formats(lower, &mut [f64::NAN.to_arg()], "nan");
        formats(upper, &mut [f64::INFINITY.to_arg()], "INF");
        formats(upper, &mut [f64::NEG_INFINITY.to_arg()], "-INF");
        formats(upper, &mut [f64::NAN.to_arg()], "NAN");
    }
}

/// Verifies: REQ-SHELL-224. Technique: partition (an unsigned integer),
/// boundary (`u64::MAX`, beyond a double's 53 bits). Oracle: specification
/// (ISO C 6.3.1.4p2: an integer converted to a floating type is the value
/// itself where the type holds it, else a neighbouring value, here the
/// nearest as Rust's `as` rounds: 2^64 = 18446744073709551616 for
/// `u64::MAX`).
#[test]
fn an_unsigned_integer_is_written_by_a_floating_conversion_as_its_nearest_double() {
    formats("%f", &mut [3_u32.to_arg()], "3.000000");
    formats("%.1e", &mut [u64::MAX.to_arg()], "1.8e+19");
    formats("%.0f", &mut [u64::MAX.to_arg()], "18446744073709551616");
}

/// Verifies: REQ-SHELL-224. Technique: partition (each kind of string
/// argument: borrowed and owned, narrow and wide, and an I/O error).
/// Oracle: specification (ISO C 7.21.6.1p8, `s`: the characters of the
/// string, no more than the precision, padded to the field; an
/// `std::io::Error` made by `other` displays the message it was made
/// with).
#[test]
fn a_string_conversion_writes_borrowed_owned_narrow_and_wide_strings_and_an_error() {
    formats("%s", &mut [utf32str!("wide").to_arg()], "wide");
    formats("%5.2s", &mut [utf32str!("wide").to_arg()], "   wi");
    formats("%s", &mut [Arg::String("owned".to_owned())], "owned");
    formats(
        "%s",
        &mut [Arg::WString(Utf32String::from_str("owned wide"))],
        "owned wide",
    );
    let error = std::io::Error::other("disk full");
    formats("%s!", &mut [(&error).to_arg()], "disk full!");
}

/// Verifies: REQ-SHELL-227. Technique: partition (a count, a hexadecimal
/// and a floating conversion, each handed an argument of another type).
/// Oracle: specification (ISO C 7.21.6.1p9: an argument not of the type
/// its conversion asks for is undefined, and fish refuses it).
#[test]
fn a_count_hexadecimal_or_floating_conversion_refuses_an_argument_of_another_type() {
    use Error::BadArgType;

    refuses("%n", &mut [5.to_arg()], &BadArgType);
    refuses("%x", &mut ["ff".to_arg()], &BadArgType);
    refuses("%X", &mut [1.5.to_arg()], &BadArgType);
    refuses("%f", &mut ["1.5".to_arg()], &BadArgType);
    refuses("%a", &mut ["1.5".to_arg()], &BadArgType);
}
