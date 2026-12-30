// SPDX-License-Identifier: GPL-2.0-only
// Modified for atomos (the atomos Shell, aosh) on 2026-12-29 (GPLv2 2(a) notice).
//! Follows `fish-shell`: `src/builtins/echo.rs`; the option reader without its
//! `panic!` arms, no `unwrap`, its names by atomos's rules and its tests added.
//!
//! The `echo` builtin: writes its arguments, separated by spaces and ended
//! by a newline, and with `-e` its backslash escapes interpreted
//! (`doc_src/cmds/echo.rst`).

use atomos_aosh_widestring::encode_byte_to_char;

use super::prelude::*;

/// What `echo`'s options ask.
#[derive(Debug, Clone, Copy)]
struct Options {
    print_newline: bool,
    print_spaces: bool,
    interpret_special_chars: bool,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            print_newline: true,
            print_spaces: true,
            interpret_special_chars: false,
        }
    }
}

const SHORT_OPTS: &wstr = L!("+Eens");
const LONG_OPTS: &[WOption] = &[];

/// Reads `echo`'s options, and gives back what they ask and the index of
/// the first argument to write. A word that is not wholly options is the
/// first argument, written as it is, with the options before it.
fn parse_options(args: &mut [&wstr]) -> (Options, usize) {
    let mut opts = Options::default();

    let mut oldopts = opts;
    let mut oldoptind = 0;

    let mut w = WGetopter::new(SHORT_OPTS, LONG_OPTS, args);
    while let Some(c) = w.next_opt() {
        match c {
            'n' => opts.print_newline = false,
            'e' => opts.interpret_special_chars = true,
            's' => opts.print_spaces = false,
            'E' => opts.interpret_special_chars = false,
            // '?', an unknown option: the only other answer WGetopter gives.
            _ => return (oldopts, w.wopt_index - 1),
        }

        // Super cheesy: We keep an old copy of the option state around,
        // so we can revert it in case we get an argument like
        // "-n foo".
        // We need to keep it one out-of-date so we can ignore the *last* option.
        // (this might be an issue in wgetopt, but that's a whole other can of worms
        //  and really only occurs with our weird "put it back" option parsing)
        if w.wopt_index == oldoptind + 2 {
            oldopts = opts;
            oldoptind = w.wopt_index;
        }
    }

    (opts, w.wopt_index)
}

/// Parse a numeric escape sequence in `s`, returning the number of characters consumed and the
/// resulting value. Supported escape sequences:
///
/// - `0nnn`: octal value, zero to three digits
/// - `nnn`: octal value, one to three digits
/// - `xhh`: hex value, one to two digits
fn parse_numeric_sequence<I>(chars: I) -> Option<(usize, u8)>
where
    I: IntoIterator<Item = char>,
{
    let mut chars = chars.into_iter().peekable();

    let first = *chars.peek()?;
    // The base, the most digits, and the first character of the digits.
    let (base, max_digits, start): (u8, usize, usize) = if first.is_digit(8) {
        // If the first digit is a 0, we allow four digits (including that zero); otherwise, we
        // allow 3.
        (8, if first == '0' { 4 } else { 3 }, 0)
    } else if first == 'x' {
        (16, 2, 1)
    } else {
        return None;
    };

    let mut value: u8 = 0;
    let mut digits = 0;
    // In base 8 or 16 every digit fits a byte.
    for digit in chars.skip(start).take(max_digits).map_while(|c| {
        c.to_digit(base.into())
            .and_then(|digit| u8::try_from(digit).ok())
    }) {
        value = value.wrapping_mul(base).wrapping_add(digit);
        digits += 1;
    }

    // We succeeded if we consumed at least one digit.
    (digits > 0).then_some((start + digits, value))
}

/// Runs `echo`: writes its arguments.
///
/// Bash only respects `-n` if it's the first argument. We'll do the same. We also support a new,
/// fish specific, option `-s` to mean "no spaces".
///
/// # Errors
///
/// None: `echo` always succeeds.
pub fn echo(_parser: &mut Parser, streams: &mut IoStreams, args: &mut [&wstr]) -> BuiltinResult {
    let (opts, optind) = parse_options(args);

    // The special character \c can be used to indicate no more output.
    let mut output_stopped = false;

    // We buffer output so we can write in one go,
    // this matters when writing to an fd.
    let mut out = WString::new();
    let args_to_echo = &args[optind..];
    'outer: for (index, arg) in args_to_echo.iter().enumerate() {
        if opts.print_spaces && index > 0 {
            out.push(' ');
        }

        let mut chars = arg.chars().peekable();
        while let Some(c) = chars.next() {
            if !opts.interpret_special_chars || c != '\\' {
                // Not an escape.
                out.push(c);
                continue;
            }

            let Some(next_char) = chars.peek() else {
                // Incomplete escape sequence is echoed verbatim
                out.push('\\');
                break;
            };

            // Most escapes consume one character in addition to the backslash; the numeric
            // sequences may consume more, while an unrecognized escape sequence consumes none.
            let mut consumed = 1;

            let escaped = match next_char {
                'a' => '\x07',
                'b' => '\x08',
                'e' => '\x1B',
                'f' => '\x0C',
                'n' => '\n',
                'r' => '\r',
                't' => '\t',
                'v' => '\x0B',
                '\\' => '\\',
                'c' => {
                    output_stopped = true;
                    break 'outer;
                }
                _ => {
                    // Octal and hex escape sequences.
                    if let Some((digits_consumed, narrow_val)) =
                        parse_numeric_sequence(chars.clone())
                    {
                        consumed = digits_consumed;
                        // The narrow_val is a literal byte that we want to output
                        // (fish-shell issue 1894).
                        encode_byte_to_char(narrow_val)
                    } else {
                        consumed = 0;
                        '\\'
                    }
                }
            };

            // Skip over characters that were part of this escape sequence (after the backslash
            // that was consumed by the `while` loop).
            for _ in 0..consumed {
                _ = chars.next();
            }

            out.push(escaped);
        }
    }

    if opts.print_newline && !output_stopped {
        out.push('\n');
    }

    if !out.is_empty() {
        streams.out.append(&out);
    }

    Ok(SUCCESS)
}

#[cfg(test)]
mod tests {
    use crate::builtins::tests::ran;

    mod plain {
        use super::ran;

        /// Verifies: REQ-SHELL-77. Technique: partition. Oracle: specification.
        #[test]
        fn echo_writes_its_arguments_separated_by_spaces_and_ended_by_a_newline() {
            let ran = ran("echo 'Hello World' two; echo; echo -n");
            assert_eq!(
                (ran.output.as_str(), ran.status),
                ("Hello World two\n\n", 0)
            );
        }

        /// Verifies: REQ-SHELL-77. Technique: partition. Oracle: specification.
        #[test]
        fn no_newline_and_no_spaces_are_asked_by_n_and_s() {
            let ran = ran("echo -n a b; echo -s a b; echo -ns c d; echo -sn e f");
            assert_eq!(ran.output, "a bab\ncdef");
        }

        /// Verifies: REQ-SHELL-77. Technique: partition. Oracle: specification.
        #[test]
        fn a_double_dash_ends_the_options_and_is_not_written() {
            let ran = ran("echo -- -n; echo -n -- -e x");
            assert_eq!(ran.output, "-n\n-e x");
        }

        /// Verifies: REQ-SHELL-77. Technique: partition. Oracle: specification.
        #[test]
        fn a_word_that_is_not_wholly_options_is_written_as_it_is() {
            // The options before the word still count, the word's own not.
            let ran = ran("echo -nx hi; echo -n -nx hi; echo; echo -s -nx a b");
            assert_eq!(ran.output, "-nx hi\n-nx hi\n-nxab\n");
        }
    }

    mod escapes {
        use super::ran;

        /// Verifies: REQ-SHELL-78. Technique: partition. Oracle: specification.
        #[test]
        fn every_documented_escape_is_interpreted_under_e() {
            let ran = ran(r"echo -e 'a\\\\b\ab\bb\eb\fb\nb\rb\tb\vb'");
            assert_eq!(ran.output, "a\\b\x07b\x08b\x1bb\x0cb\nb\rb\tb\x0bb\n");
        }

        /// Verifies: REQ-SHELL-350. Technique: partition. Oracle: specification.
        #[test]
        fn escapes_are_written_as_they_are_by_default_and_under_capital_e() {
            let ran = ran(r"echo 'a\nb'; echo -e -E 'a\nb'");
            assert_eq!(ran.output, "a\\nb\na\\nb\n");
        }

        /// Verifies: REQ-SHELL-78. Technique: boundary. Oracle: specification.
        #[test]
        fn octal_and_hexadecimal_escapes_write_the_byte_they_name() {
            // \0NNN takes up to three digits after the zero, \NNN three,
            // \xHH two; the next digit is text.
            let bytes = ran(r"echo -e '\0101\01010\101\1010\x41\x414\0\x7e'");
            assert_eq!(bytes.output, "AA0AA0AA4\0~\n");
            // Two bytes that make one character in UTF-8 are that character.
            let utf8 = ran(r"echo -e '\xc3\xa9\303\251'");
            assert_eq!(utf8.output, "\u{e9}\u{e9}\n");
        }

        /// Verifies: REQ-SHELL-78. Technique: partition. Oracle: specification.
        ///
        /// The oracle for `\xg`: echo.rst gives `\xHH` 1 to 2 hexadecimal
        /// digits, and fish 4.10.0's own parser says an escape takes "at
        /// least one digit", so a `\x` with none is no escape and keeps its
        /// backslash (fish wrote a NUL byte there).
        #[test]
        fn an_unknown_or_incomplete_escape_keeps_its_backslash() {
            let ran = ran(r"echo -e 'a\qb' '\xg' 'c\\' '\9'");
            assert_eq!(ran.output, "a\\qb \\xg c\\ \\9\n");
        }

        /// Verifies: REQ-SHELL-78. Technique: partition. Oracle: specification.
        #[test]
        fn backslash_c_ends_the_output_and_its_newline() {
            let ran = ran(r"echo -e 'a\cb' c; echo next");
            assert_eq!(ran.output, "anext\n");
        }
    }
}
