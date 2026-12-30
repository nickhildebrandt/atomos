// SPDX-License-Identifier: GPL-2.0-only
// Modified for atomos (the atomos Shell, aosh) on 2026-12-29 (GPLv2 2(a) notice).
// printf - format and print data
// Copyright (C) 1990-2007 Free Software Foundation, Inc.
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License as published by
// the Free Software Foundation; either version 2, or (at your option)
// any later version.
//
// This program is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
// GNU General Public License for more details.
//
// You should have received a copy of the GNU General Public License
// along with this program; if not, write to the Free Software Foundation,
// Inc., 51 Franklin Street, Fifth Floor, Boston, MA 02110-1301, USA.  */
// Usage: printf format [argument...]
//
// A front end to the printf function that lets it be used from the shell.
//
// Backslash escapes:
//
// \" = double quote
// \\ = backslash
// \a = alert (bell)
// \b = backspace
// \c = produce no further output
// \e = escape
// \f = form feed
// \n = new line
// \r = carriage return
// \t = horizontal tab
// \v = vertical tab
// \ooo = octal number (ooo is 1 to 3 digits)
// \xhh = hexadecimal number (hhh is 1 to 2 digits)
// \uhhhh = 16-bit Unicode character (hhhh is 4 digits)
// \Uhhhhhhhh = 32-bit Unicode character (hhhhhhhh is 8 digits)
//
// Additional directive:
//
// %b = print an argument string, interpreting backslash escapes,
//   except that octal escapes are of the form \0 or \0ooo.
//
// The `format' argument is re-used as many times as necessary
// to convert all of the given arguments.
//
// David MacKenzie <djm@gnu.ai.mit.edu>
//! Follows `fish-shell`: `src/builtins/printf.rs`; its directive reading split
//! into functions, its panics and unwraps cut, its items documented and tests
//! added.

// This file has been imported from source code of printf command in GNU Coreutils version 6.9.

//! The `printf` builtin: prints its arguments by a format string as
//! `printf(3)` does, the format reused until every argument is printed,
//! with the backslash escapes and `%b` of the documentation
//! (`doc_src/cmds/printf.rst`).

use std::ffi::c_int;

use atomos_aosh_printf::{Arg, ToArg, sprintf_locale};
use atomos_aosh_widestring::{decode_byte_from_char, encode_byte_to_char};

use super::prelude::*;
use crate::builtins;
use crate::locale::{Locale, get_numeric_locale};
use crate::wutil::{
    self,
    wcstod::wcstod,
    wcstoi::{Options as WcstoiOpts, wcstoi_partial},
    wstr_offset_in,
};
use crate::{error_format, error_text};

/// Return true if `c` is an octal digit.
fn is_octal_digit(c: char) -> bool {
    ('0'..='7').contains(&c)
}

/// Return true if `c` is a decimal digit.
fn iswdigit(c: char) -> bool {
    c.is_ascii_digit()
}

/// Return true if `c` is a hexadecimal digit.
fn iswxdigit(c: char) -> bool {
    c.is_ascii_hexdigit()
}

/// The kinds of conversion `printf` knows, each by the type its argument
/// is converted to.
#[derive(Clone, Copy)]
enum Conversion {
    /// `%d` and `%i`: a signed integer.
    Signed,
    /// `%o`, `%u`, `%x` and `%X`: an unsigned integer.
    Unsigned,
    /// `%a`, `%A`, `%e`, `%E`, `%f`, `%F`, `%g` and `%G`: a floating-point number.
    Float,
    /// `%c`: the argument's first character.
    Character,
    /// `%s`: the argument as it is.
    Text,
}

impl Conversion {
    /// The kind of the conversion character `conversion`, or none where
    /// `printf` knows no such conversion.
    fn of(conversion: char) -> Option<Self> {
        match conversion {
            'd' | 'i' => Some(Self::Signed),
            'o' | 'u' | 'x' | 'X' => Some(Self::Unsigned),
            'a' | 'A' | 'e' | 'E' | 'f' | 'F' | 'g' | 'G' => Some(Self::Float),
            'c' => Some(Self::Character),
            's' => Some(Self::Text),
            _ => None,
        }
    }
}

/// The conversions a directive may end in, and which of them its flags
/// and precision leave allowed: `allowed['x']` is true if `%x` is.
type Allowed = [bool; 256];

/// One run of `printf`: its streams, its status, and what it has yet to
/// write.
struct State<'a, 'b> {
    // Out and err streams. Note this is a captured reference!
    streams: &'a mut IoStreams<'b>,

    // The status of the operation.
    exit_code: BuiltinResult,

    // Whether we should stop outputting. This gets set in the case of an error, and also with the
    // \c escape.
    early_exit: bool,

    // Our output buffer, so we don't write() constantly.
    // Our strategy is simple:
    // We print once per argument, and we flush the buffer before the error.
    buff: WString,

    // The locale, which affects printf output and also parsing of floats due to decimal separators.
    locale: Locale,
}

/// Convert to a scalar type. Return the result of conversion, and the end of the converted string.
/// On conversion failure, `end` is not modified.
trait RawStringToScalarType: Copy + std::convert::From<u32> {
    /// Convert from a string to our self type.
    /// Return the result of conversion, and the remainder of the string.
    fn raw_string_to_scalar_type<'a>(
        s: &'a wstr,
        locale: &Locale,
        end: &mut &'a wstr,
    ) -> Result<Self, wutil::Error>;

    /// Convert from a Unicode code point to this type.
    /// This supports printf's ability to convert from char to scalar via a leading quote.
    /// Try it:
    ///     > printf "%f" "'a"
    ///     97.000000
    /// Wild stuff.
    fn from_ord(c: char) -> Self {
        let as_u32: u32 = c.into();
        as_u32.into()
    }
}

impl RawStringToScalarType for i64 {
    fn raw_string_to_scalar_type<'a>(
        s: &'a wstr,
        _locale: &Locale,
        end: &mut &'a wstr,
    ) -> Result<Self, wutil::Error> {
        let mut consumed = 0;
        let res = wcstoi_partial(s, WcstoiOpts::default(), &mut consumed);
        *end = s.slice_from(consumed);
        res
    }
}

impl RawStringToScalarType for u64 {
    fn raw_string_to_scalar_type<'a>(
        s: &'a wstr,
        _locale: &Locale,
        end: &mut &'a wstr,
    ) -> Result<Self, wutil::Error> {
        let mut consumed = 0;
        let res = wcstoi_partial(
            s,
            WcstoiOpts {
                wrap_negatives: true,
                ..Default::default()
            },
            &mut consumed,
        );
        *end = s.slice_from(consumed);
        res
    }
}

impl RawStringToScalarType for f64 {
    fn raw_string_to_scalar_type<'a>(
        s: &'a wstr,
        locale: &Locale,
        end: &mut &'a wstr,
    ) -> Result<Self, wutil::Error> {
        let mut consumed: usize = 0;
        let mut result = wcstod(s, locale.decimal_point, &mut consumed);
        if result.is_ok() && consumed == s.chars().count() {
            *end = s.slice_from(consumed);
            return result;
        }
        // The conversion using the user's locale failed. That may be due to the string not being a
        // valid floating point value. It could also be due to the locale using different separator
        // characters than the normal english convention. So try again by forcing the use of a locale
        // that employs the english convention for writing floating point numbers.
        consumed = 0;
        result = wcstod(s, '.', &mut consumed);
        if result.is_ok() {
            *end = s.slice_from(consumed);
        }
        result
    }
}

/// Convert a string to a scalar type.
/// Use `State::verify_numeric` to report any errors.
fn string_to_scalar_type<T: RawStringToScalarType>(s: &wstr, state: &mut State) -> T {
    if s.char_at(0) == '"' || s.char_at(0) == '\'' {
        // Note that if the string is really just a leading quote,
        // we really do want to convert the "trailing nul".
        T::from_ord(s.char_at(1))
    } else {
        let mut end = s;
        let mval = T::raw_string_to_scalar_type(s, &state.locale, &mut end);
        state.verify_numeric(s, end, mval.err());
        mval.unwrap_or(T::from(0))
    }
}

/// For each character in str, set the corresponding boolean in the array to the given flag.
fn modify_allowed_format_specifiers(ok: &mut Allowed, str: &str, flag: bool) {
    for c in str.chars() {
        ok[c as usize] = flag;
    }
}

/// Skips a directive's flags (`'`, `-`, `+`, space, `#`, `0`), counting
/// them into its length, and disallows the conversions each flag does not
/// go with.
fn skip_flags(f: &mut &wstr, ok: &mut Allowed, directive_length: &mut usize) {
    loop {
        match f.char_at(0) {
            '\'' => modify_allowed_format_specifiers(ok, "aAceEosxX", false),
            '-' | '+' | ' ' => {}
            '#' => modify_allowed_format_specifiers(ok, "cdisu", false),
            '0' => modify_allowed_format_specifiers(ok, "cs", false),
            _ => return,
        }
        *f = &f[1..];
        *directive_length += 1;
    }
}

/// Skips the decimal digits at the start of `f`, counting them into the
/// directive's length.
fn skip_digits(f: &mut &wstr, directive_length: &mut usize) {
    while iswdigit(f.char_at(0)) {
        *f = &f[1..];
        *directive_length += 1;
    }
}

impl State<'_, '_> {
    fn verify_numeric(&mut self, s: &wstr, end: &wstr, failure: Option<wutil::Error>) {
        // This check matches the historic `errcode != EINVAL` check from C++:
        // an invalid character or an empty value is no failure of its own.
        // Note that empty or missing values will be silently treated as 0.
        if failure == Some(wutil::Error::Overflow) {
            self.fatal_error(&error_format!("%s: Number out of range", s));
        } else if !end.is_empty() {
            if s.as_ptr() == end.as_ptr() {
                self.fatal_error(&error_format!("%s: expected a numeric value", s));
            } else {
                // This isn't entirely fatal - the value should still be printed.
                self.nonfatal_error(&error_format!(
                    "%s: value not completely converted (can't convert '%s')",
                    s,
                    end
                ));
                // Warn about octal numbers as they can be confusing.
                // Do it if the unconverted digit is a valid hex digit,
                // because it could also be an "0x" -> "0" typo.
                if s.char_at(0) == '0' && iswxdigit(end.char_at(0)) {
                    self.nonfatal_error(&error_text!(
                        "Hint: a leading '0' without an 'x' indicates an octal number"
                    ));
                }
            }
        }
    }

    /// Formats `args` by `fmt` into the output, unless the output has
    /// ended. A precision too large to represent fails the command.
    fn append_formatted(&mut self, fmt: &wstr, args: &mut [Arg]) {
        if self.early_exit {
            return;
        }
        // print_formatted builds each format from one directive it
        // checked, with an argument of the directive's type for each `*`
        // and for the conversion, so a precision too large to represent
        // (`Error::Overflow`) is the one failure left.
        if sprintf_locale(&mut self.buff, fmt, &self.locale, args).is_err() {
            self.fatal_error(&error_text!("Number out of range"));
        }
    }

    /// Evaluate a printf conversion specification.
    /// `spec` is the start of the directive, and `conversion` specifies the type of conversion.
    /// `spec` does not include any length modifier or the conversion specifier itself.
    /// `field_width` and `precision` are the field width and precision for '*' values, if any.
    /// `argument` is the argument to be formatted.
    fn print_directive(
        &mut self,
        spec: &wstr,
        conversion: char,
        kind: Conversion,
        field_width: Option<i64>,
        precision: Option<i64>,
        argument: &wstr,
    ) {
        // Start with everything except the conversion specifier.
        let mut fmt = spec.to_owned();
        // Append the conversion itself.
        fmt.push(conversion);

        // The '*' values first, then the argument.
        let mut args: Vec<Arg> = field_width
            .into_iter()
            .chain(precision)
            .map(ToArg::to_arg)
            .collect();
        args.push(match kind {
            Conversion::Signed => string_to_scalar_type::<i64>(argument, self).to_arg(),
            Conversion::Unsigned => string_to_scalar_type::<u64>(argument, self).to_arg(),
            Conversion::Float => string_to_scalar_type::<f64>(argument, self).to_arg(),
            Conversion::Character => argument.char_at(0).to_arg(),
            Conversion::Text => argument.to_arg(),
        });
        self.append_formatted(&fmt, &mut args);
    }

    /// The field width of a directive at `f`: from the next argument for a
    /// `*` (0 where none is left), or none where it is written as digits.
    fn field_width(
        &mut self,
        f: &mut &wstr,
        argv: &mut &[&wstr],
        directive_length: &mut usize,
    ) -> Option<i64> {
        if f.char_at(0) != '*' {
            skip_digits(f, directive_length);
            return None;
        }
        *f = &f[1..];
        *directive_length += 1;
        let Some((&width_argument, rest)) = argv.split_first() else {
            return Some(0);
        };
        *argv = rest;
        let width: i64 = string_to_scalar_type(width_argument, self);
        if (i64::from(c_int::MIN)..=i64::from(c_int::MAX)).contains(&width) {
            Some(width)
        } else {
            self.fatal_error(&error_format!("invalid field width: %s", width_argument));
            None
        }
    }

    /// The precision of a directive at `f`, after its `.`: from the next
    /// argument for a `*` (0 where none is left, and a negative one taken
    /// as none), or none where it is written as digits.
    fn precision(
        &mut self,
        f: &mut &wstr,
        argv: &mut &[&wstr],
        directive_length: &mut usize,
        ok: &mut Allowed,
    ) -> Option<i64> {
        if f.char_at(0) != '.' {
            return None;
        }
        *f = &f[1..];
        *directive_length += 1;
        modify_allowed_format_specifiers(ok, "c", false);
        if f.char_at(0) != '*' {
            skip_digits(f, directive_length);
            return None;
        }
        *f = &f[1..];
        *directive_length += 1;
        let Some((&precision_argument, rest)) = argv.split_first() else {
            return Some(0);
        };
        *argv = rest;
        let precision: i64 = string_to_scalar_type(precision_argument, self);
        if precision < 0 {
            // A negative precision is taken as if the precision were omitted,
            // so -1 is safe here even if precision < INT_MIN.
            Some(-1)
        } else if i64::from(c_int::MAX) < precision {
            self.fatal_error(&error_format!("invalid precision: %s", precision_argument));
            None
        } else {
            Some(precision)
        }
    }

    /// Prints the directive at the `%` that `f` starts with, taking its
    /// arguments from `argv`, and leaves `f` at its last character. Gives
    /// back false where the directive is invalid, which ends the output.
    fn print_directive_at(&mut self, f: &mut &wstr, argv: &mut &[&wstr]) -> bool {
        let directive_start = *f;
        *f = &f[1..];
        let mut directive_length = 1;
        if f.char_at(0) == '%' {
            self.append_output('%');
            return true;
        }
        if f.char_at(0) == 'b' {
            // FIXME: Field width and precision are not supported for %b, even though POSIX
            // requires it.
            if let Some((&argument, rest)) = argv.split_first() {
                self.print_esc_string(argument);
                *argv = rest;
            }
            return true;
        }

        let mut ok: Allowed = [false; 256];
        modify_allowed_format_specifiers(&mut ok, "aAcdeEfFgGiosuxX", true);
        skip_flags(f, &mut ok, &mut directive_length);
        let field_width = self.field_width(f, argv, &mut directive_length);
        let precision = self.precision(f, argv, &mut directive_length, &mut ok);

        while matches!(f.char_at(0), 'l' | 'L' | 'h' | 'j' | 't' | 'z') {
            *f = &f[1..];
        }

        let conversion = f.char_at(0);
        let allowed = u8::try_from(conversion).is_ok_and(|byte| ok[usize::from(byte)]);
        let Some(kind) = Conversion::of(conversion).filter(|_| allowed) else {
            let directive = &directive_start[0..directive_start
                .len()
                .min(wstr_offset_in(f, directive_start) + 1)];
            self.fatal_error(&error_format!(
                "%s: invalid conversion specification",
                directive
            ));
            return false;
        };

        let mut argument = L!("");
        if let Some((&first, rest)) = argv.split_first() {
            argument = first;
            *argv = rest;
        }
        self.print_directive(
            &directive_start[..directive_length],
            conversion,
            kind,
            field_width,
            precision,
            argument,
        );
        true
    }

    /// Print the text in `format`, using `argv` for arguments to any `%` directives.
    /// Return the number of elements of `argv` used.
    fn print_formatted(&mut self, format: &wstr, argv: &[&wstr]) -> usize {
        let mut rest = argv;
        // A cursor into the format: each turn reads at its first character,
        // and leaves it at the last character it read.
        let mut f = format;
        while !f.is_empty() {
            match f.char_at(0) {
                '%' => {
                    if !self.print_directive_at(&mut f, &mut rest) {
                        return 0;
                    }
                }
                '\\' => {
                    let consumed_minus_1 = self.print_esc(f, false);
                    f = &f[consumed_minus_1..];
                }
                c => self.append_output(c),
            }
            f = &f[1..];
        }
        argv.len() - rest.len()
    }

    fn nonfatal_error(&mut self, error: &builtins::Error) {
        // Don't error twice.
        if self.early_exit {
            return;
        }

        // If we have output, write it so it appears first.
        if !self.buff.is_empty() {
            self.streams.out.append(&self.buff);
            self.buff.clear();
        }

        // Each line of an error ends in its newline.
        error.write_to(self.streams.err);

        // We set the exit code to error, because one occurred,
        // but we don't do an early exit so we still print what we can.
        self.exit_code = Err(STATUS_CMD_ERROR);
    }

    fn fatal_error(&mut self, error: &builtins::Error) {
        self.nonfatal_error(error);
        self.early_exit = true;
    }

    /// Print a \ escape sequence starting at ESCSTART.
    /// Return the number of characters in the string, *besides the backslash*.
    /// That is this is ONE LESS than the number of characters consumed.
    /// If `octal_0` is true, octal escapes are of the form \0ooo, where o
    /// is an octal digit; otherwise they are of the form \ooo.
    fn print_esc(&mut self, escstart: &wstr, octal_0: bool) -> usize {
        assert_eq!(escstart.char_at(0), '\\');
        let mut p = &escstart[1..];
        let mut esc_value: u32 = 0; /* Value of \nnn escape. */
        if p.char_at(0) == 'x' {
            // A hexadecimal \xhh escape sequence must have 1 or 2 hex. digits.
            p = &p[1..];
            let mut esc_length = 0;
            while esc_length < 2 {
                let Some(digit) = p.char_at(0).to_digit(16) else {
                    break;
                };
                esc_value = esc_value * 16 + digit;
                esc_length += 1;
                p = &p[1..];
            }
            if esc_length == 0 {
                self.fatal_error(&error_text!("missing hexadecimal number in escape"));
            }
            // The byte is the value's lowest.
            self.append_output(encode_byte_to_char(esc_value.to_le_bytes()[0]));
        } else if is_octal_digit(p.char_at(0)) {
            // Parse \0ooo (if octal_0 && *p == L'0') or \ooo (otherwise). Allow \ooo if octal_0 && *p
            // != L'0'; this is an undocumented extension to POSIX that is compatible with Bash 2.05b.
            // Wrap mod 256, which matches historic behavior.
            if octal_0 && p.char_at(0) == '0' {
                p = &p[1..];
            }
            for _ in 0..3 {
                let Some(digit) = p.char_at(0).to_digit(8) else {
                    break;
                };
                esc_value = esc_value * 8 + digit;
                p = &p[1..];
            }
            self.append_output(encode_byte_to_char(esc_value.to_le_bytes()[0]));
        } else if "\"\\abcefnrtv".contains(p.char_at(0)) {
            self.print_esc_char(p.char_at(0));
            p = &p[1..];
        } else if p.char_at(0) == 'u' || p.char_at(0) == 'U' {
            p = self.print_unicode_escape(p);
        } else {
            self.append_output('\\');
            if !p.is_empty() {
                self.append_output(p.char_at(0));
                p = &p[1..];
            }
        }
        wstr_offset_in(p, escstart) - 1
    }

    /// Prints the `\u` or `\U` escape that `p` starts with, after its
    /// backslash: up to 4 or 8 hexadecimal digits naming a character.
    /// Gives back what follows the escape.
    fn print_unicode_escape<'p>(&mut self, mut p: &'p wstr) -> &'p wstr {
        let esc_char: char = p.char_at(0);
        p = &p[1..];
        let mut uni_value = 0;
        let exp_esc_length = if esc_char == 'u' { 4 } else { 8 };
        for esc_length in 0..exp_esc_length {
            let Some(digit) = p.char_at(0).to_digit(16) else {
                // Escape sequence must be done. Complain if we didn't get anything.
                if esc_length == 0 {
                    self.fatal_error(&error_text!("Missing hexadecimal number in Unicode escape"));
                }
                break;
            };
            uni_value = uni_value * 16 + digit;
            p = &p[1..];
        }
        if let Some(c) = char::from_u32(uni_value) {
            // Test if this character would be treated specially when decoding.
            // If so, PUA-encode it.
            if decode_byte_from_char(c).is_some() {
                // A `char` represents an Unicode scalar value, which takes up at most 4 bytes when encoded in UTF-8.
                let mut converted = [0_u8; 4];
                for byte in c.encode_utf8(&mut converted).as_bytes() {
                    self.append_output(encode_byte_to_char(*byte));
                }
            } else {
                self.append_output(c);
            }
        } else {
            let escaped_char_string = format!("\\{esc_char}{uni_value:0exp_esc_length$x}");
            self.fatal_error(&error_format!(
                "Not a valid Unicode character: %s",
                escaped_char_string
            ));
        }
        p
    }

    /// Print string str, evaluating \ escapes.
    fn print_esc_string(&mut self, mut str: &wstr) {
        // Emulating the following loop: for (; *str; str++)
        while !str.is_empty() {
            let c = str.char_at(0);
            if c == '\\' {
                let consumed_minus_1 = self.print_esc(str, true);
                str = &str[consumed_minus_1..];
            } else {
                self.append_output(c);
            }
            str = &str[1..];
        }
    }

    /// Output a single-character \ escape.
    fn print_esc_char(&mut self, c: char) {
        match c {
            'a' => self.append_output('\x07'), // alert
            'b' => self.append_output('\x08'), // backspace
            'c' => self.early_exit = true,     // cancel the rest of the output
            'e' => self.append_output('\x1B'), // escape
            'f' => self.append_output('\x0C'), // form feed
            'n' => self.append_output('\n'),   // new line
            'r' => self.append_output('\r'),   // carriage return
            't' => self.append_output('\t'),   // horizontal tab
            'v' => self.append_output('\x0B'), // vertical tab
            _ => self.append_output(c),
        }
    }

    fn append_output(&mut self, c: char) {
        // Don't output if we're done.
        if self.early_exit {
            return;
        }

        self.buff.push(c);
    }
}

/// Runs `printf`: prints its arguments by the format, which is reused as
/// many times as necessary to print them all.
///
/// # Errors
///
/// 2 where no format is given; 1 where an argument does not fit its
/// directive, a directive or an escape is invalid, or a number is out of
/// range, after printing as much as it can.
pub fn printf(_parser: &mut Parser, streams: &mut IoStreams, argv: &mut [&wstr]) -> BuiltinResult {
    // The format, and the arguments after it; the command's name is skipped.
    let Some((&format, mut arguments)) = argv[1..].split_first() else {
        return Err(STATUS_INVALID_ARGS);
    };

    let mut state = State {
        streams,
        exit_code: Ok(SUCCESS),
        early_exit: false,
        buff: WString::new(),
        locale: get_numeric_locale(),
    };
    loop {
        let args_used = state.print_formatted(format, arguments);
        arguments = &arguments[args_used..];
        if !state.buff.is_empty() {
            state.streams.out.append(&state.buff);
            state.buff.clear();
        }
        if args_used == 0 || arguments.is_empty() || state.early_exit {
            break;
        }
    }
    state.exit_code
}

#[cfg(test)]
mod tests {
    use crate::builtins::tests::ran;

    /// The output of `script`, asserted to have succeeded silently.
    fn printed(script: &str) -> String {
        let ran = ran(script);
        assert_eq!((ran.errors.as_str(), ran.status), ("", 0), "{script}");
        ran.output
    }

    mod directives {
        use super::printed;

        /// Verifies: REQ-SHELL-224. Technique: partition. Oracle: specification.
        #[test]
        fn integer_directives_print_signed_octal_unsigned_and_hexadecimal() {
            assert_eq!(
                printed("printf '%d %i %o %u %x %X|' 42 -7 8 3 255 255"),
                "42 -7 10 3 ff FF|"
            );
            // %u wraps a negative number around.
            assert_eq!(printed("printf '%u' -1"), "18446744073709551615");
            // Length modifiers are taken and change nothing.
            assert_eq!(
                printed("printf '%ld %lld %hd %zu %jd %td %Lf|' 1 2 3 4 5 6 7"),
                "1 2 3 4 5 6 7.000000|"
            );
        }

        /// Verifies: REQ-SHELL-224. Technique: partition. Oracle: specification.
        #[test]
        fn floating_point_directives_print_fixed_scientific_and_general_forms() {
            assert_eq!(
                printed(
                    "printf '%f %.2f %e %E %g %G %a|' 1.5 3.14159 1234.5 1234.5 0.0001 1e-10 1"
                ),
                "1.500000 3.14 1.234500e+03 1.234500E+03 0.0001 1E-10 0x1p+0|"
            );
            assert_eq!(printed("printf '%F %A' 2 1"), "2.000000 0X1P+0");
        }

        /// Verifies: REQ-SHELL-224. Technique: partition. Oracle: specification.
        #[test]
        fn width_precision_and_flags_shape_the_field() {
            assert_eq!(
                printed(
                    "printf '[%5s][%-5s][%.2s][%5d][%05d][%+d][% d][%#x][%#o]' ab ab abc 42 42 5 5 255 8"
                ),
                "[   ab][ab   ][ab][   42][00042][+5][ 5][0xff][010]"
            );
            assert_eq!(printed("printf '[%c][%3c][%s]' hello x"), "[h][  x][]");
            assert_eq!(printed("printf \"%'d\" 1000"), "1000");
        }

        /// Verifies: REQ-SHELL-224. Technique: boundary. Oracle: specification.
        #[test]
        fn a_star_takes_width_and_precision_from_the_arguments() {
            assert_eq!(
                printed("printf '[%*d][%.*f][%*.*f][%.*f]' 4 7 2 3.14159 6 1 2.75 -1 1.5"),
                "[   7][3.14][   2.8][1.500000]"
            );
            // With no argument left a star is 0, and so is the value.
            assert_eq!(printed("printf '[%*d][%.*f]'"), "[0][0]");
            assert_eq!(printed("printf '[%-*d]' -3 1"), "[1  ]");
        }

        /// Verifies: REQ-SHELL-224, REQ-SHELL-363. Technique: partition. Oracle: specification.
        #[test]
        fn a_percent_is_written_by_two_and_a_quote_gives_a_character_s_code() {
            assert_eq!(printed("printf '100%%\\n'"), "100%\n");
            assert_eq!(
                printed("printf '%d %d %d %x' \"'a\" '\"b' \"'\" \"'\u{e9}\""),
                "97 98 0 e9"
            );
        }

        /// Verifies: REQ-SHELL-224. Technique: partition. Oracle: specification.
        #[test]
        fn a_missing_argument_is_empty_and_its_number_zero() {
            assert_eq!(printed("printf '%s-%d-%f|'"), "-0-0.000000|");
        }
    }

    mod reuse {
        use super::printed;

        /// Verifies: REQ-SHELL-225. Technique: partition. Oracle: specification.
        #[test]
        fn the_format_is_reused_until_every_argument_is_printed() {
            assert_eq!(
                printed("printf '%s\\n' flounder catfish clownfish shark"),
                "flounder\ncatfish\nclownfish\nshark\n"
            );
            assert_eq!(printed("printf '%s=%s\\n' a 1 b"), "a=1\nb=\n");
        }

        /// Verifies: REQ-SHELL-225. Technique: partition. Oracle: specification.
        #[test]
        fn a_format_without_directives_is_printed_once_whatever_the_arguments() {
            assert_eq!(printed("printf 'plain\\n' extra more"), "plain\n");
            assert_eq!(printed("printf ''"), "");
        }
    }

    mod escapes {
        use super::{printed, ran};

        /// Verifies: REQ-SHELL-226. Technique: partition. Oracle: specification.
        #[test]
        fn every_documented_single_character_escape_is_interpreted() {
            assert_eq!(
                printed(r#"printf '\"\\\\\a\b\e\f\n\r\t\v|'"#),
                "\"\\\x07\x08\x1b\x0c\n\r\t\x0b|"
            );
        }

        /// Verifies: REQ-SHELL-226. Technique: boundary. Oracle: specification.
        #[test]
        fn octal_and_hexadecimal_escapes_write_the_byte_they_name() {
            assert_eq!(
                printed(r"printf '\101\1010\x41\x4g\x414\0'"),
                "AA0A\x04gA4\0"
            );
            assert_eq!(printed(r"printf '\303\251\xc3\xa9'"), "\u{e9}\u{e9}");
            // An octal value beyond a byte wraps.
            assert_eq!(printed(r"printf '\501'"), "A");
        }

        /// Verifies: REQ-SHELL-226. Technique: boundary. Oracle: specification.
        #[test]
        fn unicode_escapes_take_up_to_four_or_eight_digits() {
            assert_eq!(
                printed(r"printf '\u00e9\U0001F600\u41|\u00411'"),
                "\u{e9}\u{1f600}A|A1"
            );
            // A character the Shell reserves for itself is written as its UTF-8.
            assert_eq!(printed(r"printf '\uf641'"), "\u{f641}");
        }

        /// Verifies: REQ-SHELL-226. Technique: partition. Oracle: specification.
        #[test]
        fn an_unknown_or_trailing_backslash_is_written_as_it_is() {
            assert_eq!(printed(r"printf '\q|a\\'"), "\\q|a\\");
        }

        /// Verifies: REQ-SHELL-226. Technique: partition. Oracle: specification.
        #[test]
        fn backslash_c_ends_the_output_without_a_failure() {
            let ran = ran(r"printf 'a\cb%s' x y; echo; printf '%b|%s' 'c\cd' e");
            assert_eq!((ran.output.as_str(), ran.status), ("a\nc", 0));
        }

        /// Verifies: REQ-SHELL-226. Technique: partition. Oracle: specification.
        #[test]
        fn percent_b_interprets_the_escapes_of_its_argument() {
            // Octal escapes are \0ooo, or \ooo as an extension.
            assert_eq!(
                printed(r"printf '%b|%b|%b' 'a\nb' '\0101\101\01010' 'x\\y'"),
                "a\nb|AAA0|x\\y"
            );
            assert_eq!(printed("printf '%b|'"), "|");
        }
    }

    mod refusals {
        use super::ran;

        /// The errors and status of `script`, which printed `output`.
        fn refused(script: &str, output: &str) -> String {
            let ran = ran(script);
            assert_eq!(
                (ran.output.as_str(), ran.status),
                (output, 1),
                "{script}: {}",
                ran.errors
            );
            ran.errors
        }

        /// Verifies: REQ-SHELL-359. Technique: partition. Oracle: specification.
        #[test]
        fn no_format_prints_nothing_and_fails_with_status_2() {
            let ran = ran("printf");
            assert_eq!(
                (ran.output.as_str(), ran.errors.as_str(), ran.status),
                ("", "", 2)
            );
        }

        /// Verifies: REQ-SHELL-227. Technique: partition. Oracle: specification.
        #[test]
        fn a_value_that_is_no_number_stops_the_output() {
            let errors = refused("printf '%d|%s' abc x", "");
            assert!(errors.contains("abc: expected a numeric value"), "{errors}");
        }

        /// Verifies: REQ-SHELL-227. Technique: partition. Oracle: specification.
        #[test]
        fn a_value_converted_in_part_is_printed_and_fails() {
            let errors = refused("printf '%d|%f|' 12abc 1.5x", "12|1.500000|");
            assert!(
                errors.contains("12abc: value not completely converted (can't convert 'abc')"),
                "{errors}"
            );
            assert!(!errors.contains("Hint"), "{errors}");
            let errors = refused("printf '%d' 08", "0");
            assert!(
                errors.contains("Hint: a leading '0' without an 'x' indicates an octal number"),
                "{errors}"
            );
        }

        /// Verifies: REQ-SHELL-227. Technique: boundary. Oracle: specification.
        #[test]
        fn numbers_out_of_range_are_refused() {
            let errors = refused("printf '%d' 99999999999999999999", "");
            assert!(errors.contains("Number out of range"), "{errors}");
            let errors = refused("printf 'a%99999999999999999999d' 1", "a");
            assert!(errors.contains("Number out of range"), "{errors}");
            let errors = refused("printf '%*d' 99999999999 1", "");
            assert!(
                errors.contains("invalid field width: 99999999999"),
                "{errors}"
            );
            let errors = refused("printf '%.*d' 99999999999 1", "");
            assert!(
                errors.contains("invalid precision: 99999999999"),
                "{errors}"
            );
        }

        /// Verifies: REQ-SHELL-227. Technique: partition. Oracle: specification.
        #[test]
        fn an_invalid_conversion_is_refused_after_the_text_before_it() {
            for (script, directive) in [
                ("printf 'a%qb' 1", "%q"),
                ("printf 'a%#s' x", "%#s"),
                ("printf 'a%0c' x", "%0c"),
                ("printf 'a%.3c' x", "%.3c"),
                ("printf \"a%'x\" 1", "%'x"),
                ("printf 'a%\u{e9}' 1", "%\u{e9}"),
                ("printf 'a%\u{101}' 1", "%\u{101}"),
                ("printf 'a%5'", "%5"),
            ] {
                let errors = refused(script, "a");
                assert!(
                    errors.contains(&format!("{directive}: invalid conversion specification")),
                    "{script}: {errors}"
                );
            }
        }

        /// Verifies: REQ-SHELL-227. Technique: partition. Oracle: specification.
        #[test]
        fn invalid_escapes_are_refused() {
            let errors = refused(r"printf 'a\xg'", "a");
            assert!(
                errors.contains("missing hexadecimal number in escape"),
                "{errors}"
            );
            let errors = refused(r"printf 'a\u'", "a");
            assert!(
                errors.contains("Missing hexadecimal number in Unicode escape"),
                "{errors}"
            );
            let errors = refused(r"printf 'a\UFFFFFFFF'", "a");
            assert!(
                errors.contains(r"Not a valid Unicode character: \Uffffffff"),
                "{errors}"
            );
        }

        /// Verifies: REQ-SHELL-227. Technique: partition. Oracle: specification.
        #[test]
        fn only_the_first_error_is_said() {
            let errors = refused("printf '%d %d' x y", "");
            assert_eq!(
                errors.matches("expected a numeric value").count(),
                1,
                "{errors}"
            );
        }
    }
}
