// SPDX-License-Identifier: GPL-2.0-only
// Modified for atomos (the atomos Shell, aosh) on 2026-12-31 (GPLv2 2(a) notice).
//! Follows `fish-shell`: `crates/printf/src/printf_impl.rs`; wide strings
//! always formatted, the standard `matches!` in place of the `assert_matches`
//! crate and its examples' crate paths renamed; its names by atomos's
//! rules, the conversions named for what they write, its items documented,
//! its one long loop parted into the reading of a directive, the text a
//! conversion makes and its padding, each writer handed by one mapping a
//! conversion of its own kind alone, its error derived by `thiserror`, a
//! `*` width beyond C's `int` refused as overflow, and the columns of a
//! field counted by atomos-terminal-text's width, each character's summed:
//! a control character none, a flag of two regional indicators four, a
//! sequence joined by ZERO WIDTH JOINERs its characters' sum, where the
//! `unicode-width` crate counted a control one and such a sequence two.
//! So a precision keeps more of a text with control characters (`%.3s` of
//! `a<TAB>bcd` writes `a<TAB>bc`, fish `a<TAB>b`), and a text's newlines
//! no longer count against its precision.
//!
//! Rust printf implementation, based on musl: a format read directive by
//! directive (ISO C 7.21.6.1), each argument written as its conversion
//! asks, padded to its field.

use std::fmt::{self, Write};
use std::mem;
use std::slice;

use unicode_segmentation::UnicodeSegmentation as _;
use widestring::Utf32Str as wstr;

use super::arg::Arg;
use super::fmt_fp::{DecimalStyle, FloatingConversion, FloatingStyle, format_float};
use super::locale::Locale;

/// Possible errors from printf.
#[derive(Debug, PartialEq, thiserror::Error)]
pub enum Error {
    /// Invalid format string.
    #[error("invalid format string")]
    BadFormatString,
    /// Too few arguments.
    #[error("too few arguments")]
    MissingArg,
    /// Too many arguments.
    #[error("too many arguments")]
    ExtraArg,
    /// Argument type doesn't match format specifier.
    #[error("an argument's type does not match its conversion")]
    BadArgType,
    /// Precision is too large to represent.
    #[error("a width or precision too large to represent")]
    Overflow,
    /// Error emitted by the output stream.
    #[error("the output refused the text")]
    Fmt(#[from] fmt::Error),
}

/// The flags of a conversion specification (ISO C 7.21.6.1p6), and the
/// `'` of POSIX, which groups the digits by the locale.
#[derive(Debug, Clone, Copy, Default)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "each field is one flag of the directive, set apart from the others"
)]
pub(super) struct ModifierFlags {
    /// `#`: the alternative form.
    pub alt_form: bool,
    /// `0`: padded with zeros rather than spaces.
    pub zero_pad: bool,
    /// `-`, or a negative field width: adjusted to the left.
    pub left_adj: bool,
    /// A space: a blank before a positive number.
    pub pad_pos: bool,
    /// `+`: a sign before a positive number.
    pub mark_pos: bool,
    /// `'`: the digits grouped by the locale's thousands separator.
    pub grouped: bool,
}

impl ModifierFlags {
    // If c is a modifier character, set the flag and return true.
    // Otherwise return false. Note we allow repeated modifier flags.
    fn try_set(&mut self, c: char) -> bool {
        match c {
            '#' => self.alt_form = true,
            '0' => self.zero_pad = true,
            '-' => self.left_adj = true,
            ' ' => self.pad_pos = true,
            '+' => self.mark_pos = true,
            '\'' => self.grouped = true,
            _ => return false,
        }
        true
    }
}

// The set of prefixes of conversion specifiers.
// Note that we mostly ignore prefixes - we take sizes of values from the arguments themselves.
#[derive(Debug, Clone, Copy, PartialEq)]
#[expect(
    non_camel_case_types,
    reason = "each variant is a length modifier as C writes it (ISO C 7.21.6.1p7)"
)]
enum ConversionPrefix {
    Empty,
    hh,
    h,
    l,
    ll,
    j,
    t,
    z,
    L,
}

/// A conversion specifier (ISO C 7.21.6.1p8): what an argument is written
/// as. Each is named for what it writes; its letter is in its line.
#[derive(Debug, Clone, Copy, PartialEq)]
pub(super) enum ConversionSpec {
    /// `d`, and `i`, which we treat as it: a signed decimal integer.
    Signed,
    /// `o`: an unsigned octal integer.
    Octal,
    /// `u`: an unsigned decimal integer.
    Unsigned,
    /// `x`: an unsigned hexadecimal integer, in lower case.
    Hexadecimal,
    /// `X`: an unsigned hexadecimal integer, in upper case.
    HexadecimalUpper,
    /// `n`: nothing written; the count of characters written so far
    /// stored where the argument points.
    Count,
    /// `a`: a floating number in hexadecimal, in lower case.
    FloatHexadecimal,
    /// `A`: a floating number in hexadecimal, in upper case.
    FloatHexadecimalUpper,
    /// `e`: a floating number in the style `d.ddde+dd`.
    Exponent,
    /// `E`: a floating number in the style `d.dddE+dd`.
    ExponentUpper,
    /// `f`: a floating number in the style `ddd.ddd`, `inf` and `nan` in
    /// lower case.
    Fixed,
    /// `F`: a floating number in the style `ddd.ddd`, `INF` and `NAN` in
    /// upper case.
    FixedUpper,
    /// `g`: a floating number in the style of `f` or `e`, as its exponent
    /// asks, its trailing zeros removed.
    General,
    /// `G`: a floating number in the style of `F` or `E`.
    GeneralUpper,
    /// `p`: a pointer, in hexadecimal.
    Pointer,
    /// `c`, and `C`, which we treat as it: a character.
    Character,
    /// `s`, and `S`, which we treat as it: a string.
    String,
}

impl ConversionSpec {
    // Returns true if the given prefix is supported by this conversion specifier.
    fn supports_prefix(self, prefix: ConversionPrefix) -> bool {
        use ConversionPrefix as CP;
        if matches!(prefix, CP::Empty) {
            // No prefix is always supported.
            return true;
        }
        match self {
            // Integers, with prefixes "hh", "h", "l", "ll", "j", "t", "z",
            // and the count of characters with the same.
            Self::Signed
            | Self::Octal
            | Self::Unsigned
            | Self::Hexadecimal
            | Self::HexadecimalUpper
            | Self::Count => matches!(
                prefix,
                CP::hh | CP::h | CP::l | CP::ll | CP::j | CP::t | CP::z
            ),
            // Floats, with prefixes "l" and "L".
            Self::FloatHexadecimal
            | Self::FloatHexadecimalUpper
            | Self::Exponent
            | Self::ExponentUpper
            | Self::Fixed
            | Self::FixedUpper
            | Self::General
            | Self::GeneralUpper => matches!(prefix, CP::l | CP::L),
            // Pointer, no prefixes.
            Self::Pointer => false,
            // Character or String, with supported prefixes "l".
            Self::Character | Self::String => matches!(prefix, CP::l),
        }
    }

    /// Whether the conversion's letter is lower case, which writes its
    /// letters and digits in lower case too.
    #[inline]
    fn is_lower(self) -> bool {
        match self {
            Self::Signed
            | Self::Octal
            | Self::Unsigned
            | Self::Hexadecimal
            | Self::Count
            | Self::FloatHexadecimal
            | Self::Exponent
            | Self::Fixed
            | Self::General
            | Self::Pointer
            | Self::Character
            | Self::String => true,
            Self::HexadecimalUpper
            | Self::FloatHexadecimalUpper
            | Self::ExponentUpper
            | Self::FixedUpper
            | Self::GeneralUpper => false,
        }
    }

    // Returns a ConversionSpec from a character, or None if none.
    fn from_char(cc: char) -> Option<Self> {
        let res = match cc {
            'd' | 'i' => Self::Signed,
            'o' => Self::Octal,
            'u' => Self::Unsigned,
            'x' => Self::Hexadecimal,
            'X' => Self::HexadecimalUpper,
            'n' => Self::Count,
            'a' => Self::FloatHexadecimal,
            'A' => Self::FloatHexadecimalUpper,
            'e' => Self::Exponent,
            'E' => Self::ExponentUpper,
            'f' => Self::Fixed,
            'F' => Self::FixedUpper,
            'g' => Self::General,
            'G' => Self::GeneralUpper,
            'p' => Self::Pointer,
            'c' | 'C' => Self::Character,
            's' | 'S' => Self::String,
            _ => return None,
        };
        Some(res)
    }

    /// The kind of writing this conversion asks for, holding the
    /// conversion its writer takes: the one mapping `sprintf_locale`
    /// dispatches by.
    fn kind(self) -> ConversionKind {
        use ConversionKind::{Count, Floating, IntegerOrText};
        use IntegerOrTextConversion as Conversion;
        let floating = |style| {
            Floating(FloatingConversion {
                style,
                lower: self.is_lower(),
            })
        };
        match self {
            Self::Signed => IntegerOrText(Conversion::Signed),
            Self::Octal => IntegerOrText(Conversion::Octal),
            Self::Unsigned => IntegerOrText(Conversion::Unsigned),
            Self::Hexadecimal => IntegerOrText(Conversion::Hexadecimal),
            Self::HexadecimalUpper => IntegerOrText(Conversion::HexadecimalUpper),
            Self::Pointer => IntegerOrText(Conversion::Pointer),
            Self::Character => IntegerOrText(Conversion::Character),
            Self::String => IntegerOrText(Conversion::String),
            Self::Count => Count,
            Self::FloatHexadecimal | Self::FloatHexadecimalUpper => {
                floating(FloatingStyle::Hexadecimal)
            }
            Self::Exponent | Self::ExponentUpper => {
                floating(FloatingStyle::Decimal(DecimalStyle::Exponent))
            }
            Self::Fixed | Self::FixedUpper => floating(FloatingStyle::Decimal(DecimalStyle::Fixed)),
            Self::General | Self::GeneralUpper => {
                floating(FloatingStyle::Decimal(DecimalStyle::General))
            }
        }
    }
}

/// How `sprintf_locale` writes a conversion, as [`ConversionSpec::kind`]
/// maps it, each kind holding the conversion its writer takes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ConversionKind {
    /// `n`: nothing written; the count of characters written so far stored.
    Count,
    /// A floating conversion, which `format_float` writes and pads.
    Floating(FloatingConversion),
    /// An integer, pointer, character or string conversion, which
    /// `format_integer_or_text` writes and pads.
    IntegerOrText(IntegerOrTextConversion),
}

/// A conversion `format_integer_or_text` writes: an integer, a pointer, a
/// character or a string, each as the [`ConversionSpec`] of its name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum IntegerOrTextConversion {
    /// `d` and `i`: a signed decimal integer.
    Signed,
    /// `o`: an unsigned octal integer.
    Octal,
    /// `u`: an unsigned decimal integer.
    Unsigned,
    /// `x`: an unsigned hexadecimal integer, in lower case.
    Hexadecimal,
    /// `X`: an unsigned hexadecimal integer, in upper case.
    HexadecimalUpper,
    /// `p`: a pointer, in hexadecimal.
    Pointer,
    /// `c` and `C`: a character.
    Character,
    /// `s` and `S`: a string.
    String,
}

/// A format string printf reads: a `&str` or a wide `&wstr`, read by
/// characters, never by bytes.
pub trait FormatString {
    /// Whether nothing of the format is left.
    fn is_empty(&self) -> bool;

    /// The character at `index`, counted in characters, not bytes, or
    /// `None` past the end.
    fn at(&self, index: usize) -> Option<char>;

    /// Steps over the next `n` characters, which must be there.
    fn advance_by(&mut self, n: usize);

    /// Takes the characters to be written literally, up to the next
    /// directive, advancing past them; a `%%` among them, or ending them,
    /// is taken and written as one `%`. The characters may be kept in
    /// `buffer`, which the answer then borrows.
    fn take_literal<'a: 'b, 'b>(&'a mut self, buffer: &'b mut String) -> &'b str;
}

impl FormatString for &str {
    fn is_empty(&self) -> bool {
        (*self).is_empty()
    }

    fn at(&self, index: usize) -> Option<char> {
        self.chars().nth(index)
    }

    fn advance_by(&mut self, n: usize) {
        let mut chars = self.chars();
        for _ in 0..n {
            let c = chars.next();
            assert!(c.is_some(), "FormatString::advance(): index out of bounds");
        }
        *self = chars.as_str();
    }

    fn take_literal<'a: 'b, 'b>(&'a mut self, _buffer: &'b mut String) -> &'b str {
        // Count length of non-percent characters.
        let non_percents: usize = self
            .chars()
            .take_while(|&c| c != '%')
            .map(char::len_utf8)
            .sum();
        // Take only an even number of percents. Note we know these have byte length 1.
        let percent_pairs = self[non_percents..]
            .chars()
            .take_while(|&c| c == '%')
            .count()
            / 2;
        let (prefix, rest) = self.split_at(non_percents + percent_pairs * 2);
        *self = rest;
        // Trim half of the trailing percent characters from the prefix.
        &prefix[..prefix.len() - percent_pairs]
    }
}

impl FormatString for &wstr {
    fn is_empty(&self) -> bool {
        (*self).is_empty()
    }

    fn at(&self, index: usize) -> Option<char> {
        self.as_char_slice().get(index).copied()
    }

    fn advance_by(&mut self, n: usize) {
        *self = &self[n..];
    }

    fn take_literal<'a: 'b, 'b>(&'a mut self, buffer: &'b mut String) -> &'b str {
        let s = self.as_char_slice();
        let non_percents = s.iter().take_while(|&&c| c != '%').count();
        // Take only an even number of percents.
        let percent_pairs: usize = s[non_percents..].iter().take_while(|&&c| c == '%').count() / 2;
        *self = &self[non_percents + percent_pairs * 2..];
        buffer.clear();
        buffer.extend(s[..non_percents + percent_pairs].iter());
        buffer.as_str()
    }
}

// Read an int from a format string, stopping at the first non-digit.
// Negative values are not supported.
// If there are no digits, return 0.
// Adjust the format string to point to the char after the int.
fn get_int(fmt: &mut impl FormatString) -> Result<usize, Error> {
    use Error::Overflow;
    let mut i: usize = 0;
    while let Some(digit) = fmt.at(0).and_then(|c| c.to_digit(10)) {
        i = i.checked_mul(10).ok_or(Overflow)?;
        i = i.checked_add(digit as usize).ok_or(Overflow)?;
        fmt.advance_by(1);
    }
    Ok(i)
}

// Read a conversion prefix from a format string, advancing it.
fn get_prefix(fmt: &mut impl FormatString) -> ConversionPrefix {
    use ConversionPrefix as CP;
    let prefix = match fmt.at(0).unwrap_or('\0') {
        'h' if fmt.at(1) == Some('h') => CP::hh,
        'h' => CP::h,
        'l' if fmt.at(1) == Some('l') => CP::ll,
        'l' => CP::l,
        'j' => CP::j,
        't' => CP::t,
        'z' => CP::z,
        'L' => CP::L,
        _ => CP::Empty,
    };
    fmt.advance_by(match prefix {
        CP::Empty => 0,
        CP::hh | CP::ll => 2,
        _ => 1,
    });
    prefix
}

// Read an (optionally prefixed) format specifier, such as d, Lf, etc.
// Adjust the cursor to point to the char after the specifier.
fn get_specifier(fmt: &mut impl FormatString) -> Result<ConversionSpec, Error> {
    let prefix = get_prefix(fmt);
    // Awkwardly placed hack to disallow %lC and %lS, since we otherwise treat
    // them as the same.
    if prefix != ConversionPrefix::Empty && matches!(fmt.at(0), Some('C' | 'S')) {
        return Err(Error::BadFormatString);
    }
    let spec = fmt
        .at(0)
        .and_then(ConversionSpec::from_char)
        .ok_or(Error::BadFormatString)?;
    if !spec.supports_prefix(prefix) {
        return Err(Error::BadFormatString);
    }
    fmt.advance_by(1);
    Ok(spec)
}

/// Writes `c`, a zero or a space, as often as `current_width` falls short
/// of `min_width`.
pub(super) fn pad(
    f: &mut impl Write,
    c: char,
    min_width: usize,
    current_width: usize,
) -> Result<(), fmt::Error> {
    const ZEROS: &str = "0000000000000000";
    const SPACES: &str = "                ";
    assert!(matches!(c, '0' | ' '));
    if current_width >= min_width {
        return Ok(());
    }
    let fill = if c == '0' { ZEROS } else { SPACES };
    let mut remaining = min_width - current_width;
    while remaining > 0 {
        let n = remaining.min(fill.len());
        f.write_str(&fill[..n])?;
        remaining -= n;
    }
    Ok(())
}

/// A conversion specification as read from a format after its `%` (ISO C
/// 7.21.6.1p4): its flags, its minimum field width, its precision and its
/// conversion `C` -- a [`ConversionSpec`] as read, and the conversion of
/// its kind as handed to the writer of that kind.
#[derive(Clone, Copy)]
struct Directive<C> {
    /// The flags.
    flags: ModifierFlags,
    /// The minimum field width, 0 where none is given.
    width: usize,
    /// The precision, `None` where none is given or a negative one is
    /// taken from the arguments.
    precision: Option<usize>,
    /// The conversion.
    conversion: C,
}

impl<C> Directive<C> {
    /// This directive with `conversion`, the one its own maps to, in its
    /// place.
    fn with_conversion<K>(self, conversion: K) -> Directive<K> {
        let Directive {
            flags,
            width,
            precision,
            ..
        } = self;
        Directive {
            flags,
            width,
            precision,
            conversion,
        }
    }
}

/// Reads the directive after a `%`, advancing `format` past it, and takes
/// from `args` the field width and the precision a `*` asks for.
fn read_directive(
    format: &mut impl FormatString,
    args: &mut slice::IterMut<'_, Arg<'_>>,
) -> Result<Directive<ConversionSpec>, Error> {
    // Read modifier flags. '-' and '0' flags are mutually exclusive.
    let mut flags = ModifierFlags::default();
    while flags.try_set(format.at(0).unwrap_or('\0')) {
        format.advance_by(1);
    }
    if flags.left_adj {
        flags.zero_pad = false;
    }

    // Read field width. We do not support $.
    let width = if format.at(0) == Some('*') {
        // The width a `*` takes is C's `int` (ISO C 7.21.6.1p5): one beyond
        // it is refused as overflow, as a precision beyond it is.
        let arg_width = i32::try_from(args.next().ok_or(Error::MissingArg)?.as_sint()?)
            .map_err(|_| Error::Overflow)?;
        format.advance_by(1);
        if arg_width < 0 {
            flags.left_adj = true;
        }
        // An `int`'s magnitude: a `usize` holds every one.
        arg_width.unsigned_abs() as usize
    } else {
        get_int(format)?
    };

    // Optionally read precision. We do not support $.
    let precision: Option<usize> = if format.at(0) == Some('.') && format.at(1) == Some('*') {
        // "A negative precision is treated as though it were missing."
        // Here we assume the precision is always signed.
        format.advance_by(2);
        let p = args.next().ok_or(Error::MissingArg)?.as_sint()?;
        p.try_into().ok()
    } else if format.at(0) == Some('.') {
        format.advance_by(1);
        Some(get_int(format)?)
    } else {
        None
    };
    // Disallow precisions larger than i32::MAX, in keeping with C.
    if precision.unwrap_or(0) > i32::MAX as usize {
        return Err(Error::Overflow);
    }

    // Read out the format specifier.
    let conversion = get_specifier(format)?;
    Ok(Directive {
        flags,
        width,
        precision,
        conversion,
    })
}

/// Formats a string using the provided format specifiers, arguments, and locale,
/// and writes the output to the given `Write` implementation.
///
/// # Parameters
/// - `f`: The receiver of formatted output.
/// - `fmt`: The format string being parsed.
/// - `locale`: The locale to use for number formatting.
/// - `args`: Iterator over the arguments to format.
///
/// # Returns
/// A `Result` which is `Ok` containing the number of bytes written on success, or an `Error`.
///
/// # Errors
///
/// [`Error::BadFormatString`] for a directive C does not define, or a
/// flag its conversion does not take; [`Error::MissingArg`] and
/// [`Error::ExtraArg`] where the arguments are fewer or more than the
/// directives ask for; [`Error::BadArgType`] for an argument its
/// conversion cannot write; [`Error::Overflow`] for a number beyond its
/// type, a width or precision beyond C's, and an output longer than a
/// `usize` counts; and [`Error::Fmt`] where `f` refuses to be written.
///
/// # Example
///
/// ```
/// use atomos_aosh_printf::{sprintf_locale, ToArg, FormatString, locale};
/// use std::fmt::Write;
///
/// let mut output = String::new();
/// let fmt: &str = "%'0.2f";
/// let mut args = [1234567.89.to_arg()];
///
/// let result = sprintf_locale(&mut output, fmt, &locale::EN_US_LOCALE, &mut args);
///
/// assert_eq!(result, Ok(12));
/// assert_eq!(output, "1,234,567.89");
/// ```
pub fn sprintf_locale(
    f: &mut impl Write,
    fmt: impl FormatString,
    locale: &Locale,
    args: &mut [Arg],
) -> Result<usize, Error> {
    use ConversionSpec as CS;
    let mut s = fmt;
    let mut args = args.iter_mut();
    let mut out_len: usize = 0;

    // Shared storage for the output of the conversion specifier.
    let buffer = &mut String::new();
    while !s.is_empty() {
        buffer.clear();

        // Handle literal text and %% format specifiers.
        let literal = s.take_literal(buffer);
        if !literal.is_empty() {
            f.write_str(literal)?;
            out_len = out_len
                .checked_add(literal.chars().count())
                .ok_or(Error::Overflow)?;
            continue;
        }

        // Consume the % at the start of the format specifier.
        debug_assert_eq!(s.at(0), Some('%'));
        s.advance_by(1);

        // Read the directive, and take its argument.
        let directive = read_directive(&mut s, &mut args)?;
        let arg = args.next().ok_or(Error::MissingArg)?;

        // Thousands grouping only works for d,u,i,f,F.
        // 'i' is mapped to 'd'.
        if directive.flags.grouped
            && !matches!(
                directive.conversion,
                CS::Signed | CS::Unsigned | CS::Fixed | CS::FixedUpper
            )
        {
            return Err(Error::BadFormatString);
        }

        // Apply the formatting.
        let written = match directive.conversion.kind() {
            ConversionKind::Count => {
                arg.set_count(out_len)?;
                0
            }
            ConversionKind::Floating(conversion) => {
                // Floating point types handle output on their own.
                let float = arg.as_float()?;
                format_float(
                    f,
                    float,
                    directive.width,
                    directive.precision,
                    directive.flags,
                    locale,
                    conversion,
                    buffer,
                )?
            }
            ConversionKind::IntegerOrText(conversion) => {
                let directive = directive.with_conversion(conversion);
                format_integer_or_text(f, directive, arg, locale, buffer)?
            }
        };
        out_len = out_len.checked_add(written).ok_or(Error::Overflow)?;
    }

    // Too many args?
    if args.next().is_some() {
        return Err(Error::ExtraArg);
    }
    Ok(out_len)
}

/// Writes `arg` as an integer, pointer, character or string conversion
/// writes it, padded to the directive's field, and answers the width
/// written.
fn format_integer_or_text(
    f: &mut impl Write,
    directive: Directive<IntegerOrTextConversion>,
    arg: &Arg<'_>,
    locale: &Locale,
    buffer: &mut String,
) -> Result<usize, Error> {
    let Directive {
        mut flags,
        width: desired_width,
        precision: mut desired_precision,
        conversion,
    } = directive;

    // Disable zero-pad if we have an explicit precision.
    // "If a precision is given with a numeric conversion (d, i, o, u, i, x, and X),
    // the 0 flag is ignored." p is included here.
    let spec_is_numeric = matches!(
        conversion,
        IntegerOrTextConversion::Signed
            | IntegerOrTextConversion::Unsigned
            | IntegerOrTextConversion::Octal
            | IntegerOrTextConversion::Pointer
            | IntegerOrTextConversion::Hexadecimal
            | IntegerOrTextConversion::HexadecimalUpper
    );
    if spec_is_numeric && desired_precision.is_some() {
        flags.zero_pad = false;
    }

    let (prefix, body) = converted(conversion, &mut flags, &mut desired_precision, arg, buffer)?;
    // Numeric output should be empty iff the value is 0.
    if spec_is_numeric && body.is_empty() {
        debug_assert_eq!(arg.as_uint(), Ok(0));
    }

    // Decide if we want to apply thousands grouping to the body, and compute its size.
    // Note we have already errored out if grouped is set and this is non-numeric.
    let wants_grouping = flags.grouped && locale.thousands_sep.is_some();
    let body_width = if wants_grouping {
        // We assume that text representing numbers is ASCII, so len == width.
        body.len() + locale.separator_count(body.len())
    } else {
        atomos_terminal_text::width(body)
    };

    // Resolve the precision.
    // In the case of a non-numeric conversion, update the precision to at least the
    // length of the string.
    let desired_precision = if spec_is_numeric {
        desired_precision.unwrap_or(1).max(body_width)
    } else {
        desired_precision.unwrap_or(body_width)
    };

    let prefix_width = atomos_terminal_text::width(prefix);
    let unpadded_width = prefix_width
        .checked_add(desired_precision)
        .ok_or(Error::Overflow)?;
    let width = desired_width.max(unpadded_width);

    // Pad on the left with spaces to the desired width?
    if !flags.left_adj && !flags.zero_pad {
        pad(f, ' ', width, unpadded_width)?;
    }

    // Output any prefix.
    f.write_str(prefix)?;

    // Pad after the prefix with zeros to the desired width?
    if !flags.left_adj && flags.zero_pad {
        pad(f, '0', width, unpadded_width)?;
    }

    // Pad on the left to the given precision?
    // TODO: why pad with 0 here?
    pad(f, '0', desired_precision, body_width)?;

    // Output the actual value, perhaps with grouping.
    if wants_grouping {
        f.write_str(&locale.apply_grouping(body))?;
    } else {
        f.write_str(body)?;
    }

    // Pad on the right with spaces if we are left adjusted?
    if flags.left_adj {
        pad(f, ' ', width, unpadded_width)?;
    }
    Ok(width)
}

/// The prefix -- a sign, a blank or `0x` -- and the body `conversion`
/// makes of `arg`, written into `buffer` where it is not the argument's
/// own text; a numeric body is empty where the value is 0. The `0` flag
/// is cleared for a character and a string, and the precision set to what
/// a conversion writes where it decides it.
fn converted<'s>(
    conversion: IntegerOrTextConversion,
    flags: &mut ModifierFlags,
    desired_precision: &mut Option<usize>,
    arg: &'s Arg<'_>,
    buffer: &'s mut String,
) -> Result<(&'static str, &'s str), Error> {
    let mut prefix = "";
    match conversion {
        IntegerOrTextConversion::Pointer => {
            const POINTER_DIGITS: usize = 2 * mem::size_of::<*const u8>();
            *desired_precision = desired_precision.map(|p| p.max(POINTER_DIGITS));
            let uint = arg.as_uint()?;
            if uint != 0 {
                prefix = "0x";
                write!(buffer, "{uint:x}")?;
            }
        }
        IntegerOrTextConversion::Hexadecimal | IntegerOrTextConversion::HexadecimalUpper => {
            // If someone passes us a negative value, format it with the width
            // we were given.
            let lower = conversion == IntegerOrTextConversion::Hexadecimal;
            let uint = arg.as_wrapping_sint()?;
            if uint != 0 {
                if flags.alt_form {
                    prefix = if lower { "0x" } else { "0X" };
                }
                if lower {
                    write!(buffer, "{uint:x}")?;
                } else {
                    write!(buffer, "{uint:X}")?;
                }
            }
        }
        IntegerOrTextConversion::Octal => {
            let uint = arg.as_uint()?;
            if uint != 0 {
                write!(buffer, "{uint:o}")?;
            }
            if flags.alt_form && desired_precision.unwrap_or(0) <= buffer.len() + 1 {
                *desired_precision = Some(buffer.len() + 1);
            }
        }
        IntegerOrTextConversion::Unsigned => {
            let uint = arg.as_uint()?;
            if uint != 0 {
                write!(buffer, "{uint}")?;
            }
        }
        IntegerOrTextConversion::Signed => {
            let arg_i = arg.as_sint()?;
            if arg_i < 0 {
                prefix = "-";
            } else if flags.mark_pos {
                prefix = "+";
            } else if flags.pad_pos {
                prefix = " ";
            }
            if arg_i != 0 {
                write!(buffer, "{}", arg_i.unsigned_abs())?;
            }
        }
        IntegerOrTextConversion::Character => {
            // also 'C'
            flags.zero_pad = false;
            buffer.push(arg.as_char()?);
        }
        IntegerOrTextConversion::String => {
            // also 'S'
            let s = arg.as_str(buffer)?;
            flags.zero_pad = false;
            let Some(precision) = *desired_precision else {
                return Ok((prefix, s));
            };
            // from man printf(3)
            // "the maximum number of characters to be printed from a string"
            // We interpret this to mean the maximum width when printed, as defined by
            // Unicode grapheme cluster width.
            let mut byte_len = 0;
            let mut width = 0;
            let mut graphemes = s.graphemes(true);
            // Iteratively add single grapheme clusters as long as the fit within the
            // width limited by precision.
            while width < precision {
                match graphemes.next() {
                    Some(grapheme) => {
                        let grapheme_width = atomos_terminal_text::width(grapheme);
                        if width + grapheme_width <= precision {
                            byte_len += grapheme.len();
                            width += grapheme_width;
                        } else {
                            break;
                        }
                    }
                    None => break,
                }
            }
            *desired_precision = Some(precision.min(width));
            return Ok((prefix, &s[..byte_len]));
        }
    }
    Ok((prefix, buffer.as_str()))
}
