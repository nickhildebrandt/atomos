// SPDX-License-Identifier: Apache-2.0

//! atomos's own.
//!
//! Python's printf-style formatting, which the `format` filter is.
//!
//! Jinja2's filter is `value % args`: the format string and the arguments as
//! Python's own `PyUnicode_Format` reads them, field for field. This module
//! follows that function -- how a field is read, which values each conversion
//! takes, how the sign, the prefix and the padding are laid out -- and its
//! tests hold it to Python's own answers.
//!
//! One thing is held tighter than Python holds it: a width or a precision
//! past [`MAX_SIZE`] is refused rather than allocated.

use std::fmt::{self, Write};

use crate::bounds::{MAX_TEXT, too_long};
use crate::error::{Error, ErrorKind};
use crate::macros::ok;
use crate::numeric;
use crate::value::{Value, ValueKind, ValueRepr};

/// The largest width or precision a field takes: far past any column a
/// template lays out, and short of an allocation a typo could ask for.
pub(crate) const MAX_SIZE: usize = 0xFFFF;

/// What the format string's fields take their values from.
#[derive(Clone, Copy)]
pub(crate) enum Args<'a> {
    /// The positional arguments, one field after another.
    Positional(&'a [Value]),
    /// The keyword arguments, by the key in `%(key)s` -- and the whole
    /// mapping, once, for a field without a key, as Python has it.
    Mapping(&'a Value),
}

/// How a field turns its value into text, which a safe format string needs
/// to know: it escapes what it puts in as text and refuses a character.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Conversion {
    /// `%c`.
    Character,
    /// Any other.
    Other,
}

/// Formats `format` with `args` as Python's `format % args` does.
///
/// `transform` sees each field's value before it is formatted, and may give
/// another in its place.
pub(crate) fn format(
    format: &str,
    args: Args<'_>,
    transform: &impl Fn(&Value, Conversion) -> Result<Option<Value>, Error>,
) -> Result<String, Error> {
    // Every byte looked at for a `%`, and each `%%` written as one: a walk
    // a character at a time, whatever its fields pay besides.
    ok!(crate::vm::fuel::walk(
        crate::vm::fuel::Walk::Read,
        format.len()
    ));
    let mut out = String::with_capacity(format.len());
    let mut taken = Taken { args, next: 0 };
    let mut rest = format;
    while let Some(at) = rest.find('%') {
        out.push_str(&rest[..at]);
        rest = &rest[at + 1..];
        // `%%` is a percent sign, with nothing between the two.
        if let Some(after) = rest.strip_prefix('%') {
            out.push('%');
            rest = after;
            continue;
        }
        let (field, after) = ok!(Field::read(rest, format, &mut taken));
        rest = after;
        // A field converts its value as a call would -- Python's `%` calls
        // `str()`, `repr()` or `int()` for it -- and pays as a call does.
        ok!(crate::vm::fuel::consume(1));
        let value = ok!(match field.key {
            Some(key) => taken.by_key(key),
            None => taken.next_value(),
        });
        let conversion = if field.kind == 'c' {
            Conversion::Character
        } else {
            Conversion::Other
        };
        let transformed = ok!(transform(&value, conversion));
        ok!(field.write(transformed.as_ref().unwrap_or(&value), &mut out));
        // A field is at most some tens of kilobytes and a value's text, and
        // what they add up to is bounded as any text the engine makes.
        if out.len() > MAX_TEXT {
            return Err(too_long());
        }
    }
    out.push_str(rest);
    if let Args::Positional(values) = taken.args
        && taken.next < values.len()
    {
        return Err(refused(
            "not all arguments converted during string formatting",
        ));
    }
    Ok(out)
}

/// The arguments, and how many of them the fields have taken.
struct Taken<'a> {
    args: Args<'a>,
    next: usize,
}

impl Taken<'_> {
    /// The next positional argument: the mapping itself, once, where the
    /// arguments are a mapping.
    fn next_value(&mut self) -> Result<Value, Error> {
        let value = match self.args {
            Args::Positional(values) => values.get(self.next).cloned(),
            Args::Mapping(mapping) => (self.next == 0).then(|| mapping.clone()),
        };
        self.next += 1;
        let value = ok!(value.ok_or_else(|| refused("not enough arguments for format string")));
        crate::undefined::assert_defined(&value).map(|()| value)
    }

    /// The keyword argument `key`. Once a field has taken one, the mapping
    /// is no longer there for a field without a key, as in Python.
    fn by_key(&mut self, key: &str) -> Result<Value, Error> {
        let Args::Mapping(mapping) = self.args else {
            return Err(refused("format requires a mapping"));
        };
        self.next = self.next.max(1);
        let value = ok!(mapping.get_item_opt(&Value::from(key)).ok_or_else(|| {
            Error::new(
                ErrorKind::InvalidOperation,
                format!("no keyword argument `{key}` for the format string"),
            )
        }));
        crate::undefined::assert_defined(&value).map(|()| value)
    }
}

/// A `%` field, read: `%[(key)][flags][width][.precision][length]type`.
#[derive(Debug)]
struct Field<'s> {
    key: Option<&'s str>,
    sign: Sign,
    padding: Padding,
    /// `#`: the alternate form.
    alternate: bool,
    width: usize,
    precision: Option<usize>,
    kind: char,
}

/// What goes before a number that is not negative.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Sign {
    /// Nothing, the default.
    Nothing,
    /// `+`.
    Plus,
    /// ` `: a space, where `+` is not also given.
    Space,
}

/// Where a field short of its width is filled.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Padding {
    /// Spaces before it, the default.
    Before,
    /// `0`: zeros after the sign and the prefix, for a number; spaces before
    /// anything else.
    Zeros,
    /// `-`: spaces after it, whatever `0` says.
    After,
}

impl<'s> Field<'s> {
    /// Reads the field after a `%` from `rest`, the format string past it.
    /// `*` takes its number from the arguments, so they come along.
    fn read(
        mut rest: &'s str,
        format: &str,
        taken: &mut Taken<'_>,
    ) -> Result<(Field<'s>, &'s str), Error> {
        let mut field = Field {
            key: None,
            sign: Sign::Nothing,
            padding: Padding::Before,
            alternate: false,
            width: 0,
            precision: None,
            kind: '\0',
        };

        if let Some(after) = rest.strip_prefix('(') {
            let (key, after) = ok!(read_key(after));
            field.key = Some(key);
            rest = after;
        }
        rest = field.read_flags(rest);
        rest = ok!(field.read_width(rest, taken));
        if let Some(after) = rest.strip_prefix('.') {
            rest = ok!(field.read_precision(after, taken));
        }

        // C's length modifiers mean nothing to Python, which skips one.
        if let Some(after) = rest.strip_prefix(['h', 'l', 'L']) {
            rest = after;
        }

        let mut chars = rest.chars();
        field.kind = chars.next().ok_or_else(|| refused("incomplete format"))?;
        if !"sracdiuoxXeEfFgG".contains(field.kind) {
            let index = format[..format.len() - rest.len()].chars().count();
            return Err(refused(&format!(
                "unsupported format character {:?} ({:#x}) at index {index}",
                field.kind,
                u32::from(field.kind),
            )));
        }
        Ok((field, chars.as_str()))
    }

    /// Reads the flags, in any order and as often as written: the last of
    /// `+` and ` ` does not win over the first, `+` always does.
    fn read_flags(&mut self, mut rest: &'s str) -> &'s str {
        let (mut left, mut zero, mut plus, mut space) = (false, false, false, false);
        loop {
            match rest.as_bytes().first() {
                Some(b'-') => left = true,
                Some(b'0') => zero = true,
                Some(b'+') => plus = true,
                Some(b' ') => space = true,
                Some(b'#') => self.alternate = true,
                _ => break,
            }
            rest = &rest[1..];
        }
        self.sign = match (plus, space) {
            (true, _) => Sign::Plus,
            (false, true) => Sign::Space,
            (false, false) => Sign::Nothing,
        };
        self.padding = match (left, zero) {
            (true, _) => Padding::After,
            (false, true) => Padding::Zeros,
            (false, false) => Padding::Before,
        };
        rest
    }

    /// Reads the width: digits, or `*` for the next argument, which pads on
    /// the right where it is negative.
    fn read_width(&mut self, rest: &'s str, taken: &mut Taken<'_>) -> Result<&'s str, Error> {
        if let Some(after) = rest.strip_prefix('*') {
            let width = ok!(star(&ok!(taken.next_value())));
            if width < 0 {
                self.padding = Padding::After;
            }
            self.width = ok!(size(width.unsigned_abs(), "width"));
            return Ok(after);
        }
        let (digits, after) = split_digits(rest);
        self.width = ok!(parse_size(digits, "width"));
        Ok(after)
    }

    /// Reads the precision after its `.`: digits -- none is nought -- or `*`
    /// for the next argument, which is nought where it is negative.
    fn read_precision(&mut self, rest: &'s str, taken: &mut Taken<'_>) -> Result<&'s str, Error> {
        if let Some(after) = rest.strip_prefix('*') {
            let precision = ok!(star(&ok!(taken.next_value())));
            self.precision = Some(ok!(size(
                u128::try_from(precision).unwrap_or(0),
                "precision"
            )));
            return Ok(after);
        }
        let (digits, after) = split_digits(rest);
        self.precision = Some(ok!(parse_size(digits, "precision")));
        Ok(after)
    }

    /// Writes `value` as this field has it.
    fn write(&self, value: &Value, out: &mut String) -> Result<(), Error> {
        match self.kind {
            's' => {
                self.write_text(&ok!(crate::bounds::text_of(value)), out);
                Ok(())
            }
            'r' => {
                self.write_text(&ok!(repr(value, false)), out);
                Ok(())
            }
            'a' => {
                self.write_text(&ok!(repr(value, true)), out);
                Ok(())
            }
            'c' => {
                let c = ok!(character(value));
                self.pad(None, "", c.encode_utf8(&mut [0; 4]), false, out);
                Ok(())
            }
            'd' | 'i' | 'u' | 'o' | 'x' | 'X' => {
                let (negative, digits) = ok!(self.integer(value));
                self.write_integer(negative, digits, out);
                Ok(())
            }
            _ => {
                let x = ok!(self.float(value));
                self.write_float(x, out);
                Ok(())
            }
        }
    }

    /// Text, cut to the precision and padded to the width with spaces.
    fn write_text(&self, text: &str, out: &mut String) {
        let text = match self.precision {
            Some(precision) => text
                .char_indices()
                .nth(precision)
                .map_or(text, |(end, _)| &text[..end]),
            None => text,
        };
        self.pad(None, "", text, false, out);
    }

    /// An integer field's value as its sign and its digits in the field's
    /// base: an integer, a truth, or -- for `d`, `i` and `u` -- a float,
    /// rounded toward nought as Python's `int()` does, however large.
    fn integer(&self, value: &Value) -> Result<(bool, String), Error> {
        let digits = |magnitude: u128| match self.kind {
            'o' => format!("{magnitude:o}"),
            'x' => format!("{magnitude:x}"),
            'X' => format!("{magnitude:X}"),
            _ => magnitude.to_string(),
        };
        let integral = matches!(self.kind, 'o' | 'x' | 'X');
        let python_type = match number(value) {
            Number::Integer {
                negative,
                magnitude,
            } => return Ok((negative, digits(magnitude))),
            Number::Float(x) if !integral => {
                if x.is_nan() {
                    return Err(refused("cannot convert float NaN to integer"));
                }
                if x.is_infinite() {
                    return Err(refused("cannot convert float infinity to integer"));
                }
                // A whole float is written with every one of its digits.
                let whole = x.trunc();
                return Ok((whole < 0.0, format!("{:.0}", whole.abs())));
            }
            Number::Float(_) => "float",
            Number::Not(python_type) => python_type,
        };
        let wanted = if integral {
            "an integer"
        } else {
            "a real number"
        };
        Err(refused(&format!(
            "%{} format: {wanted} is required, not {python_type}",
            self.kind
        )))
    }

    /// A float field's value: a number or a truth, as Python's `float()`.
    fn float(&self, value: &Value) -> Result<f64, Error> {
        match number(value) {
            Number::Integer {
                negative,
                magnitude,
            } => {
                let x = numeric::float_of_u128(magnitude);
                Ok(if negative { -x } else { x })
            }
            Number::Float(x) => Ok(x),
            Number::Not(python_type) => Err(refused(&format!(
                "%{} format: a real number is required, not {python_type}",
                self.kind
            ))),
        }
    }

    fn write_integer(&self, negative: bool, mut digits: String, out: &mut String) {
        // The precision is the fewest digits, made up with zeros in front.
        if let Some(precision) = self.precision
            && digits.len() < precision
        {
            digits.insert_str(0, &"0".repeat(precision - digits.len()));
        }
        let prefix = match self.kind {
            'o' if self.alternate => "0o",
            'x' if self.alternate => "0x",
            'X' if self.alternate => "0X",
            _ => "",
        };
        self.pad(Some(negative), prefix, &digits, true, out);
    }

    fn write_float(&self, x: f64, out: &mut String) {
        let upper = self.kind.is_ascii_uppercase();
        let text = if x.is_nan() {
            if upper {
                "NAN".to_owned()
            } else {
                "nan".to_owned()
            }
        } else if x.is_infinite() {
            if upper {
                "INF".to_owned()
            } else {
                "inf".to_owned()
            }
        } else {
            let precision = self.precision.unwrap_or(6);
            let text = match self.kind.to_ascii_lowercase() {
                'e' => exponent_form(x.abs(), precision, self.alternate),
                'f' => fixed_form(x.abs(), precision, self.alternate),
                _ => general_form(x.abs(), precision, self.alternate),
            };
            if upper {
                text.to_ascii_uppercase()
            } else {
                text
            }
        };
        // NaN is written without a sign whatever its sign bit, as CPython does.
        let negative = x.is_sign_negative() && !x.is_nan();
        self.pad(Some(negative), "", &text, true, out);
    }

    /// Lays out `body` -- digits, or text -- with its sign, its prefix and
    /// the padding to the width, as Python's `unicode_format_arg_output`:
    /// on the right for `-`; with zeros after the sign and the prefix for `0`
    /// where `numeric`; with spaces before all of it otherwise.
    fn pad(
        &self,
        negative: Option<bool>,
        prefix: &str,
        body: &str,
        numeric: bool,
        out: &mut String,
    ) {
        let sign = match (negative, self.sign) {
            (Some(true), _) => "-",
            (Some(false), Sign::Plus) => "+",
            (Some(false), Sign::Space) => " ",
            _ => "",
        };
        // A width is counted in characters, a walk paid for; no width, and
        // nothing is counted.
        let fill = if self.width == 0 {
            0
        } else {
            crate::vm::fuel::walked(crate::vm::fuel::Walk::Read, body.len());
            let len = sign.len() + prefix.len() + body.chars().count();
            self.width.saturating_sub(len)
        };
        // The field's room taken once, rather than grown as it is written.
        out.reserve(sign.len() + prefix.len() + body.len() + fill);
        match self.padding {
            Padding::After => {
                out.push_str(sign);
                out.push_str(prefix);
                out.push_str(body);
                out.extend(std::iter::repeat_n(' ', fill));
            }
            Padding::Zeros if numeric => {
                out.push_str(sign);
                out.push_str(prefix);
                out.extend(std::iter::repeat_n('0', fill));
                out.push_str(body);
            }
            Padding::Zeros | Padding::Before => {
                out.extend(std::iter::repeat_n(' ', fill));
                out.push_str(sign);
                out.push_str(prefix);
                out.push_str(body);
            }
        }
    }
}

/// A field's `(key)`, from past its `(`: the key runs to the parenthesis
/// that closes the first, which those inside it are counted to find.
fn read_key(after: &str) -> Result<(&str, &str), Error> {
    let mut depth = 1usize;
    let end = after
        .char_indices()
        .find(|&(_, c)| {
            match c {
                '(' => depth += 1,
                ')' => depth -= 1,
                _ => {}
            }
            depth == 0
        })
        .map(|(at, _)| at)
        .ok_or_else(|| refused("incomplete format key"))?;
    Ok((&after[..end], &after[end + 1..]))
}

/// `x`, not negative and finite, as `%e`: one digit, the precision's digits
/// after the point, and an exponent of at least two digits.
fn exponent_form(x: f64, precision: usize, alternate: bool) -> String {
    let rust = format!("{x:.precision$e}");
    let (mantissa, exponent) = split_exponent(&rust);
    let mut text = mantissa.to_owned();
    if alternate && !text.contains('.') {
        text.push('.');
    }
    let _ = write!(
        text,
        "e{}{:02}",
        if exponent < 0 { '-' } else { '+' },
        exponent.unsigned_abs()
    );
    text
}

/// `x`, not negative and finite, as `%f`.
fn fixed_form(x: f64, precision: usize, alternate: bool) -> String {
    let mut text = format!("{x:.precision$}");
    if alternate && precision == 0 {
        text.push('.');
    }
    text
}

/// `x`, not negative and finite, as `%g`: fixed for an exponent from -4 up
/// to the precision, the exponent form past that, and -- unless `#` asks to
/// keep them -- no zeros at the end of the fraction, nor a point with none.
fn general_form(x: f64, precision: usize, alternate: bool) -> String {
    let digits = precision.max(1);
    // The exponent as the number rounds to these digits, which is where
    // 9.9999 becomes 1e+01.
    let rounded = format!("{x:.prec$e}", prec = digits - 1);
    let (_, exponent) = split_exponent(&rounded);
    // The digits are held to MAX_SIZE, which an i64 holds.
    let wide = i64::try_from(digits).unwrap_or(i64::MAX);
    let exponent = i64::from(exponent);
    let mut text = if (-4..wide).contains(&exponent) {
        let decimals = usize::try_from(wide - 1 - exponent).unwrap_or(0);
        fixed_form(x, decimals, alternate)
    } else {
        exponent_form(x, digits - 1, alternate)
    };
    if !alternate {
        let (mantissa, tail) = match text.find('e') {
            Some(at) => text.split_at(at),
            None => (text.as_str(), ""),
        };
        if mantissa.contains('.') {
            let trimmed = mantissa.trim_end_matches('0').trim_end_matches('.');
            text = format!("{trimmed}{tail}");
        }
    }
    text
}

/// A Rust `{:e}` number's mantissa and exponent.
fn split_exponent(text: &str) -> (&str, i32) {
    let (mantissa, exponent) = text.split_once('e').unwrap_or((text, "0"));
    (mantissa, exponent.parse().unwrap_or(0))
}

/// A float as Python's `repr()` writes it: the shortest digits that read
/// back as the same float, fixed for a decimal exponent from -4 to 15 with at
/// least one digit after the point, and in the exponent form past that.
/// Written as it is worked out, with nothing allocated, and paid for
/// ([`fuel::FLOAT_WRITTEN`](crate::vm::fuel::FLOAT_WRITTEN)) as a comparison
/// is: written whatever is left, so that the writing fails only where `out`
/// refuses it, and a render that ran out ends at its next instruction.
pub(crate) fn float_repr(x: f64, out: &mut impl fmt::Write) -> Result<(), fmt::Error> {
    crate::vm::fuel::float_written();
    if x.is_nan() {
        return out.write_str("nan");
    }
    if x.is_infinite() {
        return out.write_str(if x < 0.0 { "-inf" } else { "inf" });
    }
    let (digits, exponent) = shortest_digits(x.abs());
    let digits = digits.as_str();
    if x.is_sign_negative() {
        out.write_char('-')?;
    }
    if (-4..16).contains(&exponent) {
        let point = exponent + 1;
        if point <= 0 {
            out.write_str("0.")?;
            for _ in point..0 {
                out.write_char('0')?;
            }
            out.write_str(digits)
        } else {
            let point = usize::try_from(point).unwrap_or(0);
            if digits.len() <= point {
                out.write_str(digits)?;
                for _ in digits.len()..point {
                    out.write_char('0')?;
                }
                out.write_str(".0")
            } else {
                out.write_str(&digits[..point])?;
                out.write_char('.')?;
                out.write_str(&digits[point..])
            }
        }
    } else {
        out.write_str(&digits[..1])?;
        if digits.len() > 1 {
            out.write_char('.')?;
            out.write_str(&digits[1..])?;
        }
        write!(
            out,
            "e{}{:02}",
            if exponent < 0 { '-' } else { '+' },
            exponent.unsigned_abs()
        )
    }
}

/// A few bytes of text, kept where they are made: a float's shortest form is
/// at most 24 of them, and its digits 17.
#[derive(Clone, Copy, Default)]
struct Short {
    bytes: [u8; 32],
    len: usize,
}

impl Short {
    fn as_str(&self) -> &str {
        std::str::from_utf8(&self.bytes[..self.len]).unwrap_or_default()
    }
}

impl fmt::Write for Short {
    fn write_str(&mut self, text: &str) -> fmt::Result {
        let end = self.len + text.len();
        self.bytes
            .get_mut(self.len..end)
            .ok_or(fmt::Error)?
            .copy_from_slice(text.as_bytes());
        self.len = end;
        Ok(())
    }
}

/// The fewest digits that read back as `x`, not negative and finite, and the
/// exponent of the first, as Python's `repr` chooses them.
///
/// Rust's `{:e}` writes the fewest digits too, and the same ones but where
/// two are exactly as close to `x`: Python takes the even last digit, Rust
/// the greater -- `1608882928643910.25` is `...910.2` to Python. Such a tie
/// takes as many digits as a float has, so shorter ones are not looked at.
fn shortest_digits(x: f64) -> (Short, i32) {
    let mut shortest = Short::default();
    // At most 24 bytes, which it holds.
    let _ = write!(shortest, "{x:e}");
    let (mantissa, exponent) = split_exponent(shortest.as_str());
    let mut digits = Short::default();
    for digit in mantissa.chars().filter(char::is_ascii_digit) {
        let _ = digits.write_char(digit);
    }
    if let Some(last) = digits.as_str().bytes().last()
        && digits.len >= 15
        && (last - b'0') % 2 == 1
    {
        let mut even = digits;
        even.len -= 1;
        let _ = even.write_char(char::from(last - 1));
        let mut candidate = Short::default();
        // At most 24 bytes: the digits and an exponent of three.
        let _ = write!(candidate, "0.{}e{}", even.as_str(), exponent + 1);
        let reads_back = candidate.as_str().parse::<f64>() == Ok(x);
        if reads_back && is_halfway(x, even.as_str(), exponent) {
            digits = even;
        }
    }
    (digits, exponent)
}

/// Whether `x`, finite and not negative, is exactly halfway between `even`
/// -- its digits, the first at the decimal `exponent` -- and the number one
/// unit greater in its last digit: whether `x` is those digits followed by a
/// 5, and nothing after it.
///
/// Worked out in integers: `x` is `m * 2^q` with `m` odd, and the halfway
/// number `d * 10^p` with `d` -- the digits and the 5 -- odd too, so the two
/// are equal just where the powers of two agree, `q == p`, and the odd parts
/// do, `m * 5^-p == d`. A `p` of nought or more never is: a halfway number
/// falls inside a float's rounding interval, where its digits read back as
/// it, only once `d` is some 4.5e16 or more, and then `m`, which would be
/// `d * 5^p`, is past a mantissa's 53 bits -- so only a number with a
/// fraction is ever halfway.
fn is_halfway(x: f64, even: &str, exponent: i32) -> bool {
    let bits = x.to_bits();
    let fraction = bits & ((1 << 52) - 1);
    let biased = i32::try_from(bits >> 52).unwrap_or(0);
    // A subnormal number, biased nought, has no hidden bit and the power of
    // the least normal one.
    let mantissa = fraction | (u64::from(biased != 0) << 52);
    let power = biased.max(1) - 1075;
    // Nought, which has no odd part, is no halfway number either.
    let zeros = mantissa.trailing_zeros();
    let (odd, power) = (
        u128::from(mantissa.checked_shr(zeros).unwrap_or(0)),
        power + i32::try_from(zeros).unwrap_or(0),
    );
    // The digits and a 5: at most 18 digits, which a u128 holds -- and more
    // are no halfway number.
    let halfway = even.bytes().chain(*b"5").try_fold(0_u128, |number, digit| {
        number
            .checked_mul(10)?
            .checked_add(u128::from(digit - b'0'))
    });
    let digits = i32::try_from(even.len()).unwrap_or(i32::MAX);
    let place = exponent - digits;
    power == place
        && u32::try_from(-place)
            .ok()
            .and_then(|fives| 5_u128.checked_pow(fives))
            .and_then(|scale| odd.checked_mul(scale))
            .is_some_and(|scaled| Some(scaled) == halfway)
}

/// A value as Python's `repr()` or, `ascii`, `ascii()` writes it.
fn repr(value: &Value, ascii: bool) -> Result<String, Error> {
    let repr = match value.as_str().filter(|_| value.kind() == ValueKind::String) {
        Some(text) => {
            let mut out = String::with_capacity(text.len() + 2);
            // Writing to a `String` does not fail.
            let _ = crate::repr::text(text, value.is_safe(), &mut out);
            out
        }
        None => ok!(crate::bounds::text_of(value)).into_owned(),
    };
    Ok(if ascii {
        crate::repr::ascii(&repr)
    } else {
        repr
    })
}

/// `%c`'s character: a code point, or text of exactly one character.
fn character(value: &Value) -> Result<char, Error> {
    if let Some(text) = value.as_str().filter(|_| value.kind() == ValueKind::String) {
        let mut chars = text.chars();
        return match (chars.next(), chars.next()) {
            (Some(c), None) => Ok(c),
            _ => Err(refused("%c requires an int or a single character")),
        };
    }
    let code = match value.0 {
        ValueRepr::Bool(truth) => i128::from(truth),
        ValueRepr::U64(n) => i128::from(n),
        ValueRepr::I64(n) => i128::from(n),
        ValueRepr::I128(n) => n.0,
        ValueRepr::U128(n) => i128::try_from(n.0).unwrap_or(i128::MAX),
        _ => return Err(refused("%c requires an int or a single character")),
    };
    u32::try_from(code)
        .ok()
        .filter(|&code| code < 0x11_0000)
        .and_then(char::from_u32)
        .ok_or_else(|| refused("%c arg not in range(0x110000)"))
}

/// A `*` width or precision: an integer argument.
fn star(value: &Value) -> Result<i128, Error> {
    match value.0 {
        ValueRepr::Bool(truth) => Ok(i128::from(truth)),
        ValueRepr::U64(n) => Ok(i128::from(n)),
        ValueRepr::I64(n) => Ok(i128::from(n)),
        ValueRepr::I128(n) => Ok(n.0),
        ValueRepr::U128(n) => Ok(i128::try_from(n.0).unwrap_or(i128::MAX)),
        _ => Err(refused("* wants int")),
    }
}

fn split_digits(text: &str) -> (&str, &str) {
    let end = text
        .find(|c: char| !c.is_ascii_digit())
        .unwrap_or(text.len());
    text.split_at(end)
}

fn parse_size(digits: &str, what: &str) -> Result<usize, Error> {
    if digits.is_empty() {
        return Ok(0);
    }
    // Digits past what u128 holds are past MAX_SIZE all the same.
    size(digits.parse().unwrap_or(u128::MAX), what)
}

fn size(n: u128, what: &str) -> Result<usize, Error> {
    usize::try_from(n)
        .ok()
        .filter(|&n| n <= MAX_SIZE)
        .ok_or_else(|| refused(&format!("{what} too big: past {MAX_SIZE}")))
}

/// A value as a numeric field reads it: Python's `int` -- a truth among
/// them -- or its `float`, or no number.
enum Number {
    /// An integer, as its sign and its magnitude.
    Integer {
        negative: bool,
        magnitude: u128,
    },
    Float(f64),
    /// No number: what else it is, by the name Python gives its type.
    Not(&'static str),
}

/// `value` as the number a numeric field reads -- or, for anything else, the
/// name Python gives the type of what it would be in it.
fn number(value: &Value) -> Number {
    let integer = |negative, magnitude| Number::Integer {
        negative,
        magnitude,
    };
    match value.0 {
        ValueRepr::Bool(truth) => integer(false, u128::from(truth)),
        ValueRepr::U64(n) => integer(false, u128::from(n)),
        ValueRepr::U128(n) => integer(false, n.0),
        ValueRepr::I64(n) => integer(n < 0, u128::from(n.unsigned_abs())),
        ValueRepr::I128(n) => integer(n.0 < 0, n.0.unsigned_abs()),
        ValueRepr::F64(x) => Number::Float(x),
        ValueRepr::None => Number::Not("NoneType"),
        ValueRepr::Undefined(_) => Number::Not("Undefined"),
        _ => Number::Not(match value.kind() {
            ValueKind::String => "str",
            ValueKind::Seq => "list",
            ValueKind::Map => "dict",
            _ => "object",
        }),
    }
}

/// A field refused. Python raises a `TypeError` for a value of the wrong
/// type and a `ValueError` for a wrong value; the engine has one kind for
/// both, and the words say which it is.
fn refused(detail: &str) -> Error {
    Error::new(ErrorKind::InvalidOperation, detail.to_owned())
}
