// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `gnome-calculator`: `lib/serializer.vala`; ported to Rust, the integer digits an
//! exact conversion made at once.
//!
//! A number written out: lib/serializer.vala, GNOME Calculator's
//! `Serializer`.
//!
//! Four formats: fixed (every integer digit, then up to the trailing
//! digits of the fraction), scientific and engineering (one, or up to three,
//! digits before the radix and a power of the base), and automatic, which
//! is fixed while the integer part is short and the value does not round to
//! zero, else scientific. A value converted to another base (`x in hex`) is
//! written fixed, with the base as a subscript; exponents are written in
//! the base as superscripts, `\u{1d2c}` to `\u{1da0}` for its letters.
//! Rounding is upstream's: half a unit of the last digit is added to the
//! magnitude, at the number's precision, and the digits are cut there.
//!
//! The integer digits are an exact conversion of the binary value, made at
//! once, where upstream divided by the base once per digit at the number's
//! precision (quadratic in the length, and inexact beyond `2^precision`;
//! the porting specification, 4.2.9). A component of a complex value that
//! is below its partner by all but the last 64 bits of the precision is a
//! residue of rounding, and is written as zero (13 #12: `e^(i\u{3c0})` is
//! `\u{2212}1`).
//!
//! A result is shown ([`Serialiser::show`]) in one of the [`Form`]s it
//! offers -- the decimal, or for an exact rational that is no integer the
//! recurring decimal, the improper fraction and the mixed number -- or as
//! the continued fraction a function asks for, and marked approximate
//! where the text, read back as the literal reader reads it, is not the
//! value: the owner's decision Q-601, which upstream had no counterpart of.

use std::cmp::Ordering;

use atomos_multiprecision::{Float, Integer, Rational};

use crate::budget::Budget;
use crate::error::{Error, Kind};
use crate::form::{
    FRACTION_SLASH, Form, OVERLINE, PERIOD_BOUND, Shown, TERM_BOUND, WHOLE_SEPARATOR,
};
use crate::number::fraction::{self, Convergents, Expansion, Terms};
use crate::number::{EXACT_BITS, Number, literal};
use crate::text::{self, Text};

/// The bits of the precision a residue of rounding may hold.
const RESIDUE_GUARD: u32 = 64;

/// The superscript digits of an exponent.
const SUPERSCRIPT_DIGITS: [char; 16] = [
    '\u{2070}', '\u{b9}', '\u{b2}', '\u{b3}', '\u{2074}', '\u{2075}', '\u{2076}', '\u{2077}',
    '\u{2078}', '\u{2079}', '\u{1d2c}', '\u{1d2e}', '\u{1d9c}', '\u{1d30}', '\u{1d31}', '\u{1da0}',
];

/// The subscript digits of a base.
const SUBSCRIPT_DIGITS: [char; 10] = [
    '\u{2080}', '\u{2081}', '\u{2082}', '\u{2083}', '\u{2084}', '\u{2085}', '\u{2086}', '\u{2087}',
    '\u{2088}', '\u{2089}',
];

/// The minus sign.
const MINUS: char = '\u{2212}';

/// The separator of digit groups outside decimal.
const NARROW_SPACE: char = '\u{202f}';

/// How a number is written (`DisplayFormat`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum Format {
    /// Fixed while the integer part is short, else scientific.
    #[default]
    Automatic,
    /// Every integer digit, and the fraction to the trailing digits.
    Fixed,
    /// One digit before the radix, and a power of the base.
    Scientific,
    /// One to three digits before the radix, and a power of the base
    /// that is a multiple of three.
    Engineering,
}

/// How numbers are written: the format, the bases and the locale's
/// separators.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Serialiser {
    /// The format.
    pub format: Format,
    /// The base numbers are written in by default, and exponents are
    /// powers of.
    pub base: u32,
    /// The base this number is written in: the default base, unless the
    /// expression converted to another.
    pub representation_base: u32,
    /// The digits of the fraction at most.
    pub trailing_digits: usize,
    /// The integer digits a decimal number is written fixed with at most
    /// in the automatic format.
    pub leading_digits: usize,
    /// Whether the integer digits are grouped.
    pub show_separators: bool,
    /// Whether the fraction keeps its trailing zeroes.
    pub show_zeroes: bool,
    /// The radix of the locale.
    pub radix: char,
    /// The separator of the locale's digit groups, in decimal.
    pub separator: char,
    /// The digits of a group, in decimal.
    pub separator_count: usize,
    /// Whether the fixed format refuses a value beyond two to the power of
    /// its precision (`check_fixed_max` with `fixed_max` set).
    pub limit_fixed: bool,
}

impl Serialiser {
    /// A serialiser of a format, a base and trailing digits, with
    /// upstream's other defaults: twelve leading digits, no grouping, no
    /// trailing zeroes, the C locale's `.` and space, groups of three, and
    /// the fixed format bounded.
    #[must_use]
    pub fn new(format: Format, base: u32, trailing_digits: usize) -> Self {
        Self {
            format,
            base,
            representation_base: base,
            trailing_digits,
            leading_digits: 12,
            show_separators: false,
            show_zeroes: false,
            radix: '.',
            separator: ' ',
            separator_count: 3,
            limit_fixed: true,
        }
    }

    /// The separator of digit groups in the representation base: the
    /// locale's in decimal, a narrow no-break space in the others.
    #[must_use]
    pub fn group_separator(&self) -> char {
        if self.representation_base == 10 {
            self.separator
        } else {
            NARROW_SPACE
        }
    }

    /// The digits of a group in the representation base: the locale's in
    /// decimal, four in the others.
    #[must_use]
    pub fn group_size(&self) -> usize {
        if self.representation_base == 10 {
            self.separator_count
        } else {
            4
        }
    }

    /// Whether a character separates digit groups (`is_thousands_separator`).
    #[must_use]
    pub fn is_separator(&self, character: char) -> bool {
        character == self.separator || character == NARROW_SPACE
    }

    /// Zero as this serialiser writes it (`zero_string`).
    #[must_use]
    pub fn zero(&self) -> String {
        let zero = Float::new(64);
        let (rounded, whole) = self.rounded(&zero);
        self.fixed_text(&zero, &rounded, &whole.to_string(), false)
    }

    /// Writes a number (`to_string`), in bases brought within 2 to 16.
    ///
    /// # Errors
    ///
    /// The fixed format is asked of a value beyond its bound, "The result
    /// is too long to display in fixed format"; a part is an infinity or
    /// not a number, "Overflow error"; the value has more digits than the
    /// budget allows, or the budget ran out.
    pub fn write(&self, number: &Number, budget: &mut Budget) -> Result<String, Error> {
        if !number.is_finite() {
            return Ok(non_finite(number));
        }
        finite(number.real())?;
        finite(number.imaginary())?;
        let within = Self {
            base: self.base.clamp(2, 16),
            representation_base: self.representation_base.clamp(2, 16),
            ..self.clone()
        };
        within.write_within(number, budget)
    }

    /// Writes a finite number, the bases within 2 to 16.
    fn write_within(&self, number: &Number, budget: &mut Budget) -> Result<String, Error> {
        let (real, imaginary) = without_residue(number);
        if self.representation_base != self.base {
            return self.fixed(&real, &imaginary, budget).map(|(text, _)| text);
        }
        match self.format {
            Format::Automatic => self.automatic(&real, &imaginary, false, budget),
            Format::Fixed => self.fixed(&real, &imaginary, budget).map(|(text, _)| text),
            Format::Scientific | Format::Engineering => {
                let engineering = self.format == Format::Engineering;
                if self.representation_base == 10 {
                    self.exponential(&real, &imaginary, engineering, budget)
                } else {
                    self.automatic(&real, &imaginary, engineering, budget)
                }
            }
        }
    }

    /// The forms a number is switched between, the decimal first: for an
    /// exact rational that is no integer, where it is written in decimal --
    /// the bases of the Programming view are a machine word's, whose
    /// fractions no notation writes -- and where the budget allows its
    /// digits, the improper fraction, the mixed number beyond one, where it
    /// is not the improper fraction, and the recurring decimal where its
    /// digits recur within [`PERIOD_BOUND`]. The continued fraction
    /// is no form switched to: a function asks for it.
    #[must_use]
    pub fn forms(&self, number: &Number, budget: &Budget) -> Vec<Form> {
        let fraction = number
            .exact()
            .filter(|exact| *exact.denominator() != 1)
            .filter(|_| self.base == 10 && self.representation_base == 10)
            .filter(|exact| budget.check_output_digits(fraction_digits(exact)).is_ok());
        let Some(exact) = fraction else {
            return vec![Form::Decimal];
        };
        let mut forms = vec![Form::Decimal, Form::ImproperFraction];
        if exact.numerator().clone().absolute() >= *exact.denominator() {
            forms.push(Form::MixedNumber);
        }
        if recurrence(exact, budget).is_some() {
            forms.push(Form::RecurringDecimal);
        }
        forms
    }

    /// Shows a number in a form (Q-601): in `form` where the number offers
    /// it ([`Serialiser::forms`]) -- a mixed number of a proper fraction is
    /// the fraction -- or as its continued fraction where it is real and
    /// written in decimal, else as a decimal; and marked approximate where
    /// its text is not its value: the decimal's text read back as a
    /// rational ([`Serialiser::read_back`]) and compared with the exact
    /// rational, every value without one, whose float may be a rounding
    /// however short its digits, and a continued fraction cut; a fraction
    /// and a recurring decimal are exact by construction, and an infinity
    /// or NaN held as its bits is named, not approximated.
    ///
    /// # Errors
    ///
    /// As [`Serialiser::write`]; the budget ran out.
    pub fn show(&self, number: &Number, form: Form, budget: &mut Budget) -> Result<Shown, Error> {
        if form == Form::ContinuedFraction
            && let Some(shown) = self.continued_fraction(number, budget)?
        {
            return Ok(shown);
        }
        let offered = self.forms(number, budget);
        let form = match form {
            Form::MixedNumber if !offered.contains(&form) => Form::ImproperFraction,
            _ => form,
        };
        let exact_text = number
            .exact()
            .filter(|_| form.is_exact() && offered.contains(&form))
            .and_then(|exact| match form {
                Form::RecurringDecimal => self.recurring(exact, budget),
                _ => Some(self.fraction(exact, form == Form::MixedNumber)),
            });
        if let Some(text) = exact_text {
            budget.check()?;
            return Ok(Shown {
                text,
                form,
                approximate: false,
            });
        }
        let text = self.write(number, budget)?;
        let approximate = number.is_finite()
            && number.exact().is_none_or(|exact| {
                self.read_back(&text, number.precision()).as_ref() != Some(exact)
            });
        Ok(Shown {
            text,
            form: Form::Decimal,
            approximate,
        })
    }

    /// A recurring decimal written (Q-601): the sign once in front, the
    /// integer digits grouped as a decimal's, the radix, the digits before
    /// the period, and each digit of the period followed by U+0305; none
    /// where the digits end or recur beyond [`PERIOD_BOUND`]. Written fixed
    /// in every format: the period is the point of the form.
    fn recurring(&self, exact: &Rational, budget: &Budget) -> Option<String> {
        let (pre_period, period) = recurrence(exact, budget)?;
        let places = usize::try_from(pre_period)
            .ok()?
            .checked_add(usize::try_from(period).ok()?)?;
        let numerator = exact.numerator().clone().absolute();
        let denominator = exact.denominator();
        let whole = &numerator / denominator;
        let scale = Integer::natural_power(10, u32::try_from(places).ok()?)?;
        let digits = ((&numerator % denominator) * scale / denominator.clone()).to_string_radix(10);
        let digits = format!("{digits:0>places$}");
        let (before, recurring) = digits.split_at(places - usize::try_from(period).ok()?);
        let mut text = String::with_capacity(places * 3 + 4);
        if exact.numerator().is_negative() {
            text.push(MINUS);
        }
        text.push_str(&self.grouped(&whole.to_string_radix(10)));
        text.push(self.radix);
        text.push_str(before);
        for digit in recurring.chars() {
            text.push(digit);
            text.push(OVERLINE);
        }
        Some(text)
    }

    /// A real number's continued fraction written (Q-601), `[a\u{2080};
    /// a\u{2081}, \u{2026}]`, its terms ungrouped: all of an exact rational's,
    /// up to [`TERM_BOUND`]; of a value without one, the terms of the binary
    /// fraction its float holds until the convergent is within
    /// `10^-trailing_digits` of it, the decimals the accuracy shows. Where
    /// terms remain, U+2026 ends them and the text is marked approximate, as
    /// every value without its rational is. None where the number is
    /// complex, not in decimal, or its float's binary fraction longer than
    /// an exact rational may be, or its digits beyond the budget's, as the
    /// fractions are offered, or the accuracy's decimals more than a number
    /// holds.
    ///
    /// # Errors
    ///
    /// The budget ran out, a step a term.
    fn continued_fraction(
        &self,
        number: &Number,
        budget: &mut Budget,
    ) -> Result<Option<Shown>, Error> {
        let value = number
            .rational_value()
            .filter(|_| self.base == 10 && self.representation_base == 10);
        // A value without its rational is cut at `10^-trailing_digits`,
        // none where the accuracy asks for more digits than a number holds.
        let places = u32::try_from(self.trailing_digits).unwrap_or(u32::MAX);
        let scale = number
            .exact()
            .is_none()
            .then(|| Integer::natural_power(10, places));
        let Some(value) = value
            .filter(|value| budget.check_output_digits(fraction_digits(value)).is_ok())
            .filter(|_| scale != Some(None))
        else {
            return Ok(None);
        };
        let scale = scale.flatten();
        // |p/q - a/b| <= 10^-d, of integers alone: |p b - q a| 10^d <= q b.
        let within = |convergents: &Convergents, scale: &Integer| {
            let (numerator, denominator) = convergents.parts();
            let difference = numerator.clone() * value.denominator().clone()
                - denominator.clone() * value.numerator().clone();
            difference.absolute() * scale.clone()
                <= denominator.clone() * value.denominator().clone()
        };
        let mut terms = Terms::of(&value).peekable();
        let mut convergents = Convergents::default();
        let mut text = String::from("[");
        let mut count = 0;
        let mut cut = false;
        while let Some(term) = terms.next() {
            budget.charge(1)?;
            count += 1;
            let close = match &scale {
                Some(scale) => {
                    convergents.push(&term);
                    within(&convergents, scale)
                }
                None => count == TERM_BOUND,
            };
            text.push_str(match count {
                1 => "",
                2 => "; ",
                _ => ", ",
            });
            if term.is_negative() {
                text.push(MINUS);
            }
            text.push_str(&term.absolute().to_string_radix(10));
            if close && terms.peek().is_some() {
                text.push_str(if count == 1 {
                    "; \u{2026}"
                } else {
                    ", \u{2026}"
                });
                cut = true;
                break;
            }
        }
        text.push(']');
        Ok(Some(Shown {
            text,
            form: Form::ContinuedFraction,
            approximate: scale.is_some() || cut,
        }))
    }

    /// A fraction written (Q-601): the sign once in front, then the
    /// numerator, U+2044 and the denominator -- for a mixed number the
    /// whole part and U+2009 before them, where there is one -- each run of
    /// digits grouped as the integer digits of a decimal are; but a mixed
    /// number's not where the groups are set apart by a space, so that the
    /// one space a mixed number has is the one after its whole part.
    fn fraction(&self, exact: &Rational, mixed: bool) -> String {
        let numerator = exact.numerator().clone().absolute();
        let denominator = exact.denominator();
        let spaced = self.group_separator().is_whitespace();
        let digits = |integer: &Integer| {
            let digits = integer.to_string_radix(10);
            if mixed && spaced {
                digits
            } else {
                self.grouped(&digits)
            }
        };
        let mut text = String::new();
        if exact.numerator().is_negative() {
            text.push(MINUS);
        }
        let whole = &numerator / denominator;
        let proper = if mixed && !whole.is_zero() {
            text.push_str(&digits(&whole));
            text.push(WHOLE_SEPARATOR);
            &numerator % denominator
        } else {
            numerator
        };
        text.push_str(&digits(&proper));
        text.push(FRACTION_SLASH);
        text.push_str(&digits(denominator));
        text
    }

    /// The value a decimal this serialiser wrote stands for, read back as
    /// the literal reader reads a number ([`literal::read`]): the digits
    /// without their group separators, the radix as `.`, a subscript base,
    /// and times a power of the base where an exponent follows; nothing for
    /// a text that is none such -- a complex value, a name.
    ///
    /// An exponent whose power of the base would be longer than
    /// [`EXACT_BITS`] -- its places times the bits of one digit of the base,
    /// `\u{2308}log\u{2082} base\u{2309}` -- is not taken to its power: no
    /// exact rational is that long, so the text cannot be one's value, and
    /// the power is never built.
    #[must_use]
    pub fn read_back(&self, text: &str, precision: u32) -> Option<Rational> {
        let separator = self.group_separator();
        let (mantissa, exponent) = text.split_once("\u{d7}10").unwrap_or((text, ""));
        let literal: String = mantissa
            .chars()
            .filter(|character| *character != separator)
            .map(|character| {
                if character == self.radix {
                    '.'
                } else {
                    character
                }
            })
            .collect();
        let read = literal::read(&literal, self.base, precision).ok()?;
        let value = read.exact().cloned()?;
        let (negative, digits) = match exponent.strip_prefix('\u{207b}') {
            Some(digits) => (true, digits),
            None => (false, exponent),
        };
        let digit_bits = u64::from(self.base.saturating_sub(1).bit_width());
        let mut places: u64 = 0;
        for digit in digits.chars() {
            let value = SUPERSCRIPT_DIGITS
                .iter()
                .position(|superscript| *superscript == digit)
                .and_then(|value| u64::try_from(value).ok())
                .filter(|value| *value < u64::from(self.base))?;
            places = places
                .checked_mul(u64::from(self.base))?
                .checked_add(value)
                .filter(|places| places.saturating_mul(digit_bits) <= u64::from(EXACT_BITS))?;
        }
        // Bounded above by `EXACT_BITS`, far below what `natural_power` refuses.
        let power = u32::try_from(places)
            .ok()
            .and_then(|places| Integer::natural_power(self.base, places))
            .map(Rational::from)?;
        Some(if negative {
            value / power
        } else {
            value * power
        })
    }

    /// Writes an angle in degrees as degrees, minutes and seconds
    /// (`to_dms_string`): a value within a hair of a whole degree or minute
    /// is that, and sixty seconds carry.
    ///
    /// # Errors
    ///
    /// The angle is complex, or as [`Serialiser::write`].
    pub fn write_dms(&self, angle: &Number, budget: &mut Budget) -> Result<String, Error> {
        let precision = angle.precision();
        let hair = Number::of_real(hair(angle.absolute().real(), precision));
        let mut degrees = angle.clone();
        let rounded = degrees.round()?;
        if degrees.subtract(&rounded).absolute().compare(&hair) == Ordering::Less {
            degrees = rounded;
        }
        let mut minutes = degrees.fractional_component().multiply_integer(60);
        let rounded = minutes.round()?;
        if minutes.subtract(&rounded).absolute().compare(&hair) == Ordering::Less {
            minutes = rounded;
        }
        let mut degrees_text = self.write(&degrees.integer_component(), budget)?;
        let mut minutes_text = self.write(&minutes.integer_component(), budget)?;
        let mut seconds_text =
            self.write(&minutes.fractional_component().multiply_integer(60), budget)?;
        if seconds_text.starts_with("60") {
            seconds_text = self.zero();
            let one = Number::integer(precision, 1);
            if minutes_text.starts_with("59") {
                minutes_text = self.zero();
                degrees_text = self.write(&degrees.integer_component().add(&one), budget)?;
            } else {
                minutes_text = self.write(&minutes.integer_component().add(&one), budget)?;
            }
        }
        Ok(format!(
            "{degrees_text}\u{b0}{minutes_text}\u{2032}{seconds_text}\u{2033}"
        ))
    }

    /// The automatic format (`to_automatic_string`): fixed where the
    /// integer part has few enough digits and the value does not round to
    /// zero, else exponential.
    fn automatic(
        &self,
        real: &Float,
        imaginary: &Float,
        engineering: bool,
        budget: &mut Budget,
    ) -> Result<String, Error> {
        let limit = match self.representation_base {
            2 => 64,
            8 => 22,
            16 => 16,
            _ => self.leading_digits,
        };
        match self.fixed(real, imaginary, budget) {
            Ok((text, digits)) if digits <= limit && text != self.zero() => Ok(text),
            _ => self.exponential(real, imaginary, engineering, budget),
        }
    }

    /// The fixed format of a value, and the integer digits of its longer
    /// part (`cast_to_string`).
    fn fixed(
        &self,
        real: &Float,
        imaginary: &Float,
        budget: &mut Budget,
    ) -> Result<(String, usize), Error> {
        let (mut text, mut digits) = self.fixed_real(real, false, budget)?;
        if imaginary.is_zero() {
            return Ok((text, digits));
        }
        let zero = self.zero();
        let mut force_sign = true;
        if text == zero {
            text.clear();
            force_sign = false;
        }
        let (part, part_digits) = self.fixed_real(imaginary, force_sign, budget)?;
        digits = digits.max(part_digits);
        if part == zero || part.strip_prefix(['+', MINUS]) == Some(zero.as_str()) {
            if text.is_empty() {
                text = zero;
            }
        } else {
            append_imaginary(&mut text, &part);
        }
        Ok((text, digits))
    }

    /// The fixed format of a real value, and its integer digits
    /// (`cast_to_string_real`).
    fn fixed_real(
        &self,
        value: &Float,
        force_sign: bool,
        budget: &mut Budget,
    ) -> Result<(String, usize), Error> {
        let precision = value.precision();
        let base = self.representation_base;
        let magnitude = value.absolute(precision);
        if self.limit_fixed && magnitude > Float::power_of_two(32, i64::from(precision)) {
            return Err(Error::new(
                Kind::Mathematical,
                Text::of(text::FIXED_FORMAT_TOO_LONG),
            ));
        }
        let (rounded, whole) = self.rounded(&magnitude);
        let lower_bound = usize::try_from(whole.significant_bits().saturating_sub(1))
            .unwrap_or(usize::MAX)
            / usize::try_from(base.max(2).ilog2() + 1).unwrap_or(1);
        budget.check_output_digits(lower_bound)?;
        let integer_digits = whole.to_string_radix(base).to_uppercase();
        let digits = integer_digits.len();
        budget.check_output_digits(digits)?;
        Ok((
            self.fixed_text(value, &rounded, &integer_digits, force_sign),
            digits,
        ))
    }

    /// A magnitude with half a unit of the last digit added, at its
    /// precision, and the integer below it.
    fn rounded(&self, magnitude: &Float) -> (Float, Integer) {
        let precision = magnitude.precision();
        let base = Float::from(self.representation_base);
        let exponent = -i64::from(i32::try_from(self.trailing_digits + 1).unwrap_or(i32::MAX));
        let half = base
            .rounded(precision)
            .power_by_integer(exponent, precision)
            .product(&base, precision)
            .quotient(&Float::from(2), precision);
        let rounded = magnitude.sum(&half, precision);
        let whole = rounded.floor(precision).to_integer().unwrap_or_default();
        (rounded, whole)
    }

    /// The fixed text of a value of these rounded magnitude and integer
    /// digits: the digits grouped, the fraction to the trailing digits, the
    /// sign and the base.
    fn fixed_text(
        &self,
        value: &Float,
        rounded: &Float,
        integer_digits: &str,
        force_sign: bool,
    ) -> String {
        let precision = rounded.precision();
        let base = self.representation_base;
        let factor = Float::from(base);
        let mut text = self.grouped(integer_digits);
        let mut last_non_zero = text.len();
        text.push(self.radix);
        let mut fraction = rounded.fractional_part(precision);
        for _ in 0..self.trailing_digits {
            if fraction.is_zero() {
                break;
            }
            fraction = fraction.product(&factor, precision);
            let digit = fraction.floor(precision);
            let value = digit.floor_to_u32().unwrap_or(0);
            text.extend(char::from_digit(value % 16, 16).map(|digit| digit.to_ascii_uppercase()));
            if value != 0 {
                last_non_zero = text.len();
            }
            fraction = fraction.difference(&digit, precision);
        }
        if !self.show_zeroes || self.trailing_digits == 0 {
            text.truncate(last_non_zero);
        }
        if text != "0" || force_sign {
            if value.sign() == Some(Ordering::Less) {
                text.insert(0, MINUS);
            } else if force_sign {
                text.insert(0, '+');
            }
        }
        if base != self.base {
            text.extend(
                base.to_string()
                    .bytes()
                    .map(|digit| SUBSCRIPT_DIGITS[usize::from(digit - b'0')]),
            );
        }
        text
    }

    /// Integer digits with their groups separated, where they are shown.
    fn grouped(&self, digits: &str) -> String {
        let size = self.group_size();
        if !self.show_separators || size == 0 {
            return digits.to_owned();
        }
        let separator = self.group_separator();
        let mut text = String::with_capacity(digits.len() * 2);
        for (index, digit) in digits.chars().enumerate() {
            if index > 0 && (digits.len() - index).is_multiple_of(size) {
                text.push(separator);
            }
            text.push(digit);
        }
        text
    }

    /// The exponential format of a value (`cast_to_exponential_string`).
    fn exponential(
        &self,
        real: &Float,
        imaginary: &Float,
        engineering: bool,
        budget: &mut Budget,
    ) -> Result<String, Error> {
        let (mut text, exponent) = self.exponential_real(real, engineering, false, budget)?;
        self.append_exponent(&mut text, exponent);
        if imaginary.is_zero() {
            return Ok(text);
        }
        let mut force_sign = true;
        if text == self.zero() {
            text.clear();
            force_sign = false;
        }
        let (part, exponent) = self.exponential_real(imaginary, engineering, force_sign, budget)?;
        append_imaginary(&mut text, &part);
        self.append_exponent(&mut text, exponent);
        Ok(text)
    }

    /// The mantissa of a real value and its exponent
    /// (`cast_to_exponential_string_real`).
    fn exponential_real(
        &self,
        value: &Float,
        engineering: bool,
        force_sign: bool,
        budget: &mut Budget,
    ) -> Result<(String, i64), Error> {
        let mut text = String::new();
        if value.sign() == Some(Ordering::Less) {
            text.push(MINUS);
        } else if force_sign {
            text.push('+');
        }
        let precision = value.precision();
        let mut mantissa = value.absolute(precision);
        let mut exponent = 0;
        if !mantissa.is_zero() {
            exponent = self.exponent_of(&mantissa, budget)?;
            if engineering {
                exponent -= exponent.rem_euclid(3);
            }
            let power = Float::from(self.base)
                .rounded(precision)
                .power_by_integer(exponent, precision);
            mantissa = mantissa.quotient(&power, precision);
        }
        let mut digits = self.fixed_real(&mantissa, false, budget)?.0;
        if engineering {
            digits.retain(|character| character != self.separator);
            if let Some(rest) = digits.strip_prefix("1000") {
                exponent += 3;
                digits = format!("1{rest}");
            }
        } else if let Some(rest) = digits.strip_prefix("10") {
            exponent += 1;
            digits = format!("1{rest}");
        }
        text.push_str(&digits);
        Ok((text, exponent))
    }

    /// The power of the base a positive magnitude is at least, and below
    /// the next: `\u{230a}log_b x\u{230b}`, made exact by comparison where
    /// the logarithm rounds across a power, a step of the budget each.
    ///
    /// # Errors
    ///
    /// The magnitude is not finite, "Overflow error"; the budget ran out.
    fn exponent_of(&self, magnitude: &Float, budget: &mut Budget) -> Result<i64, Error> {
        finite(magnitude)?;
        let precision = magnitude.precision();
        let base = Float::from(self.base).rounded(precision);
        let logarithm = magnitude
            .binary_logarithm(64)
            .quotient(&Float::from(f64::from(self.base).log2()), 64);
        let mut exponent = logarithm
            .floor(64)
            .to_integer()
            .and_then(|exponent| exponent.to_i64())
            .unwrap_or(0);
        let mantissa = |exponent: i64| {
            magnitude.quotient(&base.power_by_integer(exponent, precision), precision)
        };
        let one = Float::from(1);
        while mantissa(exponent) >= base {
            budget.charge(1)?;
            exponent += 1;
        }
        while mantissa(exponent) < one {
            budget.charge(1)?;
            exponent -= 1;
        }
        Ok(exponent)
    }

    /// Appends `\u{d7}10` and the exponent in superscript digits of the
    /// base (`append_exponent`); nothing for zero.
    fn append_exponent(&self, text: &mut String, exponent: i64) {
        if exponent == 0 {
            return;
        }
        text.push_str("\u{d7}10");
        if exponent < 0 {
            text.push('\u{207b}');
        }
        let base = u64::from(self.base.max(2));
        let mut remaining = exponent.unsigned_abs();
        let mut digits = Vec::new();
        loop {
            digits.push(SUPERSCRIPT_DIGITS[usize::try_from(remaining % base).unwrap_or(0) % 16]);
            remaining /= base;
            if remaining == 0 {
                break;
            }
        }
        text.extend(digits.iter().rev());
    }
}

/// Appends an imaginary part: `i` alone for one.
fn append_imaginary(text: &mut String, part: &str) {
    match part {
        "1" => text.push('i'),
        "+1" => text.push_str("+i"),
        "\u{2212}1" => text.push_str("\u{2212}i"),
        _ => {
            text.push_str(part);
            text.push('i');
        }
    }
}

/// The decimal digits of a fraction's numerator and denominator together
/// at most, `\u{230a}bits \u{b7} log\u{2081}\u{2080} 2\u{230b} + 1` each: the
/// bound its text is held to, which a mixed number's whole part and
/// remainder keep within one digit.
fn fraction_digits(exact: &Rational) -> usize {
    let digits = |integer: &Integer| {
        usize::try_from(integer.significant_bits().saturating_mul(30_103) / 100_000)
            .unwrap_or(usize::MAX)
            .saturating_add(1)
    };
    digits(exact.numerator()).saturating_add(digits(exact.denominator()))
}

/// Where an exact rational's decimal digits recur within
/// [`PERIOD_BOUND`], and the budget allows them: the digits before its
/// period and the period's.
fn recurrence(exact: &Rational, budget: &Budget) -> Option<(u64, u32)> {
    match fraction::decimal_expansion(exact, PERIOD_BOUND) {
        Expansion::Recurring { pre_period, period } => {
            let digits = usize::try_from(pre_period.saturating_add(u64::from(period))).ok()?;
            budget
                .check_output_digits(fraction_digits(exact).saturating_add(digits))
                .is_ok()
                .then_some((pre_period, period))
        }
        Expansion::Terminating | Expansion::BeyondBound => None,
    }
}

/// An infinity or NaN held as its bits.
fn non_finite(number: &Number) -> String {
    let value = number.to_double();
    if value == f64::INFINITY {
        "\u{221e}".to_owned()
    } else if value == f64::NEG_INFINITY {
        "\u{2212}\u{221e}".to_owned()
    } else {
        "NaN".to_owned()
    }
}

/// The parts of a value, a residue of rounding in either set to zero.
fn without_residue(number: &Number) -> (Float, Float) {
    let precision = number.precision();
    let mut real = number.real().clone();
    let mut imaginary = number.imaginary().clone();
    let shift = precision.saturating_sub(RESIDUE_GUARD);
    if is_residue(&imaginary, &real, shift) {
        imaginary = Float::new(precision);
    } else if is_residue(&real, &imaginary, shift) {
        real = Float::new(precision);
    }
    (real, imaginary)
}

/// Whether a part is finite: an infinity or a NaN that is no bit pattern
/// is upstream's overflow.
///
/// # Errors
///
/// "Overflow error".
fn finite(part: &Float) -> Result<(), Error> {
    if part.is_finite() {
        Ok(())
    } else {
        Err(Error::mathematical(text::OVERFLOW))
    }
}

/// Whether `part` is nonzero but below `partner` by more than `shift`
/// bits.
fn is_residue(part: &Float, partner: &Float, shift: u32) -> bool {
    if part.is_zero() || partner.is_zero() {
        return false;
    }
    let scaled = part
        .absolute(part.precision())
        .scaled_by_power_of_two(i64::from(shift), part.precision());
    scaled < partner.absolute(partner.precision())
}

/// `|x| \u{b7} 2^(8 - precision)`: how near a whole degree or minute an
/// angle is taken to be one.
fn hair(magnitude: &Float, precision: u32) -> Float {
    magnitude.scaled_by_power_of_two(8 - i64::from(precision), magnitude.precision())
}

#[cfg(test)]
mod tests {
    use atomos_multiprecision::Float;

    use super::{Format, Serialiser};
    use crate::budget::{Budget, Limits};
    use crate::error::Error;
    use crate::text;

    #[test]
    fn the_exponent_of_an_infinity_is_an_overflow_and_no_endless_loop() {
        let serialiser = Serialiser::new(Format::Scientific, 10, 9);
        let mut budget = Budget::new(Limits::interactive());
        for special in [Float::from(f64::INFINITY), Float::from(f64::NAN)] {
            assert_eq!(
                serialiser.exponent_of(&special, &mut budget).err(),
                Some(Error::mathematical(text::OVERFLOW))
            );
        }
        assert_eq!(
            serialiser
                .exponent_of(&Float::from(12345).rounded(64), &mut budget)
                .ok(),
            Some(4)
        );
    }
}
