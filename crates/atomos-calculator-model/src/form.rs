// SPDX-License-Identifier: GPL-3.0-or-later

//! atomos's own.
//!
//! The forms a result is shown in, and the result as it is shown: the
//! owner's decision of 2026-12-20 (QUESTIONS Q-601) -- an exact result is
//! switched between a decimal, an improper fraction and a mixed number
//! (`1.75`, `7\u{2044}4`, `1\u{2009}3\u{2044}4`), and a shown value is
//! marked "\u{2248}" where its text is not the value. GNOME Calculator had
//! neither: it wrote every result as a decimal.
//!
//! A fraction is written as Unicode defines one (The Unicode Standard,
//! section 6.2, "Fraction Slash"): decimal digits, U+2044 FRACTION SLASH,
//! decimal digits, displayed as a unit; a whole number before it is set
//! apart by a space "of the appropriate width", here U+2009 THIN SPACE, so
//! that a mixed number is not read as two numbers or as digits grouped: a
//! locale that sets its digit groups apart by a space has a mixed number's
//! digits written ungrouped, the thin space its only space.
//! The ASCII solidus is the operator of division and says "divide", where
//! the fraction slash says "this number": the literal reader reads both
//! written forms back as the one number they show
//! ([`crate::number::literal`]), so that a fraction copied or typed in is
//! the value, and the thin space is the separator of no locale's digit
//! groups. The sign stands once, in front: `\u{2212}1\u{2009}3\u{2044}4`
//! is `\u{2212}7\u{2044}4`.
//!
//! A decimal whose digits recur is written with its period overlined, the
//! vinculum (the convention of the German, French and American school and
//! of mathematical typesetting; the parentheses some countries use instead
//! already say "times" here, `0.1(6)` is `0.1 \u{d7} 6`): in plain text
//! each digit of the period followed by U+0305 COMBINING OVERLINE, which
//! Unicode's code chart describes as the vinculum that "connects on left
//! and right", so that a run of them is one line --
//! `0.1\u{305}4\u{305}2\u{305}8\u{305}5\u{305}7\u{305}` for 1/7,
//! `0.16\u{305}` for 1/6. The text is the value: the literal reader reads
//! it back exactly, so that a period shown can be copied and typed on.
//!
//! A continued fraction is written in the bracket notation with a
//! semicolon after the first term, `[a\u{2080}; a\u{2081}, a\u{2082},
//! \u{2026}]`: the first term, the integer below the value, may be negative
//! or zero, the others are positive. Its terms are never grouped, so that
//! no locale's separator reads as the comma between them, and a value whose
//! fraction goes on beyond the terms shown ends in U+2026 and is marked
//! "\u{2248}". The bracket is no expression -- `[x]` rounds `x` -- so that
//! a continued fraction is put back into a calculation as the call of
//! `fromcfrac` on its terms ([`insertable`]).
//!
//! Which forms a result offers is the serialiser's
//! ([`crate::serialiser::Serialiser::forms`]): the fractions and the
//! recurring decimal only for an exact rational that is no integer, written
//! in decimal; a mixed number only where it differs from the improper
//! fraction, beyond one; the recurring decimal, the fourth form, after the
//! three of the owner's decision and only where the digits recur, within
//! [`PERIOD_BOUND`]. The continued fraction is offered by no
//! switch: the function `cfrac` asks for it
//! ([`crate::functions::builtin`]).

use std::ops::Range;

/// U+2044 FRACTION SLASH, between a fraction's numerator and denominator.
pub const FRACTION_SLASH: char = '\u{2044}';

/// U+2009 THIN SPACE, between a mixed number's whole part and its fraction.
pub const WHOLE_SEPARATOR: char = '\u{2009}';

/// U+0305 COMBINING OVERLINE, after each digit of a recurring decimal's
/// period.
pub const OVERLINE: char = '\u{305}';

/// The most digits a recurring decimal's period is written with: a longer
/// period is shown as the decimal, marked "\u{2248}". 1/9973 has a period
/// of 9972 digits; the bound keeps the search for a period, one step a
/// digit, within about a millisecond however long the denominator is
/// (measurement in the Calculator's port record, section 15).
pub const PERIOD_BOUND: u32 = 1000;

/// The most terms a continued fraction is written with: an exact rational
/// with more is cut after them, U+2026 and "\u{2248}" said, as a value
/// without its rational is cut at the accuracy. Each term is a step of
/// Euclid's algorithm on the rational's numerator and denominator, which
/// may hold a million digits; the bound keeps a result shown within about
/// 30 ms however long the rational is, and its text near a period's length
/// (measurement in the Calculator's port record, section 15).
pub const TERM_BOUND: usize = 1000;

/// A form a result is written in.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum Form {
    /// Digits of the base, the fraction's to the accuracy, in the result
    /// format of the preferences: the form every result is first shown in.
    #[default]
    Decimal,
    /// A numerator and a denominator in lowest terms: `7\u{2044}4`.
    ImproperFraction,
    /// A whole part and a proper fraction: `1\u{2009}3\u{2044}4`.
    MixedNumber,
    /// The digits of the base with the period overlined, exact:
    /// `0.16\u{305}` (1/6).
    RecurringDecimal,
    /// The terms of the regular continued fraction: `[1; 1, 3]` (7/4), a
    /// value without its rational cut where its convergent agrees with it
    /// to the decimals of the accuracy, `[3; 7, 15, 1, 292, \u{2026}]`, an
    /// exact one after [`TERM_BOUND`] terms.
    ContinuedFraction,
}

impl Form {
    /// Every form: those a result is switched through, in their order, and
    /// last the continued fraction, which only a function asks for.
    pub const ALL: [Self; 5] = [
        Self::Decimal,
        Self::ImproperFraction,
        Self::MixedNumber,
        Self::RecurringDecimal,
        Self::ContinuedFraction,
    ];

    /// The form as a worksheet writes it.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Decimal => "decimal",
            Self::ImproperFraction => "improper-fraction",
            Self::MixedNumber => "mixed-number",
            Self::RecurringDecimal => "recurring-decimal",
            Self::ContinuedFraction => "continued-fraction",
        }
    }

    /// The form a worksheet's word names.
    #[must_use]
    pub fn of_word(word: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|form| form.word() == word)
    }

    /// Whether the form is written of an exact rational alone and is its
    /// value by construction: the fractions and the recurring decimal.
    #[must_use]
    pub const fn is_exact(self) -> bool {
        matches!(
            self,
            Self::RecurringDecimal | Self::ImproperFraction | Self::MixedNumber
        )
    }

    /// The form after this one among those `offered`, round to the first;
    /// the first where this one is not offered.
    #[must_use]
    pub fn next(self, offered: &[Self]) -> Self {
        let following = offered
            .iter()
            .position(|form| *form == self)
            .map_or(0, |position| position + 1);
        offered
            .get(following)
            .or_else(|| offered.first())
            .copied()
            .unwrap_or_default()
    }
}

/// A result as it is shown: its text, the form the text is in, and
/// whether the text is not the value.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Default)]
pub struct Shown {
    /// The text.
    pub text: String,
    /// The form the text is written in: the one asked for where the
    /// result offers it, else the decimal.
    pub form: Form,
    /// Whether the text, read back, is not the value it shows, and is
    /// marked "\u{2248}": a decimal rounded to its digits, or a value
    /// without its exact rational, whose float may be a rounding however
    /// short its digits, or a continued fraction cut. A form of
    /// [`Form::is_exact`] never is.
    pub approximate: bool,
}

/// A shown text as a view draws it that draws a recurring decimal's period
/// by a line of its own, in the face of its digits -- a font's own
/// U+0305, where it has one, is placed for lower-case letters and is lost
/// in a bold digit: the text without its overlines, and the byte ranges in
/// it of the digits each was over.
#[must_use]
pub fn overlined_digits(text: &str) -> (String, Vec<Range<usize>>) {
    let mut drawn = String::with_capacity(text.len());
    let mut overlined: Vec<Range<usize>> = Vec::new();
    let mut last = 0..0;
    for character in text.chars() {
        if character == OVERLINE {
            match overlined.last_mut() {
                Some(run) if run.end == last.start => run.end = last.end,
                _ => overlined.push(last.clone()),
            }
        } else {
            last = drawn.len()..drawn.len() + character.len_utf8();
            drawn.push(character);
        }
    }
    (drawn, overlined)
}

/// A shown answer as a calculation takes it back, as a history row puts it
/// in the display: the text itself, which reads back as the value it
/// shows; but a continued fraction, which is no expression, as the call of
/// `fromcfrac` on its terms, those of a cut one up to the cut --
/// `[3; 7, 15, 1, 292, \u{2026}]` is `fromcfrac(3; 7; 15; 1; 292)`.
#[must_use]
pub fn insertable(text: &str, form: Form) -> String {
    if form != Form::ContinuedFraction {
        return text.to_owned();
    }
    let terms: Vec<&str> = text
        .trim_start_matches('[')
        .trim_end_matches(']')
        .split([';', ','])
        .map(str::trim)
        .filter(|term| !term.is_empty() && *term != "\u{2026}")
        .collect();
    format!("fromcfrac({})", terms.join("; "))
}
