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
//! Which forms a result offers is the serialiser's
//! ([`crate::serialiser::Serialiser::forms`]): the fractions only for an
//! exact rational that is no integer, written in decimal; a mixed number
//! only where it differs from the improper fraction, beyond one. The set is
//! open: a further form (a recurring decimal, roadmap M12.83's next part)
//! is one more variant and one more arm where a form is written.

/// U+2044 FRACTION SLASH, between a fraction's numerator and denominator.
pub const FRACTION_SLASH: char = '\u{2044}';

/// U+2009 THIN SPACE, between a mixed number's whole part and its fraction.
pub const WHOLE_SEPARATOR: char = '\u{2009}';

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
}

impl Form {
    /// Every form, in the order a result is switched through them.
    pub const ALL: [Self; 3] = [Self::Decimal, Self::ImproperFraction, Self::MixedNumber];

    /// The form as a worksheet writes it.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Decimal => "decimal",
            Self::ImproperFraction => "improper-fraction",
            Self::MixedNumber => "mixed-number",
        }
    }

    /// The form a worksheet's word names.
    #[must_use]
    pub fn of_word(word: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|form| form.word() == word)
    }

    /// Whether the form is a fraction, which is exact by construction.
    #[must_use]
    pub const fn is_fraction(self) -> bool {
        matches!(self, Self::ImproperFraction | Self::MixedNumber)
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
    /// short its digits. A fraction never is.
    pub approximate: bool,
}
