// SPDX-License-Identifier: Apache-2.0

//! A share in percent, by the language's percent pattern: English "12.5%",
//! German "12,5 %".

use crate::figure::Figure;
use crate::{NOT_KNOWN, Notation, symbols};

/// How many decimals a figure has: the precision of its source.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Precision {
    /// Whole numbers: a source that counts in whole percent, a battery.
    Whole,
    /// Tenths: a source that measures to a tenth, a processor's load.
    Tenths,
}

impl Precision {
    /// The digits after the radix.
    const fn decimals(self) -> u8 {
        match self {
            Self::Whole => 0,
            Self::Tenths => 1,
        }
    }
}

/// A share, in percent, written to the precision its source has.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Share {
    /// The share in percent: 12.5 for an eighth.
    pub percent: f64,
    /// The precision it is written to.
    pub precision: Precision,
}

impl Share {
    /// A share whose source counts in whole percent: "57%".
    #[must_use]
    pub const fn whole(percent: f64) -> Self {
        Self {
            percent,
            precision: Precision::Whole,
        }
    }

    /// A share whose source measures to a tenth: "12.5%".
    #[must_use]
    pub const fn tenths(percent: f64) -> Self {
        Self {
            percent,
            precision: Precision::Tenths,
        }
    }

    /// `part` of `whole` -- the memory in use of the memory a machine has
    /// -- in percent, to `precision`; nought of nought is nought.
    #[must_use]
    #[expect(
        clippy::cast_precision_loss,
        reason = "a share is written to a tenth of a percent at most: an amount above 2^53 loses nothing it shows"
    )]
    pub fn of(part: u64, whole: u64, precision: Precision) -> Self {
        let percent = if whole == 0 {
            0.0
        } else {
            part as f64 * 100.0 / whole as f64
        };
        Self { percent, precision }
    }

    /// The share in the language's percent pattern; [`NOT_KNOWN`] where it
    /// is no number.
    #[must_use]
    pub fn written(self, notation: &Notation<'_>) -> String {
        match self.rounded() {
            Some(figure) => atomos_gettext::filled(
                &notation.translation.text(&symbols::PERCENT),
                &[figure.written(notation.numbers)],
            ),
            None => NOT_KNOWN.to_owned(),
        }
    }

    /// The figure, rounded to the nearest at its precision; none where the
    /// share is no finite number.
    fn rounded(self) -> Option<Figure> {
        Figure::rounded(self.percent, self.precision.decimals())
    }
}

#[cfg(test)]
mod tests {
    use super::{Precision, Share};
    use crate::figure::Figure;
    use crate::{NOT_KNOWN, Notation};

    const ENGLISH: Notation<'static> = Notation::ENGLISH;

    #[test]
    fn a_share_is_written_to_its_source_s_precision() {
        assert_eq!(Share::tenths(12.5).written(&ENGLISH), "12.5%");
        assert_eq!(Share::tenths(0.04).written(&ENGLISH), "0.0%");
        assert_eq!(Share::whole(57.0).written(&ENGLISH), "57%");
        assert_eq!(Share::whole(57.5).written(&ENGLISH), "58%");
        assert_eq!(Share::tenths(-1.25).written(&ENGLISH), "\u{2212}1.3%");
        assert_eq!(Share::tenths(-0.01).written(&ENGLISH), "0.0%");
    }

    #[test]
    fn a_part_of_a_whole_is_its_share_and_nought_of_nought_nought() {
        assert_eq!(
            Share::of(1, 8, Precision::Tenths).written(&ENGLISH),
            "12.5%"
        );
        assert_eq!(Share::of(0, 0, Precision::Whole).written(&ENGLISH), "0%");
        assert_eq!(Share::of(3, 2, Precision::Whole).written(&ENGLISH), "150%");
    }

    #[test]
    fn what_is_no_number_is_not_known() {
        for percent in [f64::NAN, f64::INFINITY, 1e40] {
            assert_eq!(Share::tenths(percent).written(&ENGLISH), NOT_KNOWN);
        }
        assert_eq!(Figure::rounded(f64::NEG_INFINITY, 0), None);
    }
}
