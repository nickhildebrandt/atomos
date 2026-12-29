// SPDX-License-Identifier: GPL-3.0-or-later

//! atomos's own.
//!
//! Counts made shares and rates: the one place a count of bytes or ticks
//! becomes a floating-point number.

/// `count` as a floating-point number. A count above 2^53 loses its
/// lowest bits, which no share or rate a person reads to a tenth notices.
#[expect(
    clippy::cast_precision_loss,
    reason = "a share or a rate is read to a few digits, far above the bits a count beyond 2^53 loses"
)]
pub(crate) const fn real(count: u64) -> f64 {
    count as f64
}

/// `part` of `whole`, from nought to one; nought of nothing.
pub(crate) fn fraction(part: u64, whole: u64) -> f64 {
    if whole == 0 {
        0.0
    } else {
        (real(part) / real(whole)).clamp(0.0, 1.0)
    }
}

#[cfg(test)]
mod tests {
    use super::{fraction, real};

    #[test]
    fn a_fraction_of_nothing_is_nought_and_never_beyond_one() {
        assert_eq!(fraction(5, 0), 0.0);
        assert_eq!(fraction(5, 4), 1.0);
        assert_eq!(fraction(1, 4), 0.25);
        assert_eq!(real(3), 3.0);
    }
}
