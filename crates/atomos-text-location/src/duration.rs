// SPDX-License-Identifier: MIT OR Apache-2.0

//! How long, as atomos writes a duration: a whole number from 1 and one
//! unit after it, `ms`, `s`, `min`, `h` or `d` -- `30s`, `5min`, `90d` --
//! the one grammar the configuration's values and the command line's
//! arguments are both read by (D-20261223-0309, one way; the coordinator's
//! ruling on climovefields' review, decision 2 (b)). One unit, so that a
//! duration is read one way: `5m` could be minutes or months, and `1h30min`
//! is `90min`.
//!
//! The count is [`whole`], the count before a unit of every value the
//! configuration reads with one (a size's, a distance's, a speed's as
//! well): digits alone, from 1, no leading zero. What a reader adds of its
//! own stays its own: the command line takes a bare number of seconds, `0`
//! among them, which no file writes.
//!
//! ```
//! use std::num::NonZeroU64;
//!
//! use atomos_text_location::duration::{milliseconds, written};
//!
//! assert_eq!(milliseconds("5min"), Some(300_000));
//! assert_eq!(milliseconds("05min"), None);
//! let an_hour_and_a_half = NonZeroU64::new(5_400_000).expect("not none");
//! assert_eq!(written(an_hour_and_a_half), "90min");
//! ```

use std::num::NonZeroU64;

/// Each unit a duration is written in and its length in milliseconds, the
/// smallest first.
pub const UNITS: [(&str, u64); 5] = [
    ("ms", 1),
    ("s", 1_000),
    ("min", 60_000),
    ("h", 3_600_000),
    ("d", 86_400_000),
];

/// The number `digits` writes, where they are a whole number from 1
/// alone: no sign, no space, no point, no leading zero, and within 64
/// bits.
#[must_use]
pub fn whole(digits: &str) -> Option<u64> {
    let valid = !digits.is_empty()
        && digits.bytes().all(|byte| byte.is_ascii_digit())
        && !digits.starts_with('0');
    valid.then(|| digits.parse().ok()).flatten()
}

/// How many milliseconds `text` says, where it is a duration: a [`whole`]
/// number and the longest of [`UNITS`] that ends it, within 64 bits of
/// milliseconds.
#[must_use]
pub fn milliseconds(text: &str) -> Option<u64> {
    UNITS
        .iter()
        .filter(|(unit, _)| text.ends_with(unit))
        .max_by_key(|(unit, _)| unit.len())
        .and_then(|(unit, factor)| {
            let count = whole(text.get(..text.len() - unit.len())?)?;
            count.checked_mul(*factor)
        })
}

/// `milliseconds` written as a duration that reads back as itself: in the
/// largest unit it is a whole number of -- `90min`, `14345s`. Not zero,
/// which no duration writes.
#[must_use]
pub fn written(milliseconds: NonZeroU64) -> String {
    let milliseconds = milliseconds.get();
    // The units go from the smallest, a millisecond, which every duration
    // is a whole number of.
    let (unit, factor) = UNITS.iter().copied().fold(("ms", 1), |chosen, unit| {
        if milliseconds.is_multiple_of(unit.1) {
            unit
        } else {
            chosen
        }
    });
    format!("{}{unit}", milliseconds / factor)
}

#[cfg(test)]
mod tests {
    use std::num::NonZeroU64;

    use super::{milliseconds, whole, written};

    /// Verifies: S-VALUE-1. Technique: partition, boundary (each unit, the
    /// longest unit that ends the text, a zero count, a leading zero, a
    /// count alone, two units, a point, a space, an unknown or upper-case
    /// unit, 64 bits of milliseconds and one past; each unit written).
    /// Oracle: specification (docs/schema/rules.md, a duration's one form).
    #[test]
    fn a_duration_is_a_whole_number_from_one_and_one_unit() {
        for (text, said) in [
            ("5ms", 5),
            ("30s", 30_000),
            ("5min", 300_000),
            ("2h", 7_200_000),
            ("90d", 7_776_000_000),
            ("18446744073709551615ms", u64::MAX),
        ] {
            assert_eq!(milliseconds(text), Some(said), "{text}");
        }
        for refused in [
            "",
            "5m",
            "1h30min",
            "30",
            "0s",
            "05min",
            "007h",
            "1.5h",
            "30 s",
            "s",
            "1w",
            "30S",
            "-1s",
            "+1s",
            "18446744073709551616ms",
            "18446744073709552s",
        ] {
            assert_eq!(milliseconds(refused), None, "{refused}");
        }
        for (amount, text) in [
            (1, "1ms"),
            (1_500, "1500ms"),
            (14_345_000, "14345s"),
            (5_400_000, "90min"),
            (7_200_000, "2h"),
            (86_400_000, "1d"),
        ] {
            let amount = NonZeroU64::new(amount).expect("not none");
            assert_eq!(written(amount), text);
        }
        assert_eq!(whole("1"), Some(1));
        assert_eq!(whole("18446744073709551615"), Some(u64::MAX));
        for refused in ["", "0", "01", "18446744073709551616", "1a"] {
            assert_eq!(whole(refused), None, "{refused}");
        }
    }

    proptest::proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Verifies: S-VALUE-1. Technique: property (round trip). Oracle:
        /// specification (a duration written is read back as itself, in the
        /// largest unit it is a whole number of).
        #[test]
        fn every_duration_written_reads_back_as_itself(amount in 1_u64..=u64::MAX) {
            let amount = NonZeroU64::new(amount).ok_or_else(|| {
                proptest::test_runner::TestCaseError::fail("none")
            })?;
            let text = written(amount);
            proptest::prop_assert_eq!(milliseconds(&text), Some(amount.get()));
            // The largest unit: the next one up divides it no more.
            let unit = text.trim_start_matches(|letter: char| letter.is_ascii_digit());
            let place = super::UNITS.iter().position(|(symbol, _)| *symbol == unit);
            let next = place.and_then(|place| super::UNITS.get(place + 1));
            proptest::prop_assert!(place.is_some(), "{text}");
            if let Some((_, factor)) = next {
                proptest::prop_assert!(!amount.get().is_multiple_of(*factor), "{text}");
            }
        }
    }
}
