// SPDX-License-Identifier: Apache-2.0

//! The one grammar of a keyword that compares an unsigned integer
//! (Suricata 8, "Integer Keywords"): equality, inequality, the four
//! orders, a range and its negation -- exclusive at both ends -- and a
//! bitmask compared for equality or inequality; a number decimal or
//! `0x` hexadecimal, with an optional unit `kb`, `mb`, `gb` (and `kib`,
//! `mib`, `gib`: the same powers of 1024). The older range `a<>b` of
//! `dsize` is read as the range `a-b`, its one meaning. Each keyword
//! names its width; a number past it is refused.

use std::fmt;

use crate::refusal::Error;

/// How an integer on the wire is compared.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Comparison {
    /// Equal to the number.
    Equal(u64),
    /// Not equal to it.
    NotEqual(u64),
    /// Below it.
    Less(u64),
    /// At most it.
    LessOrEqual(u64),
    /// Above it.
    Greater(u64),
    /// At least it.
    GreaterOrEqual(u64),
    /// Strictly between the two, the first below the second.
    Between(u64, u64),
    /// Outside them: at most the first or at least the second.
    Outside(u64, u64),
    /// The bits of the mask equal to the value.
    Masked {
        /// The mask.
        mask: u64,
        /// What the masked bits are.
        value: u64,
    },
    /// The bits of the mask other than the value.
    MaskedNot {
        /// The mask.
        mask: u64,
        /// What the masked bits are not.
        value: u64,
    },
}

/// The largest number of `bits` bits.
const fn largest(bits: u32) -> u64 {
    if bits >= 64 {
        u64::MAX
    } else {
        (1 << bits) - 1
    }
}

/// A number of the grammar: decimal or `0x` hexadecimal, an optional
/// unit after it, at most `bits` wide. The text says why not.
pub(crate) fn number(text: &str, bits: u32) -> Result<u64, Error> {
    let text = text.trim();
    let lower = text.to_ascii_lowercase();
    let (digits, unit) = [
        ("kib", 1 << 10),
        ("mib", 1 << 20),
        ("gib", 1 << 30),
        ("kb", 1 << 10),
        ("mb", 1 << 20),
        ("gb", 1 << 30),
    ]
    .into_iter()
    .find_map(|(suffix, unit)| {
        lower
            .strip_suffix(suffix)
            .map(|digits| (digits.trim_end().to_owned(), unit))
    })
    .unwrap_or((lower, 1));
    let parsed = match digits.strip_prefix("0x") {
        Some(hex) if !hex.is_empty() && hex.bytes().all(|byte| byte.is_ascii_hexdigit()) => {
            u64::from_str_radix(hex, 16).ok()
        }
        None if !digits.is_empty() && digits.bytes().all(|byte| byte.is_ascii_digit()) => {
            digits.parse().ok()
        }
        Some(_) | None => None,
    };
    let value = parsed
        .and_then(|value| value.checked_mul(unit))
        .ok_or_else(|| {
            format!("{text:?} is no number: write decimal digits or 0x and hexadecimal ones")
        })?;
    if value > largest(bits) {
        return Err(Error::Malformed(format!(
            "{value} is wider than {bits} bits"
        )));
    }
    Ok(value)
}

impl Comparison {
    /// The comparison `text` writes, of an integer `bits` wide.
    ///
    /// # Errors
    ///
    /// The text says why it is none: no number, a number past the width,
    /// a range whose first number is not below its second.
    pub(crate) fn read(text: &str, bits: u32) -> Result<Self, Error> {
        let text = text.trim();
        if let Some(rest) = text.strip_prefix('&') {
            let (mask, value, negated) = if let Some((mask, value)) = rest.split_once("!=") {
                (mask, value, true)
            } else {
                let (mask, value) = rest.split_once('=').ok_or_else(|| {
                    format!("{text:?}: a bitmask is compared, &mask=value or &mask!=value")
                })?;
                (mask, value, false)
            };
            let (mask, value) = (number(mask, bits)?, number(value, bits)?);
            if value & !mask != 0 {
                return Err(Error::Malformed(format!(
                    "{text:?} can never match: the value sets bits outside the mask"
                )));
            }
            return Ok(if negated {
                Self::MaskedNot { mask, value }
            } else {
                Self::Masked { mask, value }
            });
        }
        if let Some((low, high)) = text.split_once("<>") {
            return Self::range(number(low, bits)?, number(high, bits)?, false);
        }
        for (operator, make) in [
            ("!=", Self::NotEqual as fn(u64) -> Self),
            ("<=", Self::LessOrEqual),
            (">=", Self::GreaterOrEqual),
            ("<", Self::Less),
            (">", Self::Greater),
            ("=", Self::Equal),
        ] {
            if let Some(rest) = text.strip_prefix(operator) {
                return Ok(make(number(rest, bits)?));
            }
        }
        let (negated, rest) = match text.strip_prefix('!') {
            Some(rest) => (true, rest),
            None => (false, text),
        };
        match rest.split_once('-') {
            Some((low, high)) => Self::range(number(low, bits)?, number(high, bits)?, negated),
            None if negated => Ok(Self::NotEqual(number(rest, bits)?)),
            None => Ok(Self::Equal(number(rest, bits)?)),
        }
    }

    /// The range between `low` and `high`, or outside them.
    fn range(low: u64, high: u64, outside: bool) -> Result<Self, Error> {
        if low >= high {
            return Err(Error::Malformed(format!(
                "the range {low}-{high}: its first number is below its second"
            )));
        }
        Ok(if outside {
            Self::Outside(low, high)
        } else {
            Self::Between(low, high)
        })
    }

    /// Whether `value` is one the comparison holds.
    #[must_use]
    pub const fn holds(self, value: u64) -> bool {
        match self {
            Self::Equal(number) => value == number,
            Self::NotEqual(number) => value != number,
            Self::Less(number) => value < number,
            Self::LessOrEqual(number) => value <= number,
            Self::Greater(number) => value > number,
            Self::GreaterOrEqual(number) => value >= number,
            Self::Between(low, high) => low < value && value < high,
            Self::Outside(low, high) => value <= low || value >= high,
            Self::Masked {
                mask,
                value: wanted,
            } => value & mask == wanted,
            Self::MaskedNot {
                mask,
                value: wanted,
            } => value & mask != wanted,
        }
    }
}

impl fmt::Display for Comparison {
    /// The comparison in the grammar's one spelling of it.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Equal(number) => write!(formatter, "{number}"),
            Self::NotEqual(number) => write!(formatter, "!{number}"),
            Self::Less(number) => write!(formatter, "<{number}"),
            Self::LessOrEqual(number) => write!(formatter, "<={number}"),
            Self::Greater(number) => write!(formatter, ">{number}"),
            Self::GreaterOrEqual(number) => write!(formatter, ">={number}"),
            Self::Between(low, high) => write!(formatter, "{low}-{high}"),
            Self::Outside(low, high) => write!(formatter, "!{low}-{high}"),
            Self::Masked { mask, value } => write!(formatter, "&{mask}={value}"),
            Self::MaskedNot { mask, value } => write!(formatter, "&{mask}!={value}"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{Comparison, number};

    /// Verifies: REQ-IDS-3. Technique: syntax. Oracle: specification.
    /// Every form of the integer grammar reads into its comparison
    /// (Suricata 8, "Integer Keywords"): the documentation's own examples
    /// and ET Open's forms.
    #[test]
    fn every_form_of_the_grammar_reads() {
        for (text, wanted) in [
            ("19", Comparison::Equal(19)),
            ("=0x13", Comparison::Equal(19)),
            ("!0x14", Comparison::NotEqual(20)),
            ("!=20", Comparison::NotEqual(20)),
            (">21", Comparison::Greater(21)),
            (">=21", Comparison::GreaterOrEqual(21)),
            ("<22", Comparison::Less(22)),
            ("<=22", Comparison::LessOrEqual(22)),
            ("19-22", Comparison::Between(19, 22)),
            ("!19-22", Comparison::Outside(19, 22)),
            ("300<>400", Comparison::Between(300, 400)),
            (
                "&0xc0=0x80",
                Comparison::Masked {
                    mask: 0xc0,
                    value: 0x80,
                },
            ),
            (
                "&0xc0!=0",
                Comparison::MaskedNot {
                    mask: 0xc0,
                    value: 0,
                },
            ),
            ("2kb", Comparison::Equal(2048)),
            (" 1 MiB ", Comparison::Equal(1 << 20)),
            ("<1gb", Comparison::Less(1 << 30)),
        ] {
            assert_eq!(Comparison::read(text, 64), Ok(wanted), "{text}");
        }
    }

    /// Verifies: REQ-IDS-3. Technique: syntax. Oracle: specification.
    /// What the grammar does not hold is refused: no number, past the
    /// width, an empty or reversed range, a mask that can never match.
    #[test]
    fn what_is_no_comparison_is_refused() {
        for (text, bits) in [
            ("", 16),
            ("x", 16),
            ("0x", 16),
            ("0xg", 16),
            ("65536", 16),
            ("1-1", 16),
            ("5-2", 16),
            ("<>", 16),
            ("&0xc0", 8),
            ("&0xc0=2", 8),
            ("&0xc0!=0x100", 8),
            ("18446744073709551615kb", 64),
            ("-1", 16),
        ] {
            assert!(Comparison::read(text, bits).is_err(), "{text}");
        }
        assert_eq!(number("255", 8), Ok(255));
        assert!(number("256", 8).is_err());
    }

    /// Verifies: REQ-IDS-3. Technique: boundary. Oracle: specification.
    /// Each comparison holds exactly the values its documentation says:
    /// ranges exclusive, a negated range inclusive ("a range between 1
    /// and 4 will match 2 and 3").
    #[test]
    fn each_comparison_holds_what_the_documentation_says() {
        let holding = |comparison: Comparison| -> Vec<u64> {
            (0..=6).filter(|&value| comparison.holds(value)).collect()
        };
        assert_eq!(holding(Comparison::Between(1, 4)), [2, 3]);
        assert_eq!(holding(Comparison::Outside(1, 4)), [0, 1, 4, 5, 6]);
        assert_eq!(holding(Comparison::Equal(3)), [3]);
        assert_eq!(holding(Comparison::NotEqual(3)), [0, 1, 2, 4, 5, 6]);
        assert_eq!(holding(Comparison::Less(2)), [0, 1]);
        assert_eq!(holding(Comparison::LessOrEqual(2)), [0, 1, 2]);
        assert_eq!(holding(Comparison::Greater(4)), [5, 6]);
        assert_eq!(holding(Comparison::GreaterOrEqual(4)), [4, 5, 6]);
        assert_eq!(holding(Comparison::Masked { mask: 6, value: 2 }), [2, 3]);
        assert_eq!(
            holding(Comparison::MaskedNot { mask: 6, value: 2 }),
            [0, 1, 4, 5, 6]
        );
    }

    /// Verifies: REQ-IDS-8. Technique: partition. Oracle: relation.
    /// A comparison written in its one spelling reads back as itself.
    #[test]
    fn a_comparison_written_reads_back_as_itself() {
        for comparison in [
            Comparison::Equal(1),
            Comparison::NotEqual(2),
            Comparison::Less(3),
            Comparison::LessOrEqual(4),
            Comparison::Greater(5),
            Comparison::GreaterOrEqual(6),
            Comparison::Between(7, 9),
            Comparison::Outside(10, 12),
            Comparison::Masked {
                mask: 255,
                value: 128,
            },
            Comparison::MaskedNot {
                mask: 255,
                value: 0,
            },
        ] {
            assert_eq!(
                Comparison::read(&comparison.to_string(), 64),
                Ok(comparison)
            );
        }
    }
}
