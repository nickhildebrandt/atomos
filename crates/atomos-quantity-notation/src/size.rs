// SPDX-License-Identifier: Apache-2.0

//! The one reader of a size a person writes: a whole number and, right
//! after it, the symbol of its unit, written out and exact. `GB` is 10^9
//! bytes and `GiB` 2^30, the one the unit of what is stored and the other
//! of memory ([`crate::Stored`], [`crate::Memory`]); a bare letter -- `4G`,
//! `512m` -- could be either and is refused, the refusal naming both exact
//! spellings, so that a size is never read as another than the one its
//! writer meant. So is `4KB`, in any case but `kB`'s own: IEC 80000-13
//! writes `kB` for 1000 bytes and `KiB` for 1024 and has no `KB`, while
//! JEDEC's memory writes `KB` for 1024, so a `KB` is either reading and is
//! no miscased `kB`. The kernel's line reads `atomos.upper_size=4GiB` by it;
//! the configuration, the API and the command line move onto it with
//! roadmap M22.628's follow-up (05-unitinput).
//!
//! The units' symbols are those the writers of this crate write, by the
//! same messages; a number is written once, as a person writes it: no
//! sign, no point, no group separator, no space before the unit and no
//! leading nought.

use crate::symbols;

atomos_error::error! {
    /// Why a text is no written size. The number is said as it was written,
    /// whatever its length.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Error {
        /// No whole number begins it.
        #[error("no whole number of its unit begins it")]
        NoNumber,
        /// A number written with a nought before it: `007GiB`.
        #[error("a whole number is written without a nought before it: {plain}")]
        LeadingNought {
            /// The size as it is written.
            plain: String,
        },
        /// A number with no unit after it.
        #[error("no unit follows the number: a size names its unit, {count}B for bytes")]
        NoUnit {
            /// The number as written.
            count: String,
        },
        /// A number with a bare letter after it, which names no unit, `4G`, or
        /// with `KB` after it in any case but `kB`'s own, which names two:
        /// 1000 bytes to IEC 80000-13, which writes it `kB`, and 1024 to
        /// JEDEC's memory.
        #[error(
            "{unit} could be either of two units: {count}{binary} and {count}{decimal} are \
             sizes, the one in powers of 1024 and the other in powers of 1000"
        )]
        BareLetter {
            /// The number as written.
            count: String,
            /// What follows the number, as written: the letter, or `KB`.
            unit: String,
            /// The binary unit it could mean: `GiB` for `G`, `KiB` for `KB`.
            binary: &'static str,
            /// The decimal unit it could mean: `GB` for `G`, `kB` for `KB`.
            decimal: &'static str,
        },
        /// A unit's symbol written in another case: `gb`, `Gib`.
        #[error("a unit's symbol is written in its own case: {count}{meant}")]
        Miscased {
            /// The number as written.
            count: String,
            /// The symbol the text names in another case.
            meant: &'static str,
        },
        /// What follows the number is no unit of a size.
        #[error(
            "what follows the number is no unit of a size: B, kB, MB, GB, TB, PB or EB in powers \
             of 1000, KiB, MiB, GiB, TiB, PiB or EiB in powers of 1024"
        )]
        NoSuchUnit,
        /// More bytes than 64 bits count.
        #[error("more bytes than a count of 64 bits holds")]
        Huge,
    }
}

/// The size `text` writes, in bytes: `4GiB` is 4 times 2^30, `4GB` 4 times
/// 10^9, `512B` 512, `0B` none, which a reader that needs room refuses
/// itself; refused where it is no whole number followed at once by a
/// unit's symbol, written out and in its case. The unit is judged before
/// the number, so that a bare letter is refused as one however long the
/// number before it.
///
/// # Errors
///
/// [`Error`] says why `text` is no written size.
pub fn read(text: &str) -> Result<u64, Error> {
    let digits = text.bytes().take_while(u8::is_ascii_digit).count();
    let (count, unit) = text.split_at(digits);
    if count.is_empty() {
        return Err(Error::NoNumber);
    }
    let factor = factor_of(count, unit)?;
    if count.len() > 1 && count.starts_with('0') {
        let plain = count.trim_start_matches('0');
        return Err(Error::LeadingNought {
            plain: format!("{}{unit}", if plain.is_empty() { "0" } else { plain }),
        });
    }
    count
        .parse::<u64>()
        .ok()
        .and_then(|count| count.checked_mul(factor))
        .ok_or(Error::Huge)
}

/// The bytes one `unit` is, by the writers' symbols; why it is none, with
/// the number as written, `count`.
fn factor_of(count: &str, unit: &str) -> Result<u64, Error> {
    if unit.is_empty() {
        return Err(Error::NoUnit {
            count: count.to_owned(),
        });
    }
    let mut miscased = None;
    for (units, base) in [(&symbols::STORED, 1000_u64), (&symbols::MEMORY, 1024)] {
        let mut factor = 1_u64;
        for symbol in units.iter().map(|symbol| symbol.english(None)) {
            if symbol == unit {
                return Ok(factor);
            }
            if symbol.eq_ignore_ascii_case(unit) {
                miscased.get_or_insert(symbol);
            }
            factor = factor.saturating_mul(base);
        }
    }
    // A bare letter, or K with a B after it: `kB` itself is read above, so
    // `KB`, `Kb` and `kb` are left, which the search above would have
    // refused as a miscased `kB` alone.
    let mut letters = unit.chars();
    let ambiguous = match (letters.next(), letters.next(), letters.next()) {
        (Some(letter), None, _) | (Some(letter @ ('K' | 'k')), Some('B' | 'b'), None) => {
            Some(letter)
        }
        _ => None,
    };
    if let Some((_, (binary, decimal))) = ambiguous.and_then(|letter| {
        "BKMGTPE"
            .chars()
            .zip(symbols::MEMORY.iter().zip(&symbols::STORED))
            .skip(1)
            .find(|&(prefix, _)| prefix == letter.to_ascii_uppercase())
    }) {
        return Err(Error::BareLetter {
            count: count.to_owned(),
            unit: unit.to_owned(),
            binary: binary.english(None),
            decimal: decimal.english(None),
        });
    }
    if let Some(meant) = miscased {
        return Err(Error::Miscased {
            count: count.to_owned(),
            meant,
        });
    }
    Err(Error::NoSuchUnit)
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::{Error, read};
    use crate::symbols;

    #[test]
    fn a_size_is_read_in_the_unit_its_symbol_names() {
        for (written, bytes) in [
            ("4GiB", 4 << 30),
            ("4GB", 4_000_000_000),
            ("512MiB", 512 << 20),
            ("512MB", 512_000_000),
            ("1KiB", 1024),
            ("1kB", 1000),
            ("2TiB", 2 << 40),
            ("2TB", 2_000_000_000_000),
            ("1PiB", 1 << 50),
            ("1PB", 1_000_000_000_000_000),
            ("15EiB", 15 << 60),
            ("18EB", 18_000_000_000_000_000_000),
            ("65536B", 65536),
            ("0B", 0),
            ("0GiB", 0),
            ("10GB", 10_000_000_000),
        ] {
            assert_eq!(read(written), Ok(bytes), "{written}");
        }
    }

    #[test]
    fn a_bare_letter_is_refused_naming_both_exact_spellings() {
        for (written, count, unit, binary, decimal) in [
            ("4G", "4", "G", "GiB", "GB"),
            ("4g", "4", "g", "GiB", "GB"),
            ("512M", "512", "M", "MiB", "MB"),
            ("512m", "512", "m", "MiB", "MB"),
            ("1024K", "1024", "K", "KiB", "kB"),
            ("1024k", "1024", "k", "KiB", "kB"),
            ("2T", "2", "T", "TiB", "TB"),
            ("2t", "2", "t", "TiB", "TB"),
            ("1P", "1", "P", "PiB", "PB"),
            ("1e", "1", "e", "EiB", "EB"),
            (
                "99999999999999999999G",
                "99999999999999999999",
                "G",
                "GiB",
                "GB",
            ),
            // KB, which IEC 80000-13 does not write and JEDEC's memory
            // reads as 1024, in each case but kB's own.
            ("4KB", "4", "KB", "KiB", "kB"),
            ("4Kb", "4", "Kb", "KiB", "kB"),
            ("4kb", "4", "kb", "KiB", "kB"),
        ] {
            let refused = read(written).unwrap_err();
            assert_eq!(
                refused,
                Error::BareLetter {
                    count: count.to_owned(),
                    unit: unit.to_owned(),
                    binary,
                    decimal
                },
                "{written}"
            );
            assert!(
                refused
                    .to_string()
                    .contains(&format!("{count}{binary} and {count}{decimal}")),
                "{written}: {}",
                atomos_error::said(&refused)
            );
        }
    }

    #[test]
    fn what_is_no_written_size_is_refused_by_what_is_wrong_with_it() {
        let count = |count: &str| count.to_owned();
        for (written, refused) in [
            ("", Error::NoNumber),
            ("GiB", Error::NoNumber),
            ("-4GiB", Error::NoNumber),
            ("+4GiB", Error::NoNumber),
            (" 4GiB", Error::NoNumber),
            (
                "007GiB",
                Error::LeadingNought {
                    plain: "7GiB".to_owned(),
                },
            ),
            (
                "00B",
                Error::LeadingNought {
                    plain: "0B".to_owned(),
                },
            ),
            (
                "65536",
                Error::NoUnit {
                    count: count("65536"),
                },
            ),
            (
                "99999999999999999999",
                Error::NoUnit {
                    count: count("99999999999999999999"),
                },
            ),
            ("4 GiB", Error::NoSuchUnit),
            ("4.5GiB", Error::NoSuchUnit),
            ("4GiBs", Error::NoSuchUnit),
            ("4Gi", Error::NoSuchUnit),
            ("4ZiB", Error::NoSuchUnit),
            ("4\u{e9}", Error::NoSuchUnit),
            (
                "4gib",
                Error::Miscased {
                    count: count("4"),
                    meant: "GiB",
                },
            ),
            (
                "4gb",
                Error::Miscased {
                    count: count("4"),
                    meant: "GB",
                },
            ),
            (
                "4KIB",
                Error::Miscased {
                    count: count("4"),
                    meant: "KiB",
                },
            ),
            ("4KBs", Error::NoSuchUnit),
            (
                "4b",
                Error::Miscased {
                    count: count("4"),
                    meant: "B",
                },
            ),
            (
                "99999999999999999999gib",
                Error::Miscased {
                    count: count("99999999999999999999"),
                    meant: "GiB",
                },
            ),
            ("16EiB", Error::Huge),
            ("19EB", Error::Huge),
            ("18446744073709551616B", Error::Huge),
            ("99999999999999999999GiB", Error::Huge),
        ] {
            assert_eq!(read(written), Err(refused), "{written:?}");
        }
    }

    #[test]
    fn a_refusal_says_the_spelling_a_size_is_written_in() {
        let count = |count: &str| count.to_owned();
        for (refused, said) in [
            (
                Error::NoUnit {
                    count: count("65536"),
                },
                "no unit follows the number: a size names its unit, 65536B for bytes",
            ),
            (
                Error::Miscased {
                    count: count("4"),
                    meant: "GiB",
                },
                "a unit's symbol is written in its own case: 4GiB",
            ),
            (
                Error::LeadingNought {
                    plain: "7GiB".to_owned(),
                },
                "a whole number is written without a nought before it: 7GiB",
            ),
            (
                Error::BareLetter {
                    count: count("4"),
                    unit: "KB".to_owned(),
                    binary: "KiB",
                    decimal: "kB",
                },
                "KB could be either of two units: 4KiB and 4kB are sizes, the one in powers of \
                 1024 and the other in powers of 1000",
            ),
        ] {
            assert_eq!(refused.to_string(), said);
        }
    }

    /// Every symbol a writer writes, with the bytes one of it is.
    fn units() -> impl Strategy<Value = (&'static str, u128)> {
        let stored = symbols::STORED
            .iter()
            .zip(0_u32..)
            .map(|(symbol, power)| Just((symbol.english(None), 1000_u128.pow(power))));
        let memory = symbols::MEMORY
            .iter()
            .zip(0_u32..)
            .map(|(symbol, power)| Just((symbol.english(None), 1024_u128.pow(power))));
        prop::strategy::Union::new(stored.chain(memory))
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        #[test]
        fn a_count_of_any_unit_reads_as_its_bytes_or_as_too_many(
            count in prop_oneof![0_u64..100_000, any::<u64>()],
            (symbol, factor) in units(),
        ) {
            let bytes = u128::from(count) * factor;
            let expected = u64::try_from(bytes).map_err(|_| Error::Huge);
            prop_assert_eq!(read(&format!("{count}{symbol}")), expected);
        }

        #[test]
        fn any_text_is_read_or_refused_without_a_panic(text in "\\PC*") {
            let _ = read(&text);
        }
    }
}
