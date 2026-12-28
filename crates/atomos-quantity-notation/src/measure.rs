// SPDX-License-Identifier: Apache-2.0

//! The kinds of a quantity whose units step by a prefix: each written in
//! the base its thing is sold and specified in, with its own symbols, so
//! that no kind can write another's.

use atomos_gettext::Message;

use crate::figure::{self, Figure, Rounding};
use crate::{Notation, symbols};

/// `amount` written in the largest of `units`, stepping by `factor`, in
/// which its figure stays below `factor`, rounded `rounding`.
fn prefixed<const UNITS: usize>(
    amount: u64,
    factor: u64,
    units: &[Message; UNITS],
    rounding: Rounding,
    notation: &Notation<'_>,
) -> String {
    let (step, figure) = figure::scaled(amount.into(), factor, UNITS, rounding);
    notation.with_unit(&figure, &units[step])
}

/// An amount of memory in bytes -- main memory, swap, video memory, a
/// process's or a unit's memory, the ZFS ARC -- written in binary units
/// with IEC's symbols, as a module is sold: "32 GiB", "6.4 GiB".
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct Memory(pub u64);

impl Memory {
    /// The amount, rounded to the nearest.
    #[must_use]
    pub fn written(self, notation: &Notation<'_>) -> String {
        self.written_rounded(Rounding::Nearest, notation)
    }

    /// The amount rounded `rounding`: up for what is needed, down for what
    /// is had or free.
    #[must_use]
    pub fn written_rounded(self, rounding: Rounding, notation: &Notation<'_>) -> String {
        prefixed(self.0, 1024, &symbols::MEMORY, rounding, notation)
    }
}

/// An amount stored or sent, in bytes -- a drive, a pool, a partition, a
/// file system, a file, an archive, a download, an image, what a network
/// moved -- written in decimal units, as a drive is sold: "512 GB",
/// "6.4 MB".
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct Stored(pub u64);

impl Stored {
    /// The amount, rounded to the nearest.
    #[must_use]
    pub fn written(self, notation: &Notation<'_>) -> String {
        self.written_rounded(Rounding::Nearest, notation)
    }

    /// The amount rounded `rounding`: up for what is needed, down for what
    /// is had or free.
    #[must_use]
    pub fn written_rounded(self, rounding: Rounding, notation: &Notation<'_>) -> String {
        prefixed(self.0, 1000, &symbols::STORED, rounding, notation)
    }

    /// The amount as a count of bytes, in the locale's digit groups:
    /// "1,288,490,188 bytes".
    #[must_use]
    pub fn in_bytes(self, notation: &Notation<'_>) -> String {
        atomos_gettext::filled(
            &notation.translation.counted(&symbols::BYTES, self.0),
            &[Figure::whole(self.0.into()).written(notation.numbers)],
        )
    }

    /// The amount rounded, and after it the exact count of bytes, for a
    /// person or a script that compares the figure: "1.3 GB (1288490188
    /// bytes)" in the command line's numbers.
    #[must_use]
    pub fn exactly(self, notation: &Notation<'_>) -> String {
        if self.0 < 1000 {
            return self.in_bytes(notation);
        }
        atomos_gettext::filled(
            &notation.translation.text(&symbols::EXACTLY),
            &[self.written(notation), self.in_bytes(notation)],
        )
    }
}

/// A rate in bits per second -- a network line's, a link's -- written in
/// decimal units, as a line is sold and the configuration writes it:
/// "100 Mbit/s".
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct BitRate(pub u64);

impl BitRate {
    /// The rate, rounded to the nearest; a measured nought is "0 bit/s".
    #[must_use]
    pub fn written(self, notation: &Notation<'_>) -> String {
        prefixed(
            self.0,
            1000,
            &symbols::BIT_RATE,
            Rounding::Nearest,
            notation,
        )
    }
}

/// A rate in bytes per second -- a disk's throughput -- written in decimal
/// units: "400 kB/s", "0 B/s".
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct ByteRate(pub u64);

impl ByteRate {
    /// The rate, rounded to the nearest; a measured nought is "0 B/s".
    #[must_use]
    pub fn written(self, notation: &Notation<'_>) -> String {
        prefixed(
            self.0,
            1000,
            &symbols::BYTE_RATE,
            Rounding::Nearest,
            notation,
        )
    }
}

/// A frequency in hertz, with SI's prefixes: "3.2 GHz".
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct Frequency(pub u64);

impl Frequency {
    /// The frequency, rounded to the nearest.
    #[must_use]
    pub fn written(self, notation: &Notation<'_>) -> String {
        prefixed(
            self.0,
            1000,
            &symbols::FREQUENCY,
            Rounding::Nearest,
            notation,
        )
    }
}

/// A power in milliwatts, written in watts: "4.5 W", "120 W".
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct Power(pub u64);

impl Power {
    /// The power in watts, rounded to the nearest.
    #[must_use]
    pub fn written(self, notation: &Notation<'_>) -> String {
        let figure = figure::in_unit(self.0.into(), 1000, Rounding::Nearest);
        notation.with_unit(&figure, &symbols::WATT)
    }
}

/// A resolution in dots per inch, the unit a scanner and a printer are
/// specified in: "300 dpi".
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct Resolution(pub u32);

impl Resolution {
    /// The resolution.
    #[must_use]
    pub fn written(self, notation: &Notation<'_>) -> String {
        notation.with_unit(&Figure::whole(self.0.into()), &symbols::DOTS_PER_INCH)
    }
}

#[cfg(test)]
mod tests {
    use atomos_gettext::{Message, Translation};
    use proptest::prelude::*;

    use super::{BitRate, ByteRate, Frequency, Memory, Power, Resolution, Stored};
    use crate::{Notation, Numbers, Rounding};

    /// The command line's notation.
    const ENGLISH: Notation<'static> = Notation::ENGLISH;

    /// A notation in American English's numbers.
    fn grouped() -> Notation<'static> {
        Notation {
            numbers: Numbers {
                radix: '.',
                group_separator: Some(','),
            },
            ..Notation::ENGLISH
        }
    }

    #[test]
    fn memory_is_written_in_binary_units() {
        let written = |bytes| Memory(bytes).written(&ENGLISH);
        assert_eq!(written(0), "0\u{a0}B");
        assert_eq!(written(512), "512\u{a0}B");
        assert_eq!(written(32 << 30), "32\u{a0}GiB");
        assert_eq!(written(33_300_000_000), "31.0\u{a0}GiB");
        assert_eq!(written(33_285_996_544), "31\u{a0}GiB");
        assert_eq!(written(1536 << 20), "1.5\u{a0}GiB");
        assert_eq!(written(476 << 30 | 1), "476\u{a0}GiB");
        assert_eq!(written(u64::MAX), "16.0\u{a0}EiB");
        assert_eq!(
            Memory((2 << 30) + 1).written_rounded(Rounding::Up, &ENGLISH),
            "2.1\u{a0}GiB"
        );
        assert_eq!(
            Memory((2 << 30) - 1).written_rounded(Rounding::Down, &ENGLISH),
            "1.9\u{a0}GiB"
        );
    }

    #[test]
    fn what_is_stored_is_written_in_decimal_units() {
        let written = |bytes| Stored(bytes).written(&ENGLISH);
        assert_eq!(written(512), "512\u{a0}B");
        assert_eq!(written(6_400_000_000), "6.4\u{a0}GB");
        assert_eq!(written(512_110_190_592), "512\u{a0}GB");
        assert_eq!(written(500_107_862_016), "500\u{a0}GB");
        assert_eq!(written(999_960), "1.0\u{a0}MB");
        assert_eq!(written(400_000_000), "400\u{a0}MB");
        assert_eq!(
            Stored(400_000_001).written_rounded(Rounding::Up, &ENGLISH),
            "401\u{a0}MB"
        );
        assert_eq!(written(u64::MAX), "18.4\u{a0}EB");
    }

    #[test]
    fn the_exact_figure_follows_in_bytes_in_the_locale_s_groups() {
        assert_eq!(
            Stored(1_288_490_188).exactly(&ENGLISH),
            "1.3\u{a0}GB (1288490188 bytes)"
        );
        assert_eq!(
            Stored(1_288_490_188).exactly(&grouped()),
            "1.3\u{a0}GB (1,288,490,188 bytes)"
        );
        assert_eq!(Stored(1).exactly(&ENGLISH), "1 byte");
        assert_eq!(Stored(999).exactly(&ENGLISH), "999 bytes");
        assert_eq!(Stored(0).in_bytes(&grouped()), "0 bytes");
    }

    #[test]
    fn rates_are_written_in_decimal_units_and_nought_as_nought() {
        assert_eq!(BitRate(100_000_000).written(&ENGLISH), "100\u{a0}Mbit/s");
        assert_eq!(BitRate(0).written(&ENGLISH), "0\u{a0}bit/s");
        assert_eq!(BitRate(2_500_000_000).written(&ENGLISH), "2.5\u{a0}Gbit/s");
        assert_eq!(ByteRate(400_000).written(&ENGLISH), "400\u{a0}kB/s");
        assert_eq!(ByteRate(0).written(&ENGLISH), "0\u{a0}B/s");
        assert_eq!(ByteRate(1_500_000).written(&grouped()), "1.5\u{a0}MB/s");
    }

    #[test]
    fn a_frequency_a_power_and_a_resolution_take_their_si_units() {
        assert_eq!(Frequency(3_200_000_000).written(&ENGLISH), "3.2\u{a0}GHz");
        assert_eq!(Frequency(60).written(&ENGLISH), "60\u{a0}Hz");
        assert_eq!(Power(4_500).written(&ENGLISH), "4.5\u{a0}W");
        assert_eq!(Power(120_000).written(&ENGLISH), "120\u{a0}W");
        assert_eq!(Power(1_200_400).written(&grouped()), "1,200\u{a0}W");
        assert_eq!(Resolution(300).written(&ENGLISH), "300\u{a0}dpi");
    }

    /// A translation that marks each symbol, to tell the kinds apart.
    struct Marked;

    impl Translation for Marked {
        fn text(&self, message: &Message) -> String {
            match message.context {
                Some("unit symbol") => format!("<{}>", message.identifier),
                _ => message.identifier.to_owned(),
            }
        }

        fn counted(&self, message: &Message, count: u64) -> String {
            message.english(Some(count)).to_owned()
        }
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// No amount is written with a decimal symbol for a binary value or
        /// the reverse.
        #[test]
        fn no_kind_writes_the_other_s_symbol(bytes in any::<u64>()) {
            let notation = Notation { translation: &Marked, numbers: Numbers::C };
            let memory = Memory(bytes).written(&notation);
            let stored = Stored(bytes).written(&notation);
            let binary = ["<B>", "<KiB>", "<MiB>", "<GiB>", "<TiB>", "<PiB>", "<EiB>"];
            let decimal = ["<B>", "<kB>", "<MB>", "<GB>", "<TB>", "<PB>", "<EB>"];
            prop_assert!(binary.iter().any(|symbol| memory.ends_with(symbol)), "{memory}");
            prop_assert!(decimal.iter().any(|symbol| stored.ends_with(symbol)), "{stored}");
        }
    }
}
